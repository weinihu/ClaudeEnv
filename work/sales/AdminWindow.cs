using System;
using System.Drawing;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

[assembly: System.Reflection.AssemblyTitle("NetworkSettings License Server")]
[assembly: System.Reflection.AssemblyVersion("1.5.0.0")]

internal sealed class AdminWindow : Form
{
    private static readonly Color Ink = DesktopTheme.Ink;
    private static readonly Color Muted = DesktopTheme.Muted;
    private static readonly Color Error = Color.FromArgb(145, 58, 24);
    private const string CardAlphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    private static readonly Regex CardFormat = new Regex(@"\A(?:[2-9A-HJ-NP-Z]{16}|NS-[0-9A-F]{48})\z");
    private readonly Label serverState = new Label(), feedback = new Label();
    private readonly NumericUpDown port = new NumericUpDown { Minimum = 1, Maximum = 65535, Value = 9356, Width = 81, AccessibleName = "授权服务端口" };
    private readonly TextBox database = new TextBox { ReadOnly = true, AccessibleName = "授权数据库路径", TabStop = false };
    private readonly TextBox search = new TextBox { MaxLength = 2048, AccessibleName = "搜索卡密、客户端 ID 或代理地址" };
    private readonly ListView cards = new ListView { View = View.Details, MultiSelect = false, FullRowSelect = true,
        HideSelection = false, BorderStyle = BorderStyle.FixedSingle, AccessibleName = "卡密清单" };
    private readonly Button start, choose, issue, copy, refresh, revoke, edit, delete, recover, details;
    private AdminRuntime.Card[] allCards = new AdminRuntime.Card[0];
    private AdminRuntime runtime;
    private bool busy;
    private int listening;
    private readonly string runtimeFolder;
    private readonly string preferencesPath;

    [STAThread]
    private static void Main()
    {
        using (var mutex = new Mutex(false, "Local\\NetworkSettings-LicenseServer"))
        {
            try
            {
                if (!mutex.WaitOne(0))
                {
                    MessageBox.Show("授权管理端已打开。切换版本时，请先关闭现有窗口。", "授权管理",
                        MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }
            }
            catch (AbandonedMutexException) { }
            try
            {
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.Run(new AdminWindow(AdminRuntime.DataFolder));
            }
            finally { mutex.ReleaseMutex(); }
        }
    }

    internal AdminWindow(string folder)
    {
        runtimeFolder = Path.Combine(folder, "runtime-v1.4");
        preferencesPath = Path.Combine(folder, "preferences.json");
        var preferences = LoadPreferences();
        database.Text = preferences == null ? Path.Combine(folder, "licenses.sqlite") : preferences.Database;
        if (preferences != null && preferences.Port >= port.Minimum && preferences.Port <= port.Maximum)
            port.Value = preferences.Port;
        Text = "NetworkSettings · 授权服务端 v" + typeof(AdminWindow).Assembly.GetName().Version.ToString(2);
        StartPosition = FormStartPosition.CenterScreen;
        Font = new Font("Microsoft YaHei UI", 9F);
        ForeColor = Ink;
        BackColor = DesktopTheme.Canvas;
        Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        ClientSize = new Size(1160, 618);
        MinimumSize = new Size(900, 550);

        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, Margin = Padding.Empty, ColumnCount = 1, RowCount = 7, Padding = new Padding(24, 14, 24, 14) };
        foreach (var height in new[] { 90, 48, 52, 60, 46 }) layout.RowStyles.Add(new RowStyle(SizeType.Absolute, height));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 38));
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        Controls.Add(layout);

        var header = new DesktopTheme.Surface { Dock = DockStyle.Fill, Width = 1112,
            BackColor = DesktopTheme.Header, Margin = new Padding(-9, 0, -9, 5) };
        layout.Controls.Add(header, 0, 0);
        using (var stream = AdminRuntime.Resource("logo"))
        using (var image = Image.FromStream(stream))
        {
            var logo = new PictureBox { Image = new Bitmap(image), SizeMode = PictureBoxSizeMode.Zoom, TabStop = false };
            logo.SetBounds(26, 16, 42, 42);
            logo.BackColor = Color.Transparent;
            logo.Disposed += (sender, args) => logo.Image.Dispose();
            header.Controls.Add(logo);
        }
        var title = new Label { Text = "授权管理", Font = new Font(Font.FontFamily, 18F, FontStyle.Bold),
            ForeColor = Color.White, BackColor = Color.Transparent, TextAlign = ContentAlignment.MiddleLeft,
            Bounds = new Rectangle(86, 15, 260, 44) };
        header.Controls.Add(title);
        serverState.AutoSize = false;
        serverState.TextAlign = ContentAlignment.MiddleRight;
        serverState.ForeColor = Color.FromArgb(217, 234, 230);
        serverState.BackColor = Color.Transparent;
        serverState.SetBounds(690, 19, 396, 37);
        serverState.Anchor = AnchorStyles.Top | AnchorStyles.Right;
        header.Controls.Add(serverState);

        var service = Row(layout, 1, 108, 106, -1, 126);
        service.Controls.Add(Caption("监听端口"), 0, 0);
        port.Anchor = AnchorStyles.Left;
        service.Controls.Add(port, 1, 0);
        start = Button("启动服务", "start-server");
        service.Controls.Add(start, 3, 0);
        start.Click += async (sender, args) => await Run(async () =>
        {
            var admin = await Open();
            if (listening == 0)
            {
                SavePreferences();
                listening = (await admin.Send(new { action = "start", port = Decimal.ToInt32(port.Value) })).port;
            }
            else { await admin.Send(new { action = "stop" }); listening = 0; }
            Status(listening == 0 ? "授权服务已停止。" : "授权服务已启动。");
        });

        var storage = Row(layout, 2, 108, -1, 126);
        storage.Controls.Add(Caption("授权数据库"), 0, 0);
        storage.Controls.Add(database, 1, 0);
        database.Anchor = AnchorStyles.Left | AnchorStyles.Right;
        choose = Button("选择数据库", "choose-database");
        storage.Controls.Add(choose, 2, 0);
        choose.Click += async (sender, args) => await SelectDatabase();

        var issuance = Row(layout, 3, 178, -1, 126, 126);
        issuance.Controls.Add(Caption("搜索卡密、客户端 ID 或代理"), 0, 0);
        issuance.Controls.Add(search, 1, 0);
        search.Anchor = AnchorStyles.Left | AnchorStyles.Right;
        search.TextChanged += (sender, args) =>
        {
            var selected = Selected();
            RenderCards(selected == null ? null : selected.id);
        };
        recover = Button("补录原卡密", "recover-card");
        issue = Button("新增卡密", "issue-card", true);
        issuance.Controls.Add(recover, 2, 0);
        issuance.Controls.Add(issue, 3, 0);
        issue.Click += async (sender, args) => await SaveCard("create");
        recover.Click += async (sender, args) => await SaveCard("recover");

        var tools = Row(layout, 4, -1, 74, 84, 84, 84, 84, 84);
        var listTitle = Caption("卡密清单");
        listTitle.Font = new Font(Font.FontFamily, 13F, FontStyle.Bold);
        tools.Controls.Add(listTitle, 0, 0);
        refresh = Button("刷新", "refresh-cards");
        copy = Button("复制卡密", "copy-card");
        edit = Button("修改卡密", "edit-card");
        revoke = Button("撤销卡密", "revoke-card");
        delete = Button("删除卡密", "delete-card");
        details = Button("查看详情", "card-details");
        tools.Controls.Add(refresh, 1, 0);
        tools.Controls.Add(copy, 2, 0);
        tools.Controls.Add(edit, 3, 0);
        tools.Controls.Add(revoke, 4, 0);
        tools.Controls.Add(delete, 5, 0);
        tools.Controls.Add(details, 6, 0);
        refresh.Click += async (sender, args) => await Run(RefreshCards);
        edit.Click += async (sender, args) => await SaveCard("replace");
        revoke.Click += async (sender, args) => await ChangeCard("revoke");
        delete.Click += async (sender, args) => await ChangeCard("delete");
        details.Click += (sender, args) => ShowDetails();
        copy.Click += (sender, args) =>
        {
            var selected = Selected();
            if (selected == null || selected.Value == null) return;
            try { Clipboard.SetText(selected.Value); Status("已复制卡密。"); }
            catch (System.Runtime.InteropServices.ExternalException) { Status("剪贴板正在使用，请重试。", true); }
        };

        cards.Columns.Add("卡密", 176);
        cards.Columns.Add("状态", 88);
        cards.Columns.Add("首次激活", 126);
        cards.Columns.Add("客户端 ID", 145);
        cards.Columns.Add("当前代理", 133);
        cards.Columns.Add("发卡时间", 116);
        cards.Dock = DockStyle.Fill;
        cards.Margin = Padding.Empty;
        cards.BorderStyle = BorderStyle.None;
        cards.Resize += (sender, args) =>
        {
            var available = Math.Max(0, cards.ClientSize.Width - 784 - SystemInformation.VerticalScrollBarWidth);
            cards.Columns[3].Width = 145 + available / 2;
            cards.Columns[4].Width = 133 + available - available / 2;
        };
        cards.SelectedIndexChanged += (sender, args) => UpdateActions();
        cards.DoubleClick += (sender, args) => ShowDetails();
        var cardSurface = new DesktopTheme.Surface { Dock = DockStyle.Fill, Margin = new Padding(-9, 0, -9, 0),
            Padding = new Padding(16, 9, 16, 16) };
        cardSurface.Controls.Add(cards);
        layout.Controls.Add(cardSurface, 0, 5);
        feedback.Dock = DockStyle.Fill;
        feedback.TextAlign = ContentAlignment.MiddleLeft;
        layout.Controls.Add(feedback, 0, 6);
        UpdateActions();
        Shown += async (sender, args) => await Run(RefreshCards);
        FormClosing += (sender, args) =>
        {
            if (busy && args.CloseReason == CloseReason.UserClosing) { args.Cancel = true; return; }
            if (listening > 0 && args.CloseReason == CloseReason.UserClosing &&
                MessageBox.Show(this, "关闭管理端会停止授权服务。确认关闭？", Text,
                    MessageBoxButtons.OKCancel, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.OK)
                args.Cancel = true;
        };
        FormClosed += (sender, args) => { if (runtime != null) runtime.Dispose(); };
    }

    private static TableLayoutPanel Row(TableLayoutPanel layout, int index, params int[] widths)
    {
        var row = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = widths.Length, RowCount = 1, Margin = Padding.Empty };
        foreach (var width in widths) row.ColumnStyles.Add(width < 0 ? new ColumnStyle(SizeType.Percent, 100) : new ColumnStyle(SizeType.Absolute, width));
        row.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.Controls.Add(row, 0, index);
        return row;
    }

    private static Label Caption(string text)
    {
        return new Label { Text = text, TextAlign = ContentAlignment.MiddleLeft, Dock = DockStyle.Fill, Margin = Padding.Empty };
    }

    private static Button Button(string text, string name, bool primary = false)
    {
        var button = new Button { Text = text, Name = name, Anchor = AnchorStyles.Left | AnchorStyles.Right,
            Height = 34, Margin = new Padding(6, 0, 0, 0) };
        DesktopTheme.Style(button, primary);
        return button;
    }

    private async Task Run(Func<Task> operation)
    {
        if (busy) return;
        busy = true;
        Status("正在处理…");
        UpdateActions();
        try { await operation(); }
        catch (Exception error) { Status(error is IOException ? error.Message : "操作未完成，请检查数据目录权限后重试。", true); }
        finally { busy = false; UpdateActions(); }
    }

    private async Task<AdminRuntime> Open()
    {
        if (runtime == null)
        {
            var file = database.Text;
            var candidate = await Task.Run(() => new AdminRuntime(file, runtimeFolder));
            try { await candidate.Send(new { action = "list" }); }
            catch { candidate.Dispose(); throw; }
            runtime = candidate;
        }
        return runtime;
    }

    private async Task SelectDatabase()
    {
        using (var dialog = new OpenFileDialog { Filter = "SQLite 数据库|*.sqlite;*.db|所有文件|*.*", FileName = Path.GetFileName(database.Text) })
        {
            if (dialog.ShowDialog(this) != DialogResult.OK || database.Text == dialog.FileName) return;
            await Run(async () =>
            {
                var candidate = await Task.Run(() => new AdminRuntime(dialog.FileName, runtimeFolder));
                try { await candidate.Send(new { action = "list" }); }
                catch { candidate.Dispose(); throw; }
                var previous = runtime;
                runtime = candidate;
                if (previous != null) previous.Dispose();
                database.Text = dialog.FileName;
                allCards = new AdminRuntime.Card[0];
                search.Clear();
                cards.Items.Clear();
                await RefreshCards();
                SavePreferences();
            });
        }
    }

    private async Task SaveCard(string action)
    {
        var selected = Selected();
        var editing = action == "replace";
        var recovering = action == "recover";
        if ((editing || recovering) && selected == null) return;
        var heading = editing ? (selected.Value == null ? "换发卡密" : "修改卡密") : recovering ? "补录原卡密" : "新增卡密";
        var value = PromptCard(heading, recovering, editing, selected);
        if (value == null) return;
        await Run(async () =>
        {
            var reply = await (await Open()).Send(new { action, card = value, secret = Protect(value),
                id = selected == null ? null : selected.id, oldCard = selected == null ? null : selected.Value,
                reference = selected == null ? null : selected.reference });
            if (action != "create" && !reply.changed)
            {
                Status(recovering ? "原卡密与选中的记录不匹配。" : "卡密状态已变化，请刷新清单。", true);
                return;
            }
            search.Clear();
            await RefreshCards(value);
            Status(editing ? "卡密已更新，旧卡及原设备授权已失效。" : heading + "成功。");
        });
    }

    private Task RefreshCards()
    {
        return RefreshCards(null);
    }

    private async Task RefreshCards(string selectValue)
    {
        var selected = Selected();
        allCards = (await (await Open()).Send(new { action = "list" })).cards;
        foreach (var card in allCards)
        {
            if (card.secret == null) continue;
            try { card.Value = Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(card.secret), null, DataProtectionScope.CurrentUser)); }
            catch (CryptographicException) { }
            catch (FormatException) { }
        }
        cards.Columns[0].Width = 192;
        foreach (var record in allCards)
            cards.Columns[0].Width = Math.Max(cards.Columns[0].Width,
                TextRenderer.MeasureText(DisplayCard(record), cards.Font).Width + 15);
        var target = selectValue == null ? selected : Array.Find(allCards, card => card.Value == selectValue);
        RenderCards(target == null ? null : target.id);
    }

    private void RenderCards(string selectedId = null)
    {
        var query = search.Text.Trim();
        var normalized = query.ToUpperInvariant();
        var reference = CardFormat.IsMatch(normalized) ? CardReference(normalized) : null;
        ListViewItem selection = null;
        cards.BeginUpdate();
        try
        {
            cards.Items.Clear();
            foreach (var item in allCards)
            {
                var display = DisplayCard(item);
                if (!MatchesSearch(item, query, reference)) continue;
                var state = item.revoked.HasValue ? "已撤销" : item.bound != 0 ? "已绑定 · 1 台" : "待首次激活";
                var current = item.proxies != null && item.proxies.Length > 0 ? item.proxies[0].endpoint : "未登记";
                var row = cards.Items.Add(new ListViewItem(new[] { display, state, ActivationTime(item),
                    item.clientId ?? "—", current, FormatTime(item.created) }) { Tag = item });
                if (item.id == selectedId) selection = row;
            }
        }
        finally { cards.EndUpdate(); }
        if (selection == null && query.Length > 0 && cards.Items.Count == 1)
            selection = cards.Items[0];
        if (selection != null)
        {
            selection.Selected = true;
            selection.Focused = true;
            selection.EnsureVisible();
        }
        UpdateActions();
        Status(cards.Items.Count == 0 ? (query.Length == 0 ? "暂无卡密" : "没有匹配的记录") : "显示 " + cards.Items.Count + " / " + allCards.Length + " 张卡");
    }

    private static bool MatchesSearch(AdminRuntime.Card item, string query, string reference)
    {
        if (query.Length == 0 || ContainsMatch(DisplayCard(item), query) || ContainsMatch(item.clientId, query) ||
            (item.Value == null && reference != null && String.Equals(item.reference, reference, StringComparison.OrdinalIgnoreCase))) return true;
        Uri uri;
        if (Uri.TryCreate(query, UriKind.Absolute, out uri) && (uri.Scheme == "http" || uri.Scheme == "socks5") &&
            uri.UserInfo.Length > 0 && !String.IsNullOrEmpty(uri.Host))
            query = uri.Host + (uri.Port < 1 ? "" : ":" + uri.Port);
        return item.proxies != null && Array.Exists(item.proxies, proxy => ContainsMatch(proxy.endpoint, query));
    }

    private static bool ContainsMatch(string value, string query)
    {
        return value != null && value.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0;
    }

    private static string FormatTime(long value)
    {
        return DateTimeOffset.FromUnixTimeSeconds(value).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss");
    }

    private static string ActivationTime(AdminRuntime.Card item)
    {
        return item.activated.HasValue ? FormatTime(item.activated.Value) : item.bound != 0 ? "旧记录未采集" : "未激活";
    }

    private void ShowDetails()
    {
        var item = Selected();
        if (item == null) return;
        using (var dialog = new Form { Text = "卡密详情", Font = Font, StartPosition = FormStartPosition.CenterParent,
            ClientSize = new Size(650, 360), MinimizeBox = false, ShowInTaskbar = false })
        {
            var history = new[] { "卡密  " + DisplayCard(item), "客户端 ID  " + (item.clientId ?? "未激活"),
                "首次激活  " + ActivationTime(item), "", "代理记录" };
            var rows = new System.Collections.Generic.List<string>(history);
            var entries = item.proxies ?? new AdminRuntime.ProxyRecord[0];
            if (entries.Length == 0) rows.Add("未登记");
            for (var index = 0; index < entries.Length; index++)
                rows.Add((index == 0 ? "当前  " : "历史  ") + entries[index].endpoint + "    " + FormatTime(entries[index].seen));
            var text = new TextBox { Name = "card-detail-data", Dock = DockStyle.Fill, Multiline = true, ReadOnly = true,
                ScrollBars = ScrollBars.Vertical, Lines = rows.ToArray(), AccessibleName = "卡密与代理记录" };
            dialog.Controls.Add(text);
            dialog.ShowDialog(this);
        }
    }

    private static string DisplayCard(AdminRuntime.Card item)
    {
        return item.Value ?? (item.secret == null ? "原卡密未保存 · 校验尾码 " : "原卡密无法读取 · 校验尾码 ") + item.reference;
    }

    private async Task ChangeCard(string operation)
    {
        var selection = Selected();
        if (selection == null) return;
        var action = operation == "delete" ? "删除卡密" : "撤销卡密";
        var message = operation == "delete" ? "这张卡密将从清单移除，相关授权会失效。" : "这张卡密将永久作废。";
        if (MessageBox.Show(this, message + "\r\n" + DisplayCard(selection), action, MessageBoxButtons.OKCancel,
            MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.OK) return;
        await Run(async () =>
        {
            var reply = await (await Open()).Send(new { action = operation, id = selection.id,
                card = selection.Value, reference = selection.reference });
            await RefreshCards();
            Status(reply.changed ? action + "成功。" : "卡片状态已变化，请核对清单。");
        });
    }

    private AdminRuntime.Card Selected()
    {
        return cards.SelectedItems.Count == 0 ? null : (AdminRuntime.Card)cards.SelectedItems[0].Tag;
    }

    private void UpdateActions()
    {
        var selected = Selected();
        var active = selected != null && !selected.revoked.HasValue;
        serverState.Text = listening == 0 ? "服务未启动" : "运行中  http://127.0.0.1:" + listening;
        start.Text = listening == 0 ? "启动服务" : "停止服务";
        start.Enabled = issue.Enabled = refresh.Enabled = search.Enabled = !busy;
        port.Enabled = choose.Enabled = !busy && listening == 0;
        copy.Enabled = !busy && selected != null && selected.Value != null;
        edit.Text = selected != null && selected.Value == null ? "换发卡密" : "修改卡密";
        edit.Enabled = !busy && active;
        recover.Enabled = !busy && selected != null && selected.Value == null;
        delete.Enabled = !busy && selected != null;
        details.Enabled = !busy && selected != null;
        revoke.Enabled = !busy && active;
    }

    private static string Protect(string value)
    {
        return Convert.ToBase64String(ProtectedData.Protect(Encoding.UTF8.GetBytes(value), null, DataProtectionScope.CurrentUser));
    }

    private string PromptCard(string title, bool recovering, bool editing, AdminRuntime.Card selected)
    {
        using (var dialog = new Form { Text = title, Font = Font, StartPosition = FormStartPosition.CenterParent,
            ClientSize = new Size(520, 176), FormBorderStyle = FormBorderStyle.FixedDialog, MaximizeBox = false,
            MinimizeBox = false, ShowInTaskbar = false })
        {
            var caption = new Label { Text = editing ? "保存新卡密后，当前卡密和绑定授权立即失效。" : recovering ?
                "原卡密 · 校验尾码 " + selected.reference : "卡密 · 绑定首台激活设备",
                Bounds = new Rectangle(16, 15, 485, 23) };
            var field = new TextBox { Name = "card-value", Bounds = new Rectangle(16, 45, 488, 25), MaxLength = 70, AccessibleName = "卡密" };
            var error = new Label { Name = "card-error", ForeColor = Error, Bounds = new Rectangle(16, editing ? 102 : 82, 488, 21) };
            var save = new Button { Text = "保存卡密", Bounds = new Rectangle(324, 124, 86, 32) };
            var cancel = new Button { Text = "取消", DialogResult = DialogResult.Cancel, Bounds = new Rectangle(418, 124, 86, 32) };
            dialog.Controls.AddRange(new Control[] { caption, field, save, cancel, error });
            if (editing)
                dialog.Controls.Add(new Label { Text = DisplayCard(selected), ForeColor = Muted,
                    Bounds = new Rectangle(16, 79, 488, 22) });
            if (!recovering)
            {
                var generate = new Button { Text = "随机生成", Bounds = new Rectangle(16, 124, 92, 32) };
                generate.Click += (sender, args) => { field.Text = NewCard(); };
                dialog.Controls.Add(generate);
                field.Text = NewCard();
            }
            save.Click += (sender, args) =>
            {
                var value = field.Text.Trim().ToUpperInvariant();
                if (!CardFormat.IsMatch(value))
                {
                    error.Text = "请输入 16 位卡密或旧版 NS- 卡密。";
                    field.Focus();
                    return;
                }
                if (recovering && !String.Equals(CardReference(value), selected.reference, StringComparison.OrdinalIgnoreCase))
                {
                    error.Text = "原卡密与选中的记录不匹配。";
                    field.Focus();
                    return;
                }
                field.Text = value;
                dialog.DialogResult = DialogResult.OK;
            };
            dialog.AcceptButton = save;
            dialog.CancelButton = cancel;
            return dialog.ShowDialog(this) == DialogResult.OK ? field.Text : null;
        }
    }

    private static string CardReference(string value)
    {
        using (var sha = SHA256.Create())
        {
            var digest = sha.ComputeHash(Encoding.ASCII.GetBytes(value));
            return BitConverter.ToString(digest, digest.Length - 5).Replace("-", "");
        }
    }

    private static string NewCard()
    {
        var bytes = new byte[16];
        using (var random = RandomNumberGenerator.Create()) random.GetBytes(bytes);
        var value = new char[bytes.Length];
        for (var index = 0; index < bytes.Length; index++) value[index] = CardAlphabet[bytes[index] & 31];
        return new string(value);
    }

    private void Status(string message, bool failed = false)
    {
        feedback.Text = message;
        feedback.ForeColor = failed ? Error : Muted;
    }

    private Preferences LoadPreferences()
    {
        if (!File.Exists(preferencesPath)) return null;
        try
        {
            var stored = new JavaScriptSerializer().Deserialize<Preferences>(File.ReadAllText(preferencesPath));
            return stored != null && !String.IsNullOrWhiteSpace(stored.Database) && Path.IsPathRooted(stored.Database) ? stored : null;
        }
        catch (IOException) { return null; }
        catch (ArgumentException) { return null; }
        catch (InvalidOperationException) { return null; }
    }

    private void SavePreferences()
    {
        var temporary = preferencesPath + ".tmp";
        File.WriteAllText(temporary, new JavaScriptSerializer().Serialize(new Preferences
        { Database = database.Text, Port = Decimal.ToInt32(port.Value) }));
        if (File.Exists(preferencesPath)) File.Replace(temporary, preferencesPath, null);
        else File.Move(temporary, preferencesPath);
    }

    private sealed class Preferences
    {
        public string Database { get; set; }
        public int Port { get; set; }
    }
}
