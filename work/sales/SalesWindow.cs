using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyProduct("NetworkSettings Claude")]
[assembly: AssemblyTitle("NetworkSettings Claude Licensing Edition")]
#if PRIVATE_RUNTIME
[assembly: AssemblyVersion("2.7.0.0")]
#elif PRIVATE_RUNTIME_PREVIEW
[assembly: AssemblyVersion("2.6.0.0")]
#else
[assembly: AssemblyVersion("2.4.0.0")]
#endif

internal sealed class SalesWindow : Form
{
    private static readonly Color Ink = DesktopTheme.Ink;
    private static readonly Color Muted = DesktopTheme.Muted;
    private static readonly Color Teal = DesktopTheme.Accent;
    private static readonly Color TealLight = Color.FromArgb(232, 242, 239);
    private static readonly Color Header = DesktopTheme.Header;
    private static readonly Color HeaderMuted = Color.FromArgb(205, 225, 221);
    private static readonly Color Content = DesktopTheme.Canvas;
    private static readonly Color Line = Color.FromArgb(214, 226, 222);
    private static readonly Color Warning = Color.FromArgb(147, 62, 22);
    private static readonly Color WarningLight = Color.FromArgb(253, 241, 231);
    private readonly Button apply = new Button();
    private readonly Button editProxy = new Button();
    private readonly Button restoreEnvironment = new Button { Name = "restore-proxy-environment", Text = "恢复代理环境" };
    private readonly Button pasteCard = new Button();
    private readonly Button guardedBrowse = new Button { Name = "guarded-browse" };
    private readonly Button launchClaude = new Button { Name = "launch-managed-claude", Text = "受保护启动 Claude" };
    private readonly Button launchDesktop = new Button { Name = "launch-managed-desktop", Text = "受保护启动 Desktop" };
    private readonly Button launchSettings = new Button { Name = "claude-launch-settings", Text = "启动配置" };
    private readonly Button testProxy = new Button { Name = "check-static-proxy", Text = "检测静态代理" };
    private readonly Button localCleanup = new Button { Name = "local-cleanup", Text = "清理本机 Claude" };
    private readonly System.Windows.Forms.Timer guardIndicator = new System.Windows.Forms.Timer { Interval = 250 };
    private readonly TextBox card = new TextBox { UseSystemPasswordChar = true, MaxLength = 80, Name = "card-input", AccessibleName = "授权卡密" };
    private readonly TextBox proxy = new TextBox { UseSystemPasswordChar = true, MaxLength = 2048, Name = "proxy-input", AccessibleName = "静态代理地址" };
    private readonly CheckBox showProxy = new CheckBox { Text = "显示", Name = "show-proxy", AccessibleName = "显示静态代理地址", AutoSize = true };
    private readonly Label license;
    private Label status, detail, intro, configurationHeading, environmentStatus;
    private string environmentWarning;
    private readonly Label[] values = new Label[8];
    private readonly ToolTip diagnosticToolTip = new ToolTip();
    private readonly Panel formPanel = new Panel(), savedPanel = new Panel(), results = new Panel();
    private readonly Panel cardPanel = new Panel(), proxyPanel = new Panel();
    private readonly Panel summary = new DesktopTheme.Surface { Name = "service-summary" };
    private readonly LocalLicense state;
    private readonly RoutingPolicy trialPolicy;
    private readonly Action saveState;
    private GuardedSession guardedSession;
    private PrivateMihomoRuntime privateRuntime;
    private ManagedClaudeSession managedClaude;
    private bool managedDesktop;
    private Label guardStatus, claudeStatus;
    private Label proxyOverview, upstreamOverview, claudeOverview;
    private RunActivityView activity;
    private readonly Panel[] resultRows = new Panel[8];
    private Panel resultLegend;

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr SendMessage(IntPtr handle, int message, IntPtr wParam, string text);

    [STAThread]
    private static int Main(string[] commandLine)
    {
        var restore = commandLine.Length == 1 && commandLine[0] == "--restore-user-environment";
        if (commandLine.Length != 0 && !restore) return 2;
        AppDomain.CurrentDomain.AssemblyResolve += (sender, args) =>
        {
            if (new AssemblyName(args.Name).Name != "YamlDotNet") return null;
            using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("YamlDotNet.dll"))
            using (var data = new MemoryStream())
            {
                stream.CopyTo(data);
                return Assembly.Load(data.ToArray());
            }
        };
        using (var guard = new Mutex(false, "Local\\NetworkSettings-Claude-Sales"))
        {
            try
            {
                if (!guard.WaitOne(0))
                {
                    if (restore) MessageBox.Show("请关闭 ClaudeEnv 客户端，再运行还原。", "ClaudeEnv");
                    return restore ? 1 : 0;
                }
            }
            catch (AbandonedMutexException) { }
            try
            {
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                if (PrivateMihomoRuntime.Available) PrivateMihomoRuntime.CleanupStaleDirectories();
                var license = LocalLicense.Load();
                if (restore) RestoreCustomerEnvironment(license, new RegistryUserProxyEnvironmentStore(), license.Save);
                else Application.Run(new SalesWindow(license, ReadTrialPolicy()));
                return 0;
            }
            catch (Exception error)
            {
                var problem = error is System.Security.Cryptography.CryptographicException ?
                    "无法读取此 Windows 用户的授权，请联系卖家。" : "应用无法启动，请联系卖家。";
                if (restore) problem = "ClaudeEnv 用户环境还原失败。" + Environment.NewLine + error.Message;
                MessageBox.Show(problem, "NetworkSettings Claude", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 1;
            }
            finally { guard.ReleaseMutex(); }
        }
    }

    internal static void RestoreCustomerEnvironment(LocalLicense license, IUserProxyEnvironmentStore store, Action save)
    {
        if (license.ProxyEnvironment == null && license.Proxy == null && license.GuardedProxyHash == null &&
            license.GuardedExit == null && license.ClaudeCodeExecutable == null && license.ClaudeCodeWorkingDirectory == null)
            return;

        Action<ClaudeProxyEnvironmentState> persist = restored =>
        {
            license.ProxyEnvironment = restored;
            license.Proxy = null;
            license.GuardedProxyHash = null;
            license.GuardedExit = null;
            license.ClaudeCodeExecutable = null;
            license.ClaudeCodeWorkingDirectory = null;
            save();
        };
        if (license.ProxyEnvironment == null) persist(null);
        else ClaudeProxyEnvironment.Restore(license.ProxyEnvironment, store, persist);
    }

    private static RoutingPolicy ReadTrialPolicy()
    {
        using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("trial-policy"))
        {
            if (stream == null) return null;
            using (var reader = new StreamReader(stream))
            {
                var policy = new JavaScriptSerializer().Deserialize<RoutingPolicy>(reader.ReadToEnd());
                if (policy == null || !policy.IsValid()) throw new IOException("内置试用配置无法读取。");
                return policy;
            }
        }
    }

    internal SalesWindow(LocalLicense state, RoutingPolicy trialPolicy = null) : this(state, trialPolicy, state.Save)
    {
    }

    internal SalesWindow(LocalLicense state, RoutingPolicy trialPolicy, Action saveState)
    {
        this.state = state;
        this.trialPolicy = trialPolicy;
        this.saveState = saveState;
        AutoScaleMode = AutoScaleMode.Font;
        Font = new Font("Microsoft YaHei UI", 9F);
        ForeColor = Ink;
        BackColor = Content;
        Text = "NetworkSettings · Claude 客户端 v" + typeof(SalesWindow).Assembly.GetName().Version.ToString(2) +
            (trialPolicy != null ? " · 免卡密试用" : IsLocalActivation ? " · 本机激活" : "") +
            (PrivateMihomoRuntime.Available ? " · 专用代理" : "");
        Icon = Icon.ExtractAssociatedIcon(Assembly.GetExecutingAssembly().Location);
        FormBorderStyle = FormBorderStyle.Sizable;
        MaximizeBox = true;
        MinimumSize = new Size(820, 675);
        ClientSize = new Size(900, 640);
        StartPosition = FormStartPosition.CenterScreen;

        var frame = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 2, Margin = Padding.Empty };
        frame.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        frame.RowStyles.Add(new RowStyle(SizeType.Absolute, 92));
        frame.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        Controls.Add(frame);
        var header = new Panel { BackColor = Header, Dock = DockStyle.Fill, Width = 900, Margin = Padding.Empty, TabIndex = 1, Name = "app-header" };
        frame.Controls.Add(header, 0, 0);
        using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("NetworkSettings-logo.png"))
        using (var image = Image.FromStream(stream))
        {
            var logo = new PictureBox { Image = new Bitmap(image), SizeMode = PictureBoxSizeMode.Zoom, TabStop = false, AccessibleName = "NetworkSettings 标志" };
            logo.SetBounds(24, 20, 52, 52);
            logo.Disposed += (sender, args) => logo.Image.Dispose();
            header.Controls.Add(logo);
        }
        TextAt(header, "Claude 网络工具", 92, 15, 300, 38, 18F, true).ForeColor = Color.White;
        license = TextAt(header, "", 93, 52, 300, 22, 9F, false);
        apply.Text = "激活并一键设置";
        apply.BackColor = TealLight;
        apply.ForeColor = Header;
        apply.Font = new Font(Font.FontFamily, 10F, FontStyle.Bold);
        apply.FlatStyle = FlatStyle.Flat;
        apply.FlatAppearance.BorderSize = 0;
        apply.FlatAppearance.MouseOverBackColor = Color.FromArgb(209, 231, 224);
        apply.FlatAppearance.MouseDownBackColor = Color.FromArgb(184, 216, 206);
        apply.SetBounds(654, 25, 216, 42);
        apply.Anchor = AnchorStyles.Top | AnchorStyles.Right;
        apply.Name = "apply-settings";
        apply.AccessibleName = "一键部署并检测";
        apply.CausesValidation = false;
        apply.Click += async (sender, args) =>
        {
            if (NeedsActivation) await ActivateCard();
            else await Apply();
        };
        header.Controls.Add(apply);
        AcceptButton = apply;

        var body = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(24, 18, 24, 16),
            Margin = Padding.Empty, ColumnCount = 2, RowCount = 1, TabIndex = 0, BackColor = Content, Name = "main-layout" };
        body.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 42F));
        body.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 58F));
        body.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        frame.Controls.Add(body, 0, 1);
        BuildInputColumn(body);
        BuildResultColumn(body);
        LayoutState(false);
        if (trialPolicy == null) AddClientId(body.GetControlFromPosition(0, 0));
        Shown += (sender, args) => { if (card.Visible) card.Focus(); else if (proxy.Visible) proxy.Focus(); else apply.Focus(); };
        FormClosing += (sender, args) =>
        {
            if (!apply.Enabled && args.CloseReason == CloseReason.UserClosing) args.Cancel = true;
        };
        FormClosed += (sender, args) =>
        {
            guardIndicator.Dispose();
            try { if (managedClaude != null) managedClaude.Dispose(); }
            finally
            {
                try { if (guardedSession != null) guardedSession.Dispose(); }
                finally { if (privateRuntime != null) privateRuntime.Dispose(); }
            }
        };
    }

    private void AddClientId(Control column)
    {
        string id;
        try { using (var client = new LicenseClient()) id = client.ClientId; }
        catch (System.Security.Cryptography.CryptographicException) { id = "无法读取"; }
        var label = TextAt(column, "客户端 ID", 0, 282, 120, 22, 9F, true);
        label.Name = "client-id-label";
        var field = new TextBox { Name = "client-id", AccessibleName = "客户端 ID", ReadOnly = true, Text = id, TabStop = false };
        field.SetBounds(0, label.Bottom + 5, column.ClientSize.Width, 28);
        field.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
        column.Controls.Add(field);
        var copy = new Button { Name = "copy-client-id", Text = "复制", AccessibleName = "复制客户端 ID", Enabled = id.Length == 32 };
        copy.SetBounds(column.ClientSize.Width - 57, label.Top, 57, 24);
        copy.Anchor = AnchorStyles.Top | AnchorStyles.Right;
        copy.Click += (sender, args) =>
        {
            try { Clipboard.SetText(id); copy.Text = "已复制"; }
            catch (ExternalException) { copy.Text = "重试"; }
        };
        column.Controls.Add(copy);
        label.BringToFront();
        field.BringToFront();
        copy.BringToFront();
    }

    private void BuildInputColumn(TableLayoutPanel body)
    {
        var column = new Panel { Dock = DockStyle.Fill, Margin = new Padding(0, 0, 24, 0), Name = "configuration-column" };
        body.Controls.Add(column, 0, 0);
        configurationHeading = TextAt(column, "连接配置", 0, 0, 145, 28, 13F, true);
        if (PrivateMihomoRuntime.Available)
        {
            launchSettings.SetBounds(column.ClientSize.Width - 93, 0, 93, 29);
            launchSettings.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            DesktopTheme.Style(launchSettings, false);
            launchSettings.Click += (sender, args) => EditClaudeLaunchSettings();
            column.Controls.Add(launchSettings);
            launchSettings.BringToFront();
        }
        intro = TextAt(column, "", 0, 31, column.ClientSize.Width, 28, 9F, false);
        intro.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
        intro.ForeColor = Muted;

        formPanel.SetBounds(0, 66, column.ClientSize.Width, 195);
        formPanel.Name = "connection-form";
        formPanel.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
        formPanel.TabIndex = 0;
        column.Controls.Add(formPanel);
        cardPanel.SetBounds(0, 0, formPanel.ClientSize.Width, 56);
        cardPanel.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
        cardPanel.TabIndex = 0;
        formPanel.Controls.Add(cardPanel);
        var cardLabel = TextAt(cardPanel, "授权卡密", 0, 0, 120, 22, 9F, true);
        cardLabel.Click += (sender, args) => card.Focus();
        card.SetBounds(0, 25, Math.Max(0, cardPanel.ClientSize.Width - 72), 28);
        card.AutoSize = false;
        card.Height = 28;
        card.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
        card.TabIndex = 0;
        cardPanel.Controls.Add(card);
        SetCue(card, "输入卖家提供的卡密");
        pasteCard.Text = "粘贴";
        pasteCard.AccessibleName = "粘贴卡密";
        pasteCard.FlatStyle = FlatStyle.Flat;
        pasteCard.FlatAppearance.BorderColor = Line;
        pasteCard.BackColor = Color.White;
        pasteCard.SetBounds(cardPanel.ClientSize.Width - 64, 25, 64, 28);
        pasteCard.Anchor = AnchorStyles.Top | AnchorStyles.Right;
        pasteCard.TabIndex = 1;
        pasteCard.Click += (sender, args) =>
        {
            try
            {
                var candidate = Clipboard.GetText().Trim();
                if (!LicenseClient.IsCardFormat(candidate))
                    SetSummary("需要卡密", "请先从服务端复制完整卡密。", Warning);
                else card.Text = candidate;
            }
            catch (ExternalException) { SetSummary("无法读取剪贴板", "请重试或直接在卡密框中输入。", Warning); }
            card.Focus();
        };
        cardPanel.Controls.Add(pasteCard);

        proxyPanel.SetBounds(0, 68, formPanel.ClientSize.Width, 185);
        proxyPanel.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
        proxyPanel.TabIndex = 1;
        formPanel.Controls.Add(proxyPanel);
        var proxyLabel = TextAt(proxyPanel, "静态代理地址", 0, 0, 150, 22, 9F, true);
        proxyLabel.Click += (sender, args) => proxy.Focus();
        proxy.SetBounds(0, 25, proxyPanel.ClientSize.Width, 28);
        proxy.AutoSize = false;
        proxy.Height = 28;
        proxy.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
        proxy.TabIndex = 0;
        proxyPanel.Controls.Add(proxy);
        SetCue(proxy, "socks5://user:pass@host:port");
        showProxy.Text = "显示地址";
        showProxy.SetBounds(0, 57, 100, 25);
        showProxy.TabIndex = 1;
        showProxy.CheckedChanged += (sender, args) => proxy.UseSystemPasswordChar = !showProxy.Checked;
        proxyPanel.Controls.Add(showProxy);
        var httpExample = TextAt(proxyPanel, "http://user:pass@203.0.113.10:50100", 0, 83, proxyPanel.ClientSize.Width, 22, 9F, false);
        var socksExample = TextAt(proxyPanel, "socks5://user:pass@203.0.113.10:50101", 0, 105, proxyPanel.ClientSize.Width, 22, 9F, false);
        var encodingNote = TextAt(proxyPanel, "账号含特殊字符时，请使用 URL 编码。", 0, 135, proxyPanel.ClientSize.Width, 36, 9F, false);
        foreach (var help in new[] { httpExample, socksExample, encodingNote })
        {
            help.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            help.ForeColor = Muted;
        }

        savedPanel.SetBounds(0, 66, column.ClientSize.Width, 106);
        savedPanel.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
        column.Controls.Add(savedPanel);
        TextAt(savedPanel, "静态代理已保存", 0, 3, 300, 28, 11F, true).ForeColor = Teal;
        environmentStatus = TextAt(savedPanel, "Claude Code 环境变量未设置", 0, 27,
            column.ClientSize.Width, 20, 8.5F, false);
        environmentStatus.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
        environmentStatus.Name = "claude-environment-status";
        environmentStatus.AccessibleName = "Claude Code 代理环境变量状态";
        editProxy.Text = "编辑代理地址";
        editProxy.FlatStyle = FlatStyle.Flat;
        editProxy.FlatAppearance.BorderColor = Line;
        editProxy.FlatAppearance.BorderSize = 1;
        editProxy.BackColor = Color.White;
        editProxy.SetBounds(0, 51, 128, 32);
        editProxy.Name = "edit-proxy";
        editProxy.AccessibleName = "编辑静态代理地址";
        editProxy.TabIndex = 3;
        editProxy.Click += (sender, args) =>
        {
            showProxy.Checked = false;
            LayoutState(true);
            proxy.Focus();
        };
        savedPanel.Controls.Add(editProxy);
        restoreEnvironment.AccessibleName = "恢复 Claude Code 代理环境变量";
        restoreEnvironment.FlatStyle = FlatStyle.Flat;
        restoreEnvironment.FlatAppearance.BorderColor = Line;
        restoreEnvironment.FlatAppearance.BorderSize = 1;
        restoreEnvironment.BackColor = Color.White;
        restoreEnvironment.SetBounds(Math.Max(136, column.ClientSize.Width - 145), 51, 145, 32);
        restoreEnvironment.Anchor = AnchorStyles.Top | AnchorStyles.Right;
        restoreEnvironment.Click += (sender, args) => RestoreClaudeEnvironment();
        savedPanel.Controls.Add(restoreEnvironment);
        proxy.Text = state.Proxy ?? "";
        guardStatus = TextAt(column, "熔断浏览 · 待开启", 0, PrivateMihomoRuntime.Available ? 344 : 352,
            column.ClientSize.Width, PrivateMihomoRuntime.Available ? 21 : 30, 9F, true);
        guardStatus.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
        guardStatus.Name = "guard-status";
        guardStatus.AccessibleName = "专用 Edge 熔断状态";
        guardedBrowse.SetBounds(0, 388, PrivateMihomoRuntime.Available ? 126 : 172, 36);
        guardedBrowse.Text = "开启熔断浏览";
        DesktopTheme.Style(guardedBrowse, false);
        guardedBrowse.Click += async (sender, args) => await OpenGuardedBrowser();
        column.Controls.Add(guardedBrowse);
        launchClaude.SetBounds(134, 388, 152, 36);
        DesktopTheme.Style(launchClaude, true);
        launchClaude.Click += async (sender, args) => await OpenManagedClaude(false);
        column.Controls.Add(launchClaude);
        launchDesktop.SetBounds(0, 480, 152, 36);
        DesktopTheme.Style(launchDesktop, false);
        launchDesktop.Click += async (sender, args) => await OpenManagedClaude(true);
        column.Controls.Add(launchDesktop);
        claudeStatus = TextAt(column, "Claude Code · 待启动", 0, 365, column.ClientSize.Width, 21, 9F, true);
        claudeStatus.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
        claudeStatus.Name = "managed-claude-status";
        testProxy.SetBounds(0, 436, 140, 36);
        localCleanup.SetBounds(148, 436, 143, 36);
        DesktopTheme.Style(testProxy, false);
        DesktopTheme.Style(localCleanup, false);
        testProxy.Click += (sender, args) => CheckStaticProxy();
        localCleanup.Click += (sender, args) => { using (var cleanup = new ClaudeCleanup()) cleanup.ShowDialog(this); };
        column.Controls.Add(testProxy);
        column.Controls.Add(localCleanup);
        guardIndicator.Tick += (sender, args) =>
        {
            if (managedClaude != null && managedClaude.Status != null)
            {
                var ended = managedClaude.Status;
                var product = managedDesktop ? "Claude Desktop" : "Claude Code";
                managedClaude = null;
                managedDesktop = false;
                Set(claudeStatus, ended == ManagedClaudeSession.Completed ? ended : product + " 已熔断 · " + ended,
                    ended == ManagedClaudeSession.Completed ? Muted : Warning);
                launchClaude.Text = "受保护启动 Claude";
                launchDesktop.Text = "受保护启动 Desktop";
                SetOverview(claudeOverview, ended == ManagedClaudeSession.Completed ? "已结束" : "已熔断",
                    ended == ManagedClaudeSession.Completed ? Muted : Warning);
                RecordActivity("Claude Code", ended == ManagedClaudeSession.Completed ? "正常结束" : "已熔断", ended);
                if (state.ProxyEnvironment == null)
                    Set(environmentStatus, "启动 Claude Code 时自动配置会话代理", Muted);
            }
            if (privateRuntime != null && !privateRuntime.IsRunning)
            {
                privateRuntime.Dispose();
                privateRuntime = null;
                SetOverview(proxyOverview, "已停止", Warning);
                SetOverview(upstreamOverview, "需复验", Warning);
                RecordActivity("本地代理", "已停止", "专用代理进程已退出。");
                if (apply.Enabled)
                {
                    Set(values[7], "代理已停止", Warning);
                    SetSummary("专用代理已退出", "可重新点击一键部署并检测。", Warning);
                }
            }
            var failure = guardedSession == null ? null : guardedSession.Failure;
            if (failure == null || guardStatus.Text.StartsWith("已熔断", StringComparison.Ordinal)) return;
            Set(guardStatus, "已熔断 · " + failure, Warning);
            RecordActivity("Edge", "已熔断", failure);
            guardedBrowse.Text = PrivateMihomoRuntime.Available ? "重新开启熔断浏览" : "重新校验并打开 Edge";
        };
        guardIndicator.Start();
    }

    private void BuildResultColumn(TableLayoutPanel body)
    {
        results.Dock = DockStyle.Fill;
        results.Margin = Padding.Empty;
        results.Name = "results-column";
        body.Controls.Add(results, 1, 0);
        TextAt(results, PrivateMihomoRuntime.Available ? "代理状态" : "检测结果", 0, 0, 135, 28, 13F, true);
        if (PrivateMihomoRuntime.Available) BuildProxyOverview();
        else TextAt(results, "Clash 出口、DNS 和 Windows 代理", 0, 31, 330, 23, 9F, false).ForeColor = Muted;
        summary.SetBounds(0, 58, results.ClientSize.Width, 88);
        summary.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
        summary.BackColor = TealLight;
        results.Controls.Add(summary);
        status = TextAt(summary, "待设置", 22, 12, summary.ClientSize.Width - 44, 25, 11F, true);
        status.BackColor = Color.Transparent;
        status.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
        detail = TextAt(summary, "", 22, 38, summary.ClientSize.Width - 44, 38, 9F, false);
        detail.BackColor = Color.Transparent;
        detail.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
        detail.Name = "status-detail";
        detail.TextAlign = ContentAlignment.TopLeft;
        detail.ForeColor = Muted;
        detail.AccessibleName = "设置详情";

        resultLegend = new Panel { Name = "result-legend" };
        resultLegend.SetBounds(0, 149, results.ClientSize.Width, 28);
        resultLegend.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
        results.Controls.Add(resultLegend);
        resultLegend.Controls.Add(new Panel
        {
            BackColor = Line, Left = 0, Top = 26, Width = results.ClientSize.Width, Height = 1,
            Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right
        });
        TextAt(resultLegend, "检测项目", 14, 0, 145, 23, 9F, false).ForeColor = Muted;
        TextAt(resultLegend, "实测结果", 163, 0, 145, 23, 9F, false).ForeColor = Muted;
        var rows = CommercialRouting.Hosts.Concat(PrivateMihomoRuntime.Available
            ? new[] { "专用 DNS 解析", "IPv4 · 经专用代理", "外部 DNS · 经专用代理", "专用代理监听" }
            : new[] { "Clash DNS 解析", "IPv4 · 经 Clash", "外部 DNS · 经 Clash", "Windows HTTPS 代理" }).ToArray();
        for (var i = 0; i < rows.Length; i++)
        {
            var isDiagnostic = i >= CommercialRouting.Hosts.Length + 1;
            var row = new Panel { BackColor = isDiagnostic ? TealLight : i % 2 == 0 ? Color.White : Color.FromArgb(242, 247, 245), Name = "result-row-" + i };
            row.SetBounds(0, 179 + 40 * i + (isDiagnostic ? 6 : 0), results.ClientSize.Width, 38);
            row.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            results.Controls.Add(row);
            resultRows[i] = row;
            TextAt(row, rows[i], 14, 0, 145, 38, 9F, true);
            values[i] = TextAt(row, "待检测", 163, 0, row.ClientSize.Width - 177, 38, 9F, false);
            values[i].Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            values[i].AccessibleName = rows[i] + "检测结果";
            values[i].ForeColor = Muted;
        }
    }

    private void BuildProxyOverview()
    {
        var strip = new TableLayoutPanel { ColumnCount = 3, RowCount = 1, Margin = Padding.Empty };
        strip.SetBounds(0, 34, results.ClientSize.Width, 25);
        strip.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
        for (var i = 0; i < 3; i++) strip.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F / 3));
        proxyOverview = AddOverview(strip, 0, "本地代理", "未启动");
        upstreamOverview = AddOverview(strip, 1, "固定出口", "待验证");
        claudeOverview = AddOverview(strip, 2, "Claude Code", "待启动");
        results.Controls.Add(strip);

        var overviewTab = new Button { Name = "connection-details-tab", Text = "检测明细" };
        var activityTab = new Button { Name = "run-activity-tab", Text = "运行记录" };
        overviewTab.SetBounds(results.ClientSize.Width - 174, 0, 83, 28);
        activityTab.SetBounds(results.ClientSize.Width - 83, 0, 83, 28);
        overviewTab.Anchor = activityTab.Anchor = AnchorStyles.Top | AnchorStyles.Right;
        DesktopTheme.Style(overviewTab, true);
        DesktopTheme.Style(activityTab, false);
        results.Controls.Add(overviewTab);
        results.Controls.Add(activityTab);
        activity = new RunActivityView();
        activity.SetBounds(0, 149, results.ClientSize.Width, results.ClientSize.Height - 149);
        activity.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
        activity.Visible = false;
        results.Controls.Add(activity);
        overviewTab.Click += (sender, args) => SelectActivity(false, overviewTab, activityTab);
        activityTab.Click += (sender, args) => SelectActivity(true, overviewTab, activityTab);
    }

    private Label AddOverview(TableLayoutPanel strip, int index, string name, string value)
    {
        var label = new Label { Dock = DockStyle.Fill, Text = name + " · " + value, Tag = name,
            ForeColor = Muted, Margin = new Padding(0, 0, 4, 0), TextAlign = ContentAlignment.MiddleLeft,
            Font = new Font(Font.FontFamily, 8.5F, FontStyle.Bold), Name = "proxy-overview-" + index };
        strip.Controls.Add(label, index, 0);
        return label;
    }

    private static void SetOverview(Label label, string value, Color color)
    {
        if (label != null) Set(label, label.Tag + " · " + value, color);
    }

    private void SelectActivity(bool show, Button overviewTab, Button activityTab)
    {
        resultLegend.Visible = !show;
        foreach (var row in resultRows) row.Visible = !show;
        activity.Visible = show;
        DesktopTheme.Style(overviewTab, !show);
        DesktopTheme.Style(activityTab, show);
    }

    private void RecordActivity(string step, string result, string description)
    {
        if (activity != null) activity.Record(step, result, description);
    }

    private void LayoutState(bool editProxyMode)
    {
        var activated = !String.IsNullOrWhiteSpace(state.Token);
        var needsCard = NeedsActivation;
        var showForm = needsCard || editProxyMode || String.IsNullOrWhiteSpace(state.Proxy);
        license.Text = trialPolicy != null ? "本机试用" : activated ? "已激活 · 绑定当前设备" : "未激活";
        license.ForeColor = HeaderMuted;
        formPanel.Visible = showForm;
        cardPanel.Visible = needsCard;
        proxyPanel.Visible = !needsCard;
        proxyPanel.Top = 0;
        savedPanel.Visible = !showForm;
        restoreEnvironment.Visible = state.ProxyEnvironment != null;
        if (!String.IsNullOrEmpty(environmentWarning))
        {
            environmentStatus.Text = environmentWarning;
            environmentStatus.ForeColor = Warning;
        }
        else if (state.ProxyEnvironment == null)
        {
            var managed = managedClaude != null && managedClaude.Status == null;
            environmentStatus.Text = PrivateMihomoRuntime.Available
                ? (managed ? "Claude Code 会话代理已设置" : "启动 Claude Code 时自动配置会话代理")
                : "Claude Code 代理环境变量未设置";
            environmentStatus.ForeColor = managed ? Teal : Muted;
        }
        else
        {
            try
            {
                var active = ClaudeProxyEnvironment.IsApplied(state.ProxyEnvironment, new RegistryUserProxyEnvironmentStore());
                environmentStatus.Text = active
                    ? "Claude Code → 127.0.0.1:" + state.ProxyEnvironment.MixedPort + " · 重启终端生效"
                    : "代理环境变量已变更 · 可重新设置或恢复";
                environmentStatus.ForeColor = active ? Teal : Warning;
            }
            catch (Exception)
            {
                environmentStatus.Text = "无法读取代理环境变量状态";
                environmentStatus.ForeColor = Warning;
            }
        }
        guardStatus.Visible = guardedBrowse.Visible = !needsCard;
        launchClaude.Visible = launchDesktop.Visible = claudeStatus.Visible = !needsCard && PrivateMihomoRuntime.Available;
        launchSettings.Visible = !needsCard && PrivateMihomoRuntime.Available;
        testProxy.Visible = !needsCard;
        localCleanup.Left = needsCard ? 0 : 148;
        configurationHeading.Text = needsCard ? "卡密激活" : "连接配置";
        intro.Text = needsCard ? "输入卖家提供的授权卡密。" : "日本静态代理 · HTTP / SOCKS5";
        apply.Text = needsCard ? "激活卡密" : "一键部署并检测";
        apply.AccessibleName = apply.Text;
        if (status.Text == "待设置") detail.Text = needsCard ? "激活后可配置静态代理。" : "尚未运行出口和 DNS 检测。";
    }

    private bool NeedsActivation { get { return trialPolicy == null && String.IsNullOrWhiteSpace(state.Token); } }

    private void EditClaudeLaunchSettings()
    {
        using (var dialog = new Form { Text = "Claude Code 启动配置", Font = Font, BackColor = Content,
            ClientSize = new Size(530, 294), FormBorderStyle = FormBorderStyle.FixedDialog, MaximizeBox = false,
            MinimizeBox = false, StartPosition = FormStartPosition.CenterParent, ShowInTaskbar = false })
        {
            TextAt(dialog, "Claude Code 程序", 22, 17, 310, 25, 11F, true);
            var executable = new TextBox { Name = "claude-settings-executable", ReadOnly = true,
                Text = state.ClaudeCodeExecutable ?? "", AccessibleName = "Claude Code 程序路径" };
            executable.SetBounds(22, 48, 371, 26);
            SetCue(executable, "自动查找原生安装、WinGet 和 npm");
            dialog.Controls.Add(executable);
            TextAt(dialog, "工作目录", 22, 87, 300, 25, 11F, true);
            var folder = new TextBox { Name = "claude-settings-folder", ReadOnly = true,
                Text = state.ClaudeCodeWorkingDirectory ?? "", AccessibleName = "Claude Code 工作目录" };
            folder.SetBounds(22, 118, 371, 26);
            SetCue(folder, "默认使用当前用户目录");
            dialog.Controls.Add(folder);
            var feedback = TextAt(dialog, "", 22, 156, 483, 65, 9F, false);
            feedback.ForeColor = Muted;
            var chooseExe = AddDialogButton(dialog, "选择程序", 405, 45, false);
            var chooseFolder = AddDialogButton(dialog, "选择目录", 405, 115, false);
            var reset = AddDialogButton(dialog, "恢复默认", 22, 239, false);
            var cancel = AddDialogButton(dialog, "取消", 304, 239, false);
            var save = AddDialogButton(dialog, "保存配置", 405, 239, true);
            save.Name = "claude-settings-save";
            cancel.DialogResult = DialogResult.Cancel;
            dialog.CancelButton = cancel;
            dialog.AcceptButton = save;
            Action refresh = () =>
            {
                if (!String.IsNullOrEmpty(executable.Text))
                    feedback.Text = "受保护启动将使用所选程序。";
                else
                    feedback.Text = ClaudeCodeLauncher.DiscoverExecutable() != null ? "已检测到 Windows Claude Code。"
                        : "尚未检测到 Claude Code。安装后可重新打开此窗口，或选择 claude.exe。";
                feedback.Text += "\r\n会话通过本地 HTTP 代理。组织托管设置优先，可用 /status 核对生效配置。";
                try
                {
                    if (ClaudeCodeLauncher.HasLocalManagedProxy())
                        feedback.Text = "检测到本机 Claude Code 托管代理配置。请联系管理员核对代理策略。";
                }
                catch (IOException error) { feedback.Text = error.Message; }
            };
            chooseExe.Click += (sender, args) =>
            {
                using (var pick = new OpenFileDialog { Title = "选择 Claude Code 程序", Filter = "Claude Code (claude.exe)|claude.exe",
                    CheckFileExists = true, DereferenceLinks = false })
                    if (pick.ShowDialog(dialog) == DialogResult.OK) { executable.Text = pick.FileName; refresh(); }
            };
            chooseFolder.Click += (sender, args) =>
            {
                using (var pick = new FolderBrowserDialog { Description = "选择 Claude Code 启动时打开的项目目录", ShowNewFolderButton = false })
                    if (pick.ShowDialog(dialog) == DialogResult.OK) folder.Text = pick.SelectedPath;
            };
            reset.Click += (sender, args) => { executable.Clear(); folder.Clear(); refresh(); };
            save.Click += (sender, args) =>
            {
                var oldExe = state.ClaudeCodeExecutable;
                var oldFolder = state.ClaudeCodeWorkingDirectory;
                try
                {
                    state.ClaudeCodeExecutable = executable.Text.Length == 0 ? null : ClaudeCodeLauncher.ResolveExecutable(executable.Text);
                    state.ClaudeCodeWorkingDirectory = folder.Text.Length == 0 ? null : ClaudeCodeLauncher.ResolveWorkingDirectory(folder.Text);
                    saveState();
                    RecordActivity("启动配置", "已保存", "下次受保护启动时使用此配置。");
                    dialog.DialogResult = DialogResult.OK;
                }
                catch (IOException error)
                {
                    state.ClaudeCodeExecutable = oldExe;
                    state.ClaudeCodeWorkingDirectory = oldFolder;
                    feedback.Text = error.Message;
                }
                catch (Exception)
                {
                    state.ClaudeCodeExecutable = oldExe;
                    state.ClaudeCodeWorkingDirectory = oldFolder;
                    feedback.Text = "配置保存失败，请重试。";
                }
            };
            refresh();
            dialog.ShowDialog(this);
        }
    }

    private static Button AddDialogButton(Form dialog, string label, int left, int top, bool primary)
    {
        var button = new Button { Text = label };
        button.SetBounds(left, top, 96, 32);
        DesktopTheme.Style(button, primary);
        dialog.Controls.Add(button);
        return button;
    }

    private void CheckStaticProxy()
    {
        using (var dialog = new Form { Text = "静态代理检测", Font = Font, BackColor = Content,
            ClientSize = new Size(475, 300), FormBorderStyle = FormBorderStyle.FixedDialog,
            MaximizeBox = false, MinimizeBox = false, StartPosition = FormStartPosition.CenterParent })
        {
            var address = formPanel.Visible ? proxy.Text : state.Proxy;
            ExitEndpoint endpoint;
            try { endpoint = ExitEndpoint.Parse(address); }
            catch (FormatException error)
            {
                RecordActivity("静态代理", "地址无效", "请重新检查静态代理地址和认证格式。");
                SetSummary("请检查静态代理", error.Message, Warning);
                return;
            }
            dialog.Controls.Add(new Label { Text = endpoint.ImportPreview, Bounds = new Rectangle(24, 18, 427, 38),
                Font = new Font(Font.FontFamily, 12F, FontStyle.Bold), TextAlign = ContentAlignment.MiddleLeft });
            dialog.Controls.Add(new Label { Text = "预期出口 IP", Bounds = new Rectangle(24, 63, 108, 29),
                TextAlign = ContentAlignment.MiddleLeft });
            var expected = new TextBox { Bounds = new Rectangle(136, 66, 191, 28), MaxLength = 64,
                AccessibleName = "预期出口 IP，可留空" };
            SetCue(expected, "可留空");
            if (state.GuardedProxyHash == LicenseClient.HexHash(endpoint.Address)) expected.Text = state.GuardedExit ?? "";
            dialog.Controls.Add(expected);
            var run = new Button { Text = "开始检测", Bounds = new Rectangle(336, 62, 115, 34) };
            DesktopTheme.Style(run, true);
            dialog.Controls.Add(run);
            var report = new TextBox { Name = "proxy-test-result", Multiline = true, ReadOnly = true,
                ScrollBars = ScrollBars.Vertical, BackColor = Color.White, Bounds = new Rectangle(24, 112, 427, 160) };
            dialog.Controls.Add(report);
            dialog.AcceptButton = run;
            run.Click += async (sender, args) =>
            {
                var target = StaticProxyCheck.Address(expected.Text);
                if (target == null && !String.IsNullOrWhiteSpace(expected.Text))
                { report.Text = "请输入有效的预期出口 IP。"; expected.Focus(); return; }
                run.Enabled = expected.Enabled = false;
                report.Text = "正在通过该静态代理请求 Cloudflare 和 ipify…";
                RecordActivity("静态代理", "检测中", "检查代理连通性和公网出口。");
                try
                {
                    var checkpoints = new System.Collections.Generic.List<string>();
                    var result = await StaticProxyCheck.Run(endpoint, target, checkpoints.Add);
                    foreach (var checkpoint in checkpoints)
                        RecordActivity("静态代理", checkpoint.StartsWith("代理主机 DNS", StringComparison.Ordinal) ? "连接检查" : "公网测点", checkpoint);
                    if (!dialog.IsDisposed) report.Text = result;
                }
                catch (Exception)
                {
                    RecordActivity("静态代理", "检测未完成", "请核对代理地址后重试。");
                    if (!dialog.IsDisposed) report.Text = "检测未完成，请检查代理地址后重试。";
                }
                finally { if (!dialog.IsDisposed) run.Enabled = expected.Enabled = true; }
            };
            dialog.Shown += (sender, args) => run.PerformClick();
            dialog.ShowDialog(this);
        }
    }
    private static bool IsLocalActivation
    {
        get { return Assembly.GetExecutingAssembly().GetManifestResourceInfo("local-demo") != null; }
    }

    private async Task OpenGuardedBrowser()
    {
        if (guardedSession != null && guardedSession.Failure == null)
        {
            guardedSession.Dispose();
            guardedSession = null;
            Set(guardStatus, "已断开 · 专用 Edge 连接已关闭", Warning);
            RecordActivity("Edge", "已断开", "专用浏览代理已关闭。");
            guardedBrowse.Text = "开启熔断浏览";
            return;
        }
        if (guardedSession != null) { guardedSession.Dispose(); guardedSession = null; }
        var editMode = formPanel.Visible;
        var address = editMode ? proxy.Text : state.Proxy;
        guardedBrowse.Enabled = false;
        apply.Enabled = false;
        formPanel.Enabled = false;
        savedPanel.Enabled = false;
        Set(guardStatus, "正在校验出口和 DNS", Ink);
        try
        {
            var endpoint = ExitEndpoint.Parse(address);
            var edge = BrowserSettings.EdgePath();
            var data = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetworkSettings-Claude-Sales");
            var profile = ClaudeCleanup.GuardedEdgeProfile(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));
            var proxyHash = LicenseClient.HexHash(endpoint.Address);
            var expected = state.GuardedProxyHash == proxyHash ? state.GuardedExit : null;
            guardedSession = await Task.Run(() =>
            {
                BrowserSettings.RequireClosed(profile);
                var policy = trialPolicy;
                if (policy == null) using (var client = new LicenseClient()) policy = client.Check(state.Token);
                if (PrivateMihomoRuntime.Available)
                    return GuardedSession.Start(PrivateMihomoRuntime.Start(endpoint, policy), expected);
                return GuardedSession.Start(ClashProfile.CorePath(), Path.Combine(data, "GuardedCore"), endpoint, policy, expected);
            });
            var browserProbe = await Task.Run(() => BrowserProbe.Run(
                edge, guardedSession.Port, "en-US", "Arial", true, null,
                latencyOnly: true, fullLatency: true, configuredProfile: profile));
            if (!BrowserProbe.IsSafeForProtectedBrowser(browserProbe.rtc))
                throw new IOException("浏览器 WebRTC 检测未通过，已阻止打开 Edge。请检查代理和浏览器网络设置。");
            RecordActivity("Edge", "环境检测通过", "ICE " + browserProbe.rtc.total + " 个候选，公网 UDP 0 个，语言 " +
                (browserProbe.language ?? "未知") + "，时区 " + (browserProbe.zone ?? "未知") + "。" );
            var previousProxy = state.Proxy;
            var previousHash = state.GuardedProxyHash;
            var previousExit = state.GuardedExit;
            state.Proxy = endpoint.Address;
            state.GuardedProxyHash = proxyHash;
            state.GuardedExit = guardedSession.Exit;
            try { saveState(); }
            catch (Exception)
            {
                state.Proxy = previousProxy;
                state.GuardedProxyHash = previousHash;
                state.GuardedExit = previousExit;
                throw new IOException("无法保存专用出口设置。");
            }
            if (guardedSession.Failure != null) throw new IOException(guardedSession.Failure);
            var arguments = GuardedSession.BrowserArguments(profile, guardedSession.Port, "https://claude.ai/");
            using (var browser = Process.Start(new ProcessStartInfo(edge, arguments) { UseShellExecute = false })) { }
            Set(guardStatus, "保护中 · JP · " + guardedSession.Exit, Teal);
            RecordActivity("Edge", "保护中", "会话已通过固定出口与 DNS 校验。");
            guardedBrowse.Text = "断开熔断浏览";
            showProxy.Checked = false;
            editMode = false;
            if (trialPolicy == null)
            {
                try
                {
                    await Task.Run(() => { using (var client = new LicenseClient()) client.RegisterProxy(state.Token, endpoint); });
                }
                catch (IOException) { SetSummary("代理地址待同步", "熔断已开启，授权服务暂未记录代理地址。", Warning); }
            }
        }
        catch (InvalidLicenseException error)
        {
            state.Token = null;
            try { saveState(); }
            catch (Exception) { }
            SetSummary("需要激活", error.Message, Warning);
        }
        catch (Exception error)
        {
            if (guardedSession != null) { guardedSession.Dispose(); guardedSession = null; }
            Set(guardStatus, "熔断浏览 · 已阻止连接", Warning);
            RecordActivity("Edge", "启动失败", "专用浏览代理未建立。");
            SetSummary("未开启熔断浏览", error is IOException || error is FormatException ? error.Message :
                PrivateMihomoRuntime.Available ? "请检查 Edge 和专用代理。" : "请检查 Edge、Clash Verge Rev 和当前网络。", Warning);
            guardedBrowse.Text = "开启熔断浏览";
        }
        finally
        {
            LayoutState(editMode);
            guardedBrowse.Enabled = true;
            apply.Enabled = true;
            formPanel.Enabled = true;
            savedPanel.Enabled = true;
        }
    }

    private async Task OpenManagedClaude(bool forceDesktop)
    {
        if (managedClaude != null)
        {
            var product = managedDesktop ? "Claude Desktop" : "Claude Code";
            managedClaude.Dispose();
            managedClaude = null;
            managedDesktop = false;
            Set(claudeStatus, product + " · 已停止", Muted);
            SetOverview(claudeOverview, "已停止", Muted);
            RecordActivity(product, "手动停止", "已关闭会话及其专用代理。");
            launchClaude.Text = "受保护启动 Claude";
            launchDesktop.Text = "受保护启动 Desktop";
            if (state.ProxyEnvironment == null)
                Set(environmentStatus, "启动 Claude Code 时自动配置会话代理", Muted);
            return;
        }
        if (!apply.Enabled) return;
        var editMode = formPanel.Visible;
        var address = editMode ? proxy.Text : state.Proxy;
        var token = state.Token;
        launchSettings.Enabled = launchClaude.Enabled = launchDesktop.Enabled = guardedBrowse.Enabled = formPanel.Enabled = savedPanel.Enabled = apply.Enabled = false;
        Set(claudeStatus, "Claude Code · 正在校验固定出口和 DNS", Ink);
        SetOverview(claudeOverview, "校验中", Ink);
        RecordActivity("Claude Code", "启动检查", "检查程序路径、工作目录、固定出口和 DNS。");
        var launchedDesktop = forceDesktop;
        try
        {
            var endpoint = ExitEndpoint.Parse(address);
            var hash = LicenseClient.HexHash(endpoint.Address);
            var expected = state.GuardedProxyHash == hash ? state.GuardedExit : null;
            var configuredExe = state.ClaudeCodeExecutable;
            var configuredFolder = state.ClaudeCodeWorkingDirectory;
            managedClaude = await Task.Run(() =>
            {
                var desktop = forceDesktop;
                string executable;
                try
                {
                    executable = desktop ? ClaudeCodeLauncher.ResolveDesktopExecutable(null) :
                        ClaudeCodeLauncher.ResolveExecutable(configuredExe);
                }
                catch (IOException)
                {
                    if (desktop || !String.IsNullOrWhiteSpace(configuredExe)) throw;
                    executable = ClaudeCodeLauncher.ResolveDesktopExecutable(null);
                    desktop = true;
                }
                launchedDesktop = desktop;
                var workingDirectory = ClaudeCodeLauncher.ResolveWorkingDirectory(configuredFolder);
                if (ClaudeCodeLauncher.HasLocalManagedProxy())
                    throw new IOException("检测到 Claude Code 托管代理配置，请联系管理员核对策略后再启动。");
                var policy = trialPolicy;
                if (policy == null) using (var client = new LicenseClient()) policy = client.Check(token);
                var guard = GuardedSession.Start(PrivateMihomoRuntime.Start(endpoint, policy), expected);
                var claudeConfigDirectory = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".claude");
                return ManagedClaudeSession.Start(guard,
                    (port, release) => desktop
                        ? ClaudeDesktopLauncher.Start(executable, new Uri("http://127.0.0.1:" + port), workingDirectory, release)
                        : ProtectedClaudeLauncher.Start(executable, workingDirectory,
                            claudeConfigDirectory, port, release));
            });
            managedDesktop = launchedDesktop;

            var previousProxy = state.Proxy;
            var previousHash = state.GuardedProxyHash;
            var previousExit = state.GuardedExit;
            state.Proxy = endpoint.Address;
            state.GuardedProxyHash = hash;
            state.GuardedExit = managedClaude.Exit;
            try { saveState(); }
            catch (Exception)
            {
                state.Proxy = previousProxy;
                state.GuardedProxyHash = previousHash;
                state.GuardedExit = previousExit;
                throw new IOException("无法保存固定出口，已停止本次 Claude Code 会话。");
            }
            editMode = false;
            showProxy.Checked = false;
            if (managedClaude.Status == null)
            {
                Set(claudeStatus, (managedDesktop ? "Claude Desktop" : "Claude Code") + " 保护中 · JP · " + managedClaude.Exit, Teal);
                SetOverview(claudeOverview, "保护中", Teal);
                RecordActivity("Claude Code", "保护中", "代理端口 127.0.0.1:" + managedClaude.ProxyPort +
                    "。按 /status 查看 Claude Code 采用的代理。");
                launchClaude.Text = managedDesktop ? "停止 Claude" : "停止 Claude Code";
                launchDesktop.Text = managedDesktop ? "停止 Desktop" : "受保护启动 Desktop";
            }
            if (trialPolicy == null)
            {
                try
                {
                    await Task.Run(() => { using (var client = new LicenseClient()) client.RegisterProxy(token, endpoint); });
                }
                catch (IOException) { SetSummary("代理地址待同步", "授权服务暂未记录代理地址。", Warning); }
            }
        }
        catch (InvalidLicenseException error)
        {
            state.Token = null;
            try { saveState(); }
            catch (Exception) { }
            SetSummary("需要激活", error.Message, Warning);
            Set(claudeStatus, "Claude · 启动未通过", Warning);
            SetOverview(claudeOverview, "需激活", Warning);
            RecordActivity("Claude Code", "需激活", "授权校验未通过。");
        }
        catch (Exception error)
        {
            if (managedClaude != null) { managedClaude.Dispose(); managedClaude = null; }
            Set(claudeStatus, "Claude · 启动未通过", Warning);
            SetOverview(claudeOverview, "启动失败", Warning);
            RecordActivity("Claude Code", "启动失败", "查看代理状态中的失败原因。");
            SetSummary("Claude Code 会话未建立", error is IOException || error is FormatException ?
                error.Message : "请检查 Windows 原生版 Claude Code 和专用代理。", Warning);
            launchClaude.Text = "受保护启动 Claude";
            launchDesktop.Text = "受保护启动 Desktop";
        }
        finally
        {
            LayoutState(editMode);
            launchSettings.Enabled = launchClaude.Enabled = launchDesktop.Enabled = guardedBrowse.Enabled = formPanel.Enabled = savedPanel.Enabled = apply.Enabled = true;
        }
    }

    private async Task ActivateCard()
    {
        var code = card.Text.Trim();
        if (!LicenseClient.IsCardFormat(code))
        {
            SetSummary("需要卡密", "请输入完整的 16 位卡密或旧版 NS- 卡密。", Warning);
            card.Focus();
            return;
        }
        apply.Enabled = false;
        formPanel.Enabled = false;
        apply.Text = "正在激活…";
        SetSummary("正在校验卡密", "正在连接授权服务。", Ink);
        try
        {
            state.Token = await Task.Run(() =>
            {
                using (var client = new LicenseClient()) return client.Activate(code);
            });
            try { saveState(); }
            catch
            {
                state.Token = null;
                throw new IOException("授权无法保存，请检查当前 Windows 用户的文件权限后重试。");
            }
            card.Clear();
            SetSummary("卡密已激活", "填写静态代理地址，然后点击「一键部署并检测」。", Teal);
        }
        catch (Exception error)
        {
            var message = error is IOException || error is FormatException ? error.Message : "激活失败，请重试。";
            SetSummary("激活未完成", message, Warning);
        }
        finally
        {
            LayoutState(false);
            formPanel.Enabled = true;
            apply.Enabled = true;
            if (NeedsActivation) card.Focus();
            else if (proxy.Visible) proxy.Focus();
            else apply.Focus();
        }
    }

    private async Task Apply()
    {
        var address = formPanel.Visible ? proxy.Text : state.Proxy;
        var editProxyMode = formPanel.Visible;
        apply.Enabled = false;
        guardedBrowse.Enabled = false;
        launchClaude.Enabled = launchDesktop.Enabled = false;
        formPanel.Enabled = false;
        savedPanel.Enabled = false;
        apply.Text = "正在部署…";
        foreach (var value in values) Set(value, "检测中…", Muted);
        try
        {
            var endpoint = ExitEndpoint.Parse(address);
            var policy = trialPolicy;
            if (policy == null)
            {
                SetSummary("正在校验授权", "正在获取服务端分流策略。", Ink);
                policy = await Task.Run(() =>
                {
                    using (var client = new LicenseClient()) return client.Check(state.Token);
                });
            }
            SetSummary("正在部署并检测", "加载固定出口，逐项核验连接和 DNS。", Ink);
            if (PrivateMihomoRuntime.Available)
            {
                editProxyMode = !await ApplyPrivate(endpoint, policy);
                return;
            }
            var result = await Task.Run(() => new CommercialRouting().Apply(endpoint, policy, state.Proxy));
            var multipleJapaneseExits = ShowRouteResults(result);
            if (result.CanKeepConfiguration)
            {
                var windowsProxy = ReadWindowsProxy(result.MixedPort);
                Set(values[7], windowsProxy.Item1, windowsProxy.Item2 ? Teal : Warning);
                var old = state.Proxy;
                state.Proxy = endpoint.Address;
                try { saveState(); }
                catch (Exception error)
                {
                    state.Proxy = old;
                    throw new IOException("Clash 已应用配置，代理地址保存失败。下次需要重新输入。", error);
                }
                environmentWarning = null;
                string environmentError = null;
                try
                {
                    ClaudeProxyEnvironment.Apply(state.ProxyEnvironment, result.MixedPort,
                        new RegistryUserProxyEnvironmentStore(), SaveProxyEnvironmentSnapshot);
                }
                catch (Exception error)
                {
                    environmentWarning = "代理环境变量设置失败";
                    environmentError = error.Message;
                    SetSummary("Clash 已部署 · 环境设置失败", error.Message, Warning);
                }
                showProxy.Checked = false;
                card.Clear();
                editProxyMode = false;
                var registered = true;
                if (trialPolicy == null)
                {
                    try
                    {
                        await Task.Run(() =>
                        {
                            using (var client = new LicenseClient()) client.RegisterProxy(state.Token, endpoint);
                        });
                    }
                    catch (IOException) { registered = false; }
                }
                if (!registered)
                    SetSummary("部署完成 · 代理地址待同步", "代理地址未同步到服务端。可再次点击部署重试。", Warning);
                else if (result.DiagnosticIpv4 == null)
                    SetSummary("部署完成 · 外部检测未运行", "升级授权服务端后可复测 IPv4 和 DNS 测点。", Warning);
                else if (result.DiagnosticIpv4.Contains("\r\n"))
                    SetSummary("部署完成 · IPv4 测点不一致", "IP.cn 和 Cloudflare 返回了不同地址。请查看两项实测值。", Warning);
                else if (!result.DiagnosticIpv4Matches || !result.DiagnosticDnsVerified)
                    SetSummary("部署完成 · 外部检测待核对", "请查看经 Clash 转发的 IPv4 和 DNS 测点结果。", Warning);
                else if (result.ConsolePending)
                    SetSummary("部署完成 · 控制台待验证", "三个域名出口已匹配，控制台连接仍待验证。", Warning);
                else if (!windowsProxy.Item2)
                    SetSummary("部署完成 · Windows 代理待核对", "Clash 专属出口已匹配。请查看 Windows HTTPS 代理结果。", Warning);
                else SetSummary("部署完成 · Clash 检测通过", result.RuleCount + " 条专属规则，4 个域名经同一日本出口。", Teal);
                if (!String.IsNullOrEmpty(environmentWarning))
                    SetSummary("Clash 已部署 · 环境设置失败", environmentError, Warning);
            }
            else
            {
                editProxyMode = true;
                SetSummary(result.RestoredPrevious ? "部署未通过 · 已恢复上次配置" : "部署未通过 · 已恢复订阅配置",
                    !result.Dns ? "Clash DNS 未解析 " + result.DnsFailures[0] + "，请核对静态代理及 DNS。" :
                    multipleJapaneseExits ? "检测到多个日本出口。请检查静态代理是否固定。" :
                    "请查看失败项，核对代理连通性及出口地区。", Warning);
            }
        }
        catch (InvalidLicenseException error)
        {
            state.Token = null;
            var message = error.Message;
            try { saveState(); }
            catch (Exception) { message += " 无法保存本机授权状态。"; }
            SetSummary("需要激活", message, Warning);
            editProxyMode = true;
        }
        catch (Exception error)
        {
            SetSummary("操作未完成", error is IOException || error is FormatException ? error.Message :
                PrivateMihomoRuntime.Available ? "请查看专用代理组件和本机网络。" :
                "请确认 Clash Verge Rev 正在运行，且当前订阅可以读取。", Warning);
            if (error is FormatException)
            {
                editProxyMode = true;
                RecordActivity("代理配置", "地址无效", "请重新检查静态代理地址和认证格式。");
            }
        }
        finally
        {
            if (PrivateMihomoRuntime.Available && values[7].Text == "检测中…") ShowPrivateListener();
            foreach (var value in values.Where(value => value.Text == "检测中…")) Set(value, "未检测", Muted);
            if (!String.IsNullOrWhiteSpace(state.Token)) card.Clear();
            LayoutState(editProxyMode);
            formPanel.Enabled = true;
            savedPanel.Enabled = true;
            apply.Enabled = true;
            guardedBrowse.Enabled = true;
            launchClaude.Enabled = launchDesktop.Enabled = true;
            if (card.Visible && String.IsNullOrWhiteSpace(state.Token)) card.Focus();
            else if (proxy.Visible && status.ForeColor == Warning) proxy.Focus();
            else apply.Focus();
        }
    }

    private bool ShowRouteResults(CommercialRouting.Result result)
    {
        var multipleJapaneseExits = result.Traces.Where(trace => trace.StartsWith("JP · ", StringComparison.Ordinal)).Distinct().Count() > 1;
        for (var i = 0; i < result.Traces.Length; i++)
            Set(values[i], result.Traces[i], !multipleJapaneseExits && result.Traces[i].StartsWith("JP · ", StringComparison.Ordinal) ? Teal : Warning);
        Set(values[4], result.Dns ? "4 个域名解析通过" : (CommercialRouting.Hosts.Length - result.DnsFailures.Length) +
            "/4 通过 · " + result.DnsFailures[0] + (result.DnsFailures.Length > 1 ? " 等失败" : " 失败"), result.Dns ? Teal : Warning);
        var diagnosticIpv4 = result.DiagnosticIpv4 ?? "需更新服务端策略";
        var diagnosticHeadline = diagnosticIpv4.Split(new[] { "\r\n" }, StringSplitOptions.None)[0];
        Set(values[5], diagnosticHeadline, result.DiagnosticIpv4Matches ? Teal : Warning);
        values[5].AccessibleDescription = diagnosticIpv4;
        diagnosticToolTip.SetToolTip(values[5], diagnosticIpv4);
        if (result.DiagnosticIpv4 != null)
            RecordActivity("出口元数据", "已读取", result.DiagnosticIpv4);
        Set(values[6], result.DiagnosticDns ?? "需更新服务端策略", result.DiagnosticDnsVerified ? Teal : Warning);
        return multipleJapaneseExits;
    }

    private void ShowPrivateListener()
    {
        var running = privateRuntime != null && privateRuntime.IsRunning;
        Set(values[7], running ? "127.0.0.1:" + privateRuntime.Port : "代理未启动", running ? Teal : Muted);
        SetOverview(proxyOverview, running ? "运行中" : "未启动", running ? Teal : Muted);
    }

    private async Task<bool> ApplyPrivate(ExitEndpoint endpoint, RoutingPolicy policy)
    {
        SetOverview(upstreamOverview, "验证中", Ink);
        RecordActivity("本地代理", "正在部署", "启动独立监听并检验固定出口。");
        PrivateMihomoRuntime candidate = null;
        try
        {
            candidate = await Task.Run(() => PrivateMihomoRuntime.Start(endpoint, policy));
            RecordActivity("本地代理", "监听就绪", "运行时与本地监听归属已确认，正在核验出口。");
            var routing = new CommercialRouting(candidate.Send, CommercialRouting.Probe, CommercialRouting.FetchDiagnostic);
            var result = await Task.Run(() => routing.Verify(policy, candidate.Port));
            ShowRouteResults(result);
            if (!result.CanKeepConfiguration)
            {
                SetOverview(upstreamOverview, "验证失败", Warning);
                RecordActivity("固定出口", "未通过", "请查看本次检测明细中的出口和 DNS 结果。");
                SetSummary("专用代理未通过出口校验", privateRuntime == null || !privateRuntime.IsRunning
                    ? "请核对上游地址、认证和固定出口。"
                    : "现有专用代理仍在运行。请核对新的上游地址、认证和固定出口。", Warning);
                return false;
            }
            if (!candidate.IsRunning) throw new IOException("专用代理已退出。");
            var oldAddress = state.Proxy;
            state.Proxy = endpoint.Address;
            try { saveState(); }
            catch (Exception) { state.Proxy = oldAddress; throw new IOException("代理地址保存失败，请重试。"); }

            var previous = privateRuntime;
            privateRuntime = candidate;
            candidate = null;
            if (previous != null) previous.Dispose();
            ShowPrivateListener();
            var allChecksPassed = result.DiagnosticIpv4Matches && result.DiagnosticDnsVerified && !result.ConsolePending;
            SetOverview(upstreamOverview, allChecksPassed ? "已验证" : "部分待核对", allChecksPassed ? Teal : Warning);
            RecordActivity("固定出口", allChecksPassed ? "已验证" : "部分待核对",
                "本次检测结果可在检测明细中逐项查看。");
            showProxy.Checked = false;
            if (trialPolicy == null)
            {
                try
                {
                    await Task.Run(() => { using (var client = new LicenseClient()) client.RegisterProxy(state.Token, endpoint); });
                }
                catch (IOException)
                {
                    RequirePrivateListener();
                    SetSummary("专用代理已启动 · 代理地址待同步", "可再次点击部署同步代理地址。", Warning);
                    return true;
                }
            }
            RequirePrivateListener();
            if (!allChecksPassed)
                SetSummary("专用代理已启动 · 部分测点待核对", "请查看 IPv4、DNS 和控制台检测结果。", Warning);
            else SetSummary("专用代理已启动 · 出口校验通过", result.RuleCount + " 条专属规则，4 个域名经同一日本出口。", Teal);
            return true;
        }
        catch
        {
            SetOverview(upstreamOverview, "部署失败", Warning);
            RecordActivity("本地代理", "部署失败", "查看代理状态中的失败原因。");
            throw;
        }
        finally { if (candidate != null) candidate.Dispose(); }
    }

    private void RequirePrivateListener()
    {
        ShowPrivateListener();
        if (privateRuntime == null || !privateRuntime.IsRunning) throw new IOException("专用代理已退出，请重新部署。");
    }

    private void SaveProxyEnvironmentSnapshot(ClaudeProxyEnvironmentState next)
    {
        var previous = state.ProxyEnvironment;
        state.ProxyEnvironment = next;
        try { saveState(); }
        catch
        {
            state.ProxyEnvironment = previous;
            throw;
        }
    }

    private void RestoreClaudeEnvironment()
    {
        restoreEnvironment.Enabled = false;
        try
        {
            var result = ClaudeProxyEnvironment.Restore(state.ProxyEnvironment,
                new RegistryUserProxyEnvironmentStore(), SaveProxyEnvironmentSnapshot);
            environmentWarning = null;
            LayoutState(false);
            SetSummary("Claude Code 环境已恢复", "恢复 " + result.RestoredCount + " 项，保留 " +
                result.PreservedCount + " 项后来手动修改的环境变量。", Teal);
        }
        catch (Exception error)
        {
            environmentWarning = "代理环境变量恢复失败";
            LayoutState(false);
            SetSummary("环境恢复未完成", error.Message, Warning);
        }
        finally { restoreEnvironment.Enabled = true; }
    }

    private static Tuple<string, bool> ReadWindowsProxy(int port)
    {
        try
        {
            using (var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings"))
            {
                if (key == null) return Tuple.Create("未找到 Windows 代理设置", false);
                return CheckWindowsProxy(port, Object.Equals(key.GetValue("ProxyEnable"), 1),
                    key.GetValue("ProxyServer") as string, key.GetValue("ProxyOverride") as string,
                    !String.IsNullOrWhiteSpace(key.GetValue("AutoConfigURL") as string));
            }
        }
        catch (System.Security.SecurityException) { return Tuple.Create("无法读取 Windows 代理", false); }
        catch (UnauthorizedAccessException) { return Tuple.Create("无法读取 Windows 代理", false); }
        catch (IOException) { return Tuple.Create("无法读取 Windows 代理", false); }
    }

    internal static Tuple<string, bool> CheckWindowsProxy(int port, bool manual, string server, string bypass, bool hasPac)
    {
        if (hasPac) return Tuple.Create("已配置 PAC · 浏览器路径待验证", false);
        if (!manual || String.IsNullOrWhiteSpace(server)) return Tuple.Create("手动代理未启用", false);
        if (server.Contains("="))
            server = server.Split(';').Select(entry => entry.Trim()).FirstOrDefault(entry =>
                entry.StartsWith("https=", StringComparison.OrdinalIgnoreCase));
        if (server == null) return Tuple.Create("未配置手动 HTTPS 代理", false);
        if (server.StartsWith("https=", StringComparison.OrdinalIgnoreCase)) server = server.Substring(6).Trim();
        Uri address;
        if (!Uri.TryCreate(server.Contains("://") ? server : "http://" + server, UriKind.Absolute, out address) ||
            address.Scheme != "http" || !address.IsLoopback || address.Port != port || address.UserInfo.Length != 0 ||
            address.PathAndQuery != "/" || address.Fragment.Length != 0)
            return Tuple.Create("手动 HTTPS 代理与 Clash 端口不匹配", false);
        var domains = CommercialRouting.Hosts.Concat(new[] { "2026.ip138.com", "my.ip.cn", "ip.net.coffee" });
        foreach (var entry in (bypass ?? "").Split(';').Select(value => value.Trim()).Where(value => value.Length > 0))
        {
            var pattern = "^" + Regex.Escape(entry).Replace(@"\*", ".*") + "$";
            if (domains.Any(host => Regex.IsMatch(host, pattern, RegexOptions.IgnoreCase)))
                return Tuple.Create("代理例外包含检测域名", false);
        }
        return Tuple.Create("手动 HTTPS 代理匹配 · " + port, true);
    }

    private Label TextAt(Control parent, string value, int x, int y, int width, int height, float size, bool bold)
    {
        var label = new Label { Text = value, Font = new Font(Font.FontFamily, size, bold ? FontStyle.Bold : FontStyle.Regular),
            TextAlign = ContentAlignment.MiddleLeft, AutoEllipsis = false, AutoSize = false };
        label.SetBounds(x, y, width, height);
        parent.Controls.Add(label);
        return label;
    }

    private static void Set(Label label, string text, Color color) { label.Text = text; label.ForeColor = color; }

    private void SetSummary(string title, string message, Color color)
    {
        Set(status, title, color);
        detail.Text = message;
        summary.BackColor = color == Warning ? WarningLight : TealLight;
    }

    private static void SetCue(TextBox box, string cue)
    {
        const int SetCueBanner = 0x1501;
        box.HandleCreated += (sender, args) => SendMessage(box.Handle, SetCueBanner, new IntPtr(1), cue);
    }
}
