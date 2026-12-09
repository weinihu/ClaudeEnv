using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.VisualBasic.FileIO;
using Microsoft.Win32;

internal sealed class ClaudeCleanup : Form
{
    private readonly ListView files = new ListView { Name = "cleanup-results", Dock = DockStyle.Fill, View = View.Details,
        CheckBoxes = true, FullRowSelect = true, MultiSelect = true, HideSelection = false };
    private readonly Label summary = new Label { Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft,
        Text = "扫描常见的安装记录和用户目录。", ForeColor = DesktopTheme.Muted };
    private readonly Button apply = new Button { Name = "apply-cleanup", Text = "处理勾选项", Enabled = false, Width = 126, Height = 36 };
    private readonly Button scan = new Button { Name = "rescan-cleanup", Text = "重新扫描", Width = 104, Height = 36 };
    private readonly Button selectAll = new Button { Name = "select-cleanup", Text = "全选可处理项", Width = 126, Height = 36 };
    private readonly Button installed = new Button { Text = "已安装的应用", Width = 122, Height = 36 };
    private readonly string user = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
    private readonly string roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
    private readonly string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
    private bool busy;
    private bool scanReady;
    private readonly Dictionary<object, string> outcomes = new Dictionary<object, string>();

    internal ClaudeCleanup()
    {
        Text = "Claude 本机清理";
        StartPosition = FormStartPosition.CenterParent;
        Icon = Icon.ExtractAssociatedIcon(System.Reflection.Assembly.GetExecutingAssembly().Location);
        MinimumSize = new Size(750, 490);
        ClientSize = new Size(845, 524);
        Font = new Font("Microsoft YaHei UI", 9F);
        BackColor = DesktopTheme.Canvas;
        ForeColor = DesktopTheme.Ink;
        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 5, Padding = new Padding(24) };
        foreach (var height in new[] { 42, 69 }) layout.RowStyles.Add(new RowStyle(SizeType.Absolute, height));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 62));
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 54));
        layout.Controls.Add(new Label { Text = "清理 Claude 本机数据", Font = new Font(Font.FontFamily, 16F, FontStyle.Bold),
            Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft }, 0, 0);
        layout.Controls.Add(summary, 0, 1);
        files.Columns.Add("项目", 226);
        files.Columns.Add("处理结果", 192);
        files.Columns.Add("路径或卸载方式", 346);
        files.Resize += (sender, args) => files.Columns[2].Width = Math.Max(240,
            files.ClientSize.Width - files.Columns[0].Width - files.Columns[1].Width - SystemInformation.VerticalScrollBarWidth);
        files.ShowItemToolTips = true;
        layout.Controls.Add(files, 0, 2);
        var buttons = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.RightToLeft,
            Margin = Padding.Empty, Padding = new Padding(0, 10, 0, 0) };
        DesktopTheme.Style(apply, true);
        DesktopTheme.Style(scan, false);
        DesktopTheme.Style(installed, false);
        DesktopTheme.Style(selectAll, false);
        buttons.Controls.AddRange(new Control[] { apply, scan, selectAll, installed });
        layout.Controls.Add(buttons, 0, 4);
        var browserLinks = new FlowLayoutPanel { Dock = DockStyle.Fill, WrapContents = true, Margin = Padding.Empty,
            Padding = new Padding(0, 8, 0, 0) };
        var browserNote = new Label { Width = 660, Height = 23,
            Text = "浏览器站点数据 · 在对应浏览器和用户配置中搜索 claude.ai、claude.com 或 anthropic.com。" };
        browserLinks.Controls.Add(browserNote);
        browserLinks.SetFlowBreak(browserNote, true);
        AddBrowserLink(browserLinks, "Chrome 站点数据", @"Google\Chrome\Application\chrome.exe", "chrome://settings/content/all");
        AddBrowserLink(browserLinks, "Edge 隐私设置", @"Microsoft\Edge\Application\msedge.exe", "edge://settings/privacy");
        layout.Controls.Add(browserLinks, 0, 3);
        Controls.Add(layout);
        Shown += async (sender, args) => await RefreshList();
        scan.Click += async (sender, args) => await RefreshList();
        apply.Click += async (sender, args) => await ApplySelection();
        selectAll.Click += (sender, args) =>
        {
            var selectable = files.Items.Cast<ListViewItem>().Where(item => CanCheck(item.Tag)).ToArray();
            var newValue = selectable.Any(item => !item.Checked);
            foreach (var item in selectable) item.Checked = newValue;
            UpdateSelection();
        };
        installed.Click += (sender, args) =>
        {
            try { using (Process.Start(new ProcessStartInfo("ms-settings:appsfeatures") { UseShellExecute = true })) { } }
            catch (System.ComponentModel.Win32Exception) { summary.Text = "请在 Windows 设置中打开「应用 → 已安装的应用」。"; }
        };
        files.ItemCheck += (sender, args) =>
        {
            var item = files.Items[args.Index].Tag;
            if (args.NewValue == CheckState.Checked && !CanCheck(item))
                args.NewValue = CheckState.Unchecked;
            if (!busy) BeginInvoke(new Action(UpdateSelection));
        };
        FormClosing += (sender, args) => { if (busy && args.CloseReason == CloseReason.UserClosing) args.Cancel = true; };
    }

    private void AddBrowserLink(FlowLayoutPanel panel, string text, string relativePath, string url)
    {
        var link = new LinkLabel { Text = text, AutoSize = true, LinkColor = DesktopTheme.Accent, Margin = new Padding(3, 2, 18, 0) };
        link.LinkClicked += (sender, args) =>
        {
            var executable = new[] { Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86,
                Environment.SpecialFolder.LocalApplicationData }.Select(root => Path.Combine(Environment.GetFolderPath(root), relativePath))
                .FirstOrDefault(File.Exists);
            if (executable == null) { summary.Text = "未找到该浏览器。请在浏览器设置中打开站点数据页面。"; return; }
            try { using (Process.Start(new ProcessStartInfo(executable, url) { UseShellExecute = false })) { } }
            catch (System.ComponentModel.Win32Exception) { summary.Text = "浏览器设置未打开。请手动打开站点数据页面。"; }
        };
        panel.Controls.Add(link);
    }

    internal static Dictionary<string, string> Candidates(string profile, string appData, string localData)
    {
        return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            { Path.Combine(profile, ".claude"), "Claude Code 用户数据" },
            { Path.Combine(profile, ".claude.json"), "Claude Code 配置" },
            { Path.Combine(profile, @".local\bin\claude.exe"), "Claude Code 原生程序" },
            { Path.Combine(profile, @".local\share\claude"), "Claude Code 原生组件" },
            { Path.Combine(appData, "Claude"), "Claude Desktop 用户数据" },
            { Path.Combine(localData, "Claude-updater"), "Claude Desktop 更新缓存" },
            { Path.Combine(localData, "Claude"), "Claude Desktop 本机数据" },
            { Path.Combine(localData, "AnthropicClaude"), "Claude Desktop 旧版目录" },
            { GuardedEdgeProfile(localData), "专用 Edge 配置与站点数据" }
        };
    }

    internal static string GuardedEdgeProfile(string localData)
    { return Path.Combine(localData, @"NetworkSettings-Claude-Sales\GuardedEdge"); }

    private async Task RefreshList(object[] batch = null)
    {
        var selected = new HashSet<object>(files.CheckedItems.Cast<ListViewItem>().Select(item => item.Tag));
        scanReady = false;
        SetBusy(true);
        summary.Text = "正在扫描当前 Windows 用户和已安装程序…";
        try
        {
            var matches = await Task.Run(() =>
            {
                var paths = Candidates(user, roaming, local).Where(item => File.Exists(item.Key) || Directory.Exists(item.Key))
                    .ToDictionary(item => item.Key, item => item.Value);
                var applications = new HashSet<string>();
                foreach (var hive in new[] { Registry.CurrentUser, Registry.LocalMachine })
                foreach (var branch in new[] { @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                    @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall" })
                using (var uninstall = hive.OpenSubKey(branch))
                {
                    if (uninstall == null) continue;
                    foreach (var entry in uninstall.GetSubKeyNames())
                    using (var app = uninstall.OpenSubKey(entry))
                    {
                        var name = app == null ? null : app.GetValue("DisplayName") as string;
                        if (name == "Claude" || name == "Claude Desktop" || name == "Claude Code") applications.Add(name);
                    }
                }
                var packages = new List<Package>();
                if (Directory.Exists(Path.Combine(roaming, @"npm\node_modules\@anthropic-ai\claude-code")))
                {
                    packages.Add(Package.Npm);
                    applications.Remove("Claude Code");
                }
                if (Directory.Exists(Path.Combine(local, @"Microsoft\WinGet\Packages\Anthropic.ClaudeCode_Microsoft.Winget.Source_8wekyb3d8bbwe")))
                {
                    packages.Add(Package.WinGet);
                    applications.Remove("Claude Code");
                }
                var desktop = HasDesktopPackage();
                if (desktop == true)
                {
                    packages.Add(Package.Desktop);
                    applications.Remove("Claude");
                    applications.Remove("Claude Desktop");
                }
                return Tuple.Create(paths, applications, packages, desktop.HasValue);
            });
            if (batch != null)
                selected.ExceptWith(batch.Where(key => outcomes[key] == null));
            files.Items.Clear();
            foreach (var path in matches.Item1)
                AddResult(path.Value, path.Key, path.Key, selected);
            foreach (var app in matches.Item2)
                AddResult(app, "从「已安装的应用」卸载，再重新扫描", null, selected);
            foreach (var package in matches.Item3)
                AddResult(PackageName(package), "勾选后调用卸载器", package, selected);
            scanReady = true;
            var explanation = files.Items.Count == 0 ? "常见安装及用户目录中未发现清理项。" :
                "可同时勾选程序和文件。程序先卸载，文件移入回收站。";
            if (batch != null)
            {
                var present = new HashSet<object>(files.Items.Cast<ListViewItem>().Select(item => item.Tag));
                var confirmed = batch.Count(key => outcomes[key] == null && !present.Contains(key) &&
                    (matches.Item4 || !Equals(key, Package.Desktop)));
                explanation = "已确认完成 " + confirmed + " 项，待核对 " + (batch.Length - confirmed) + " 项。";
            }
            summary.Text = matches.Item4 ? explanation : explanation + "\r\nWindows 应用安装状态暂时无法核实。";
        }
        catch (IOException) { summary.Text = "无法完整扫描。请检查本机目录权限后重试。"; }
        catch (UnauthorizedAccessException) { summary.Text = "部分路径不可访问。请检查本机目录权限。"; }
        catch (System.Security.SecurityException) { summary.Text = "无法读取本机安装记录。"; }
        finally { SetBusy(false); }
    }

    private static bool CanCheck(object key)
    {
        return key is string || key is Package;
    }

    private void AddResult(string name, string details, object key, HashSet<object> selected)
    {
        string outcome;
        var status = key == null ? "需手动卸载" : outcomes.TryGetValue(key, out outcome) ?
            (outcome ?? "仍可检测到，请核对") : "待处理";
        var item = new ListViewItem(new[] { name, status, details }) { Tag = key, ToolTipText = status + "\r\n" + details };
        files.Items.Add(item);
        item.Checked = CanCheck(key) && selected.Contains(key);
    }

    private async Task ApplySelection()
    {
        var selected = files.CheckedItems.Cast<ListViewItem>().Select(item => item.Tag).ToArray();
        var packages = selected.OfType<Package>().Distinct().ToArray();
        var paths = selected.OfType<string>().ToArray();
        if (!scanReady || selected.Length == 0) return;
        if (MessageBox.Show(this, "将卸载 " + packages.Length + " 个程序，并把 " + paths.Length +
            " 个本机数据项目移入回收站。\r\n请先保存工作并退出 Claude。继续？",
            Text, MessageBoxButtons.OKCancel, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.OK) return;
        SetBusy(true);
        summary.Text = "正在处理勾选项…";
        try
        {
            var batch = await Task.Run(() => ProcessSelection(packages, paths));
            foreach (var entry in batch) outcomes[entry.Key] = entry.Value;
            await RefreshList(selected);
        }
        catch (Exception error)
        {
            if (!(error is IOException || error is UnauthorizedAccessException || error is System.Security.SecurityException ||
                error is System.ComponentModel.Win32Exception || error is InvalidOperationException)) throw;
            scanReady = false;
            summary.Text = "处理意外中断。请重新扫描以核对当前状态。";
        }
        finally { SetBusy(false); }
    }

    private Dictionary<object, string> ProcessSelection(Package[] packages, string[] paths)
    {
        foreach (var name in new[] { "Claude", "ClaudeCode" })
        {
            var processes = Process.GetProcessesByName(name);
            foreach (var process in processes) process.Dispose();
            if (processes.Length > 0)
                return packages.Cast<object>().Concat(paths).ToDictionary(key => key, key => "请先退出 Claude");
        }

        var allowed = Candidates(user, roaming, local);
        var edgeProfile = GuardedEdgeProfile(local);
        return ProcessBatch(packages, paths, Uninstall, path =>
        {
            if (!allowed.ContainsKey(path)) return "路径超出清理范围";
            return RecyclePath(path, path.Equals(edgeProfile, StringComparison.OrdinalIgnoreCase));
        });
    }

    internal static Dictionary<object, string> ProcessBatch(Package[] packages, string[] paths,
        Func<Package, string> uninstall, Func<string, string> recycle)
    {
        var results = new Dictionary<object, string>();
        foreach (var package in packages) results[package] = uninstall(package);
        var deferFiles = results.Values.Any(failure => failure != null);
        foreach (var path in paths)
            results[path] = deferFiles ? "等待程序卸载后重试" : recycle(path);
        return results;
    }

    internal static string RecyclePath(string path, bool isEdgeProfile)
    {
        try
        {
            var attributes = File.GetAttributes(path);
            if (isEdgeProfile && BrowserSettings.IsOpen(path)) return "请先关闭专用 Edge";
            if (!SafeTree(path)) return "路径不支持安全清理";
            if ((attributes & FileAttributes.Directory) != 0)
                FileSystem.DeleteDirectory(path, UIOption.OnlyErrorDialogs, RecycleOption.SendToRecycleBin, UICancelOption.ThrowException);
            else
                FileSystem.DeleteFile(path, UIOption.OnlyErrorDialogs, RecycleOption.SendToRecycleBin, UICancelOption.ThrowException);
            return null;
        }
        catch (FileNotFoundException) { return null; }
        catch (DirectoryNotFoundException) { return null; }
        catch (IOException) { return "文件占用或无法移动"; }
        catch (UnauthorizedAccessException) { return "没有访问权限"; }
        catch (OperationCanceledException) { return "已取消，文件保留"; }
        catch (System.Management.ManagementException) { return "无法确认专用 Edge 已关闭"; }
        catch (System.ComponentModel.Win32Exception) { return "Windows 无法移动文件"; }
    }

    private static string PowerShellPath()
    { return Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"); }

    private const string DesktopPackage = "Get-AppxPackage -Name Claude | Where-Object PackageFamilyName -eq 'Claude_pzs8sxrjxfjjc'";

    private static bool? HasDesktopPackage()
    {
        try
        {
            using (var process = Process.Start(new ProcessStartInfo(PowerShellPath(),
                "-NoProfile -NonInteractive -Command \"$ErrorActionPreference='Stop'; if (" + DesktopPackage + ") { exit 0 } else { exit 2 }\"")
                { UseShellExecute = false, CreateNoWindow = true }))
            {
                if (!process.WaitForExit(8000)) return null;
                if (process.ExitCode == 0) return true;
                return process.ExitCode == 2 ? (bool?)false : null;
            }
        }
        catch (System.ComponentModel.Win32Exception) { return null; }
    }

    internal enum Package { WinGet, Desktop, Npm }

    private static string PackageName(Package package)
    {
        switch (package)
        {
            case Package.WinGet: return "Claude Code · WinGet";
            case Package.Npm: return "Claude Code · npm";
            default: return "Claude Desktop · Windows 应用";
        }
    }

    private string Uninstall(Package package)
    {
        try
        {
            var winget = package == Package.WinGet;
            var executable = winget ? Path.Combine(local, @"Microsoft\WindowsApps\winget.exe") : PowerShellPath();
            var command = winget ? "uninstall --id Anthropic.ClaudeCode --exact --source winget --disable-interactivity" :
                "-NoProfile -NonInteractive -Command \"$ErrorActionPreference='Stop'; " + DesktopPackage +
                " | ForEach-Object { Remove-AppxPackage -Package $_.PackageFullName }\"";
            if (package == Package.Npm)
                command = "-NoProfile -NonInteractive -Command \"$ErrorActionPreference='Stop'; " +
                    "& (Get-Command npm.cmd -CommandType Application).Source uninstall --global '@anthropic-ai/claude-code'; exit $LASTEXITCODE\"";
            using (var process = Process.Start(new ProcessStartInfo(executable, command)
                { UseShellExecute = false, CreateNoWindow = true }))
            {
                if (!process.WaitForExit(60000)) return "卸载仍在运行";
                return process.ExitCode == 0 ? null : "卸载未完成，Windows 返回 " + process.ExitCode;
            }
        }
        catch (System.ComponentModel.Win32Exception) { return "无法启动卸载程序"; }
    }

    internal static bool SafeTree(string path)
    {
        var root = Path.GetPathRoot(path);
        if (!String.Equals(Path.GetFullPath(path), path, StringComparison.OrdinalIgnoreCase) ||
            !String.Equals(Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows)), root, StringComparison.OrdinalIgnoreCase))
            return false;
        for (var part = path; !String.Equals(part, root, StringComparison.OrdinalIgnoreCase); part = Path.GetDirectoryName(part))
            if ((File.GetAttributes(part) & FileAttributes.ReparsePoint) != 0) return false;
        var pending = new Stack<string>();
        if (Directory.Exists(path)) pending.Push(path);
        while (pending.Count > 0)
        foreach (var entry in Directory.EnumerateFileSystemEntries(pending.Pop()))
        {
            var attr = File.GetAttributes(entry);
            if ((attr & FileAttributes.ReparsePoint) != 0) return false;
            if ((attr & FileAttributes.Directory) != 0) pending.Push(entry);
        }
        return true;
    }

    private void SetBusy(bool value)
    {
        busy = value;
        files.Enabled = installed.Enabled = scan.Enabled = !value;
        UpdateSelection();
    }

    private void UpdateSelection()
    {
        var selected = files.CheckedItems.Count;
        var selectable = files.Items.Cast<ListViewItem>().Count(item => CanCheck(item.Tag));
        apply.Enabled = scanReady && !busy && selected > 0;
        apply.Text = selected > 0 ? "处理 " + selected + " 项" : "处理勾选项";
        selectAll.Enabled = scanReady && !busy && selectable > 0;
        selectAll.Text = selected > 0 && selected == selectable ? "取消全选" : "全选可处理项";
    }
}
