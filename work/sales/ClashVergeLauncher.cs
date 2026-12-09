using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using Microsoft.Win32;

internal static class ClashVergeLauncher
{
    private static readonly string ConfigPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
        "io.github.clash-verge-rev.clash-verge-rev", "clash-verge.yaml");

    internal static void EnsureReady()
    {
        if (IsRunning()) RememberRunningExecutable();
        else
        {
            var executable = FindExecutable();
            if (executable == null)
                throw new IOException("未找到 Clash Verge Rev。请安装并首次打开 Clash Verge Rev 后重试。");
            try { Process.Start(new ProcessStartInfo(executable) { UseShellExecute = true }); }
            catch (IOException error) { throw new IOException("无法启动 Clash Verge Rev，请手动打开后重试。", error); }
            catch (System.ComponentModel.Win32Exception error)
            { throw new IOException("无法启动 Clash Verge Rev，请手动打开后重试。", error); }
        }

        var deadline = DateTime.UtcNow.AddSeconds(45);
        while (DateTime.UtcNow < deadline)
        {
            if (File.Exists(ConfigPath))
            {
                try
                {
                    var response = Mihomo.SendLocal("GET", "/configs", null);
                    if (!String.IsNullOrWhiteSpace(response)) return;
                }
                catch (IOException) { }
                catch (TimeoutException) { }
                catch (UnauthorizedAccessException) { }
                catch (System.ComponentModel.Win32Exception) { }
            }
            Thread.Sleep(500);
        }
        throw File.Exists(ConfigPath)
            ? new IOException("Clash Verge Rev 已启动，但 Mihomo 内核尚未就绪。请确认已启用订阅和混合端口后重试。")
            : new IOException("Clash Verge Rev 已启动，但没有可用订阅配置。请先启用订阅后重试。");
    }

    internal static string FindExecutable()
    {
        var remembered = ReadRememberedExecutable();
        if (File.Exists(remembered)) return remembered;
        var appPath = ReadAppPath(Registry.CurrentUser) ?? ReadAppPath(Registry.LocalMachine);
        if (File.Exists(appPath)) return appPath;

        var uninstall = new[]
        {
            Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
            Registry.LocalMachine.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Uninstall")
        };
        foreach (var root in uninstall)
        {
            if (root == null) continue;
            using (root)
            {
                foreach (var name in root.GetSubKeyNames())
                {
                    using (var entry = root.OpenSubKey(name))
                    {
                        if (entry == null) continue;
                        var displayName = Convert.ToString(entry.GetValue("DisplayName"));
                        if (displayName == null || displayName.IndexOf("Clash Verge", StringComparison.OrdinalIgnoreCase) < 0)
                            continue;
                        var icon = ExecutableFromDisplayIcon(Convert.ToString(entry.GetValue("DisplayIcon")));
                        if (File.Exists(icon)) return icon;
                        var install = Convert.ToString(entry.GetValue("InstallLocation"));
                        var candidate = String.IsNullOrWhiteSpace(install) ? null : Path.Combine(install, "clash-verge.exe");
                        if (File.Exists(candidate)) return candidate;
                    }
                }
            }
        }

        var locations = new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs")
        };
        return locations.Select(folder => Path.Combine(folder, "Clash Verge", "clash-verge.exe"))
            .FirstOrDefault(File.Exists);
    }

    internal static string ExecutableFromDisplayIcon(string value)
    {
        if (String.IsNullOrWhiteSpace(value)) return null;
        value = Environment.ExpandEnvironmentVariables(value.Trim());
        if (value.StartsWith("\"", StringComparison.Ordinal))
        {
            var end = value.IndexOf('"', 1);
            return end > 1 ? value.Substring(1, end - 1) : null;
        }
        var suffix = value.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        return suffix < 0 ? value : value.Substring(0, suffix + 4).Trim();
    }

    private static bool IsRunning()
    {
        var processes = Process.GetProcessesByName("clash-verge");
        try { return processes.Length > 0; }
        finally { foreach (var process in processes) process.Dispose(); }
    }

    private static void RememberRunningExecutable()
    {
        foreach (var process in Process.GetProcessesByName("clash-verge"))
        {
            using (process)
            {
                try
                {
                    var executable = process.MainModule.FileName;
                    if (File.Exists(executable))
                    {
                        try
                        {
                            var path = RememberedPath();
                            Directory.CreateDirectory(Path.GetDirectoryName(path));
                            File.WriteAllText(path, executable);
                        }
                        catch (IOException) { }
                        catch (UnauthorizedAccessException) { }
                        return;
                    }
                }
                catch (System.ComponentModel.Win32Exception) { }
            }
        }
    }

    private static string ReadRememberedExecutable()
    {
        try { return File.ReadAllText(RememberedPath()).Trim(); }
        catch (IOException) { return null; }
        catch (UnauthorizedAccessException) { return null; }
    }

    private static string RememberedPath()
    {
        return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "NetworkSettings-Claude-Sales", "clash-verge-path.txt");
    }

    private static string ReadAppPath(RegistryKey hive)
    {
        using (var key = hive.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\App Paths\clash-verge.exe"))
            return Convert.ToString(key == null ? null : key.GetValue(null));
    }
}
