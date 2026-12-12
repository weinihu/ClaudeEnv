using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security;
using System.Web.Script.Serialization;
using Microsoft.Win32;

internal static class ClaudeCodeLauncher
{
    private const string ExecutableName = "claude.exe";
    private const string LoopbackBypass = "localhost,127.0.0.1,::1";
    private static readonly string[] TransportVariables = { "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY" };

    internal static bool HasLocalManagedProxy()
    {
        const string registryPath = @"SOFTWARE\Policies\ClaudeCode";
        try
        {
            using (var machine = Registry.LocalMachine.OpenSubKey(registryPath))
            using (var user = Registry.CurrentUser.OpenSubKey(registryPath))
            {
                if (HasManagedProxy(machine == null ? null : machine.GetValue("Settings") as string) ||
                    HasManagedProxy(user == null ? null : user.GetValue("Settings") as string)) return true;
            }
            var path = Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "ClaudeCode", "managed-settings.json");
            return path != null && File.Exists(path) && HasManagedProxy(File.ReadAllText(path));
        }
        catch (IOException) { throw new IOException("无法读取本机 Claude Code 托管配置。"); }
        catch (UnauthorizedAccessException) { throw new IOException("无法读取本机 Claude Code 托管配置。"); }
        catch (SecurityException) { throw new IOException("无法读取本机 Claude Code 托管配置。"); }
    }

    internal static bool HasManagedProxy(string settings)
    {
        if (String.IsNullOrWhiteSpace(settings)) return false;
        Dictionary<string, object> document;
        try { document = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(settings); }
        catch (ArgumentException) { return false; }
        catch (InvalidOperationException) { return false; }
        object environment;
        if (document == null || !document.TryGetValue("env", out environment)) return false;
        var variables = environment as Dictionary<string, object>;
        return variables != null && variables.Keys.Intersect(TransportVariables, StringComparer.OrdinalIgnoreCase).Any();
    }

    internal static string DiscoverExecutable()
    {
        var user = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var programs = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var winGet = Combine(local, "Microsoft", "WinGet");
        var path = Environment.GetEnvironmentVariable("PATH");
        return FindExecutable(Combine(user, ".local", "bin"), Combine(winGet, "Links"), Combine(winGet, "Packages"), null)
            ?? FindExecutable(null, Combine(programs, "WinGet", "Links"), Combine(programs, "WinGet", "Packages"), path)
            ?? FindNpmExecutable(new[] { Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "npm") }
                .Concat((path ?? "").Split(Path.PathSeparator)));
    }

    internal static string DiscoverDesktopExecutable()
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var programs = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        return FindDesktopExecutable(new[] {
            Combine(local, "AnthropicClaude"),
            Combine(local, "Programs", "Claude"),
            Combine(programs, "Claude"),
            Combine(programs, "Anthropic", "Claude")
        });
    }

    internal static string FindDesktopExecutable(IEnumerable<string> roots)
    {
        if (roots == null) return null;
        foreach (var root in roots)
        {
            var direct = ExistingDesktopExecutable(root);
            if (direct != null) return direct;
            if (!IsFullPath(root) || !Directory.Exists(root)) continue;
            try
            {
                foreach (var folder in Directory.GetDirectories(root, "app-*"))
                {
                    var executable = ExistingDesktopExecutable(folder);
                    if (executable != null) return executable;
                }
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
        return null;
    }

    internal static string ResolveDesktopExecutable(string configuredPath)
    {
        if (String.IsNullOrWhiteSpace(configuredPath))
        {
            var discovered = DiscoverDesktopExecutable();
            if (discovered == null) throw new IOException("未找到 Claude Desktop。请先安装 Claude Desktop。");
            return discovered;
        }
        if (!IsFullPath(configuredPath) || !String.Equals(Path.GetFileName(configuredPath), "Claude.exe", StringComparison.OrdinalIgnoreCase)
            || !File.Exists(configuredPath))
            throw new IOException("指定的 Claude Desktop 程序不可用。");
        return Path.GetFullPath(configuredPath);
    }

    internal static string FindNpmExecutable(IEnumerable<string> prefixes)
    {
        foreach (var entry in prefixes)
        {
            var prefix = (entry ?? "").Trim().Trim('"');
            if (!IsFullPath(prefix)) continue;
            var executable = ExistingExecutable(Path.Combine(prefix, "node_modules", "@anthropic-ai", "claude-code", "bin"));
            if (executable != null) return executable;
        }
        return null;
    }

    internal static string ResolveExecutable(string configuredPath)
    {
        if (String.IsNullOrWhiteSpace(configuredPath))
        {
            var discovered = DiscoverExecutable();
            if (discovered == null) throw new IOException("未找到 Claude Code。请安装 Windows 版或在启动配置中选择 claude.exe。");
            return discovered;
        }
        if (!IsFullPath(configuredPath) || !String.Equals(Path.GetFileName(configuredPath), ExecutableName, StringComparison.OrdinalIgnoreCase)
            || !File.Exists(configuredPath))
            throw new IOException("指定的 Claude Code 程序不可用。请重新选择 claude.exe，或清空路径以自动查找。");
        return Path.GetFullPath(configuredPath);
    }

    internal static string ResolveWorkingDirectory(string configuredPath)
    {
        var path = String.IsNullOrWhiteSpace(configuredPath)
            ? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) : configuredPath;
        if (!IsFullPath(path) || !Directory.Exists(path)) throw new IOException("Claude Code 工作目录不可用，请在启动配置中重新选择。");
        return Path.GetFullPath(path);
    }

    internal static string FindExecutable(string nativeFolder, string winGetLinks, string winGetPackages, string path)
    {
        var known = ExistingExecutable(nativeFolder) ?? ExistingExecutable(winGetLinks);
        if (known != null) return known;

        if (!String.IsNullOrEmpty(winGetPackages))
        {
            try
            {
                foreach (var folder in Directory.GetDirectories(winGetPackages, "Anthropic.ClaudeCode_*")
                    .OrderBy(value => value, StringComparer.OrdinalIgnoreCase))
                {
                    var executable = ExistingExecutable(folder);
                    if (executable != null) return executable;
                }
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }

        if (path == null) return null;
        foreach (var folder in path.Split(Path.PathSeparator))
        {
            var executable = ExistingExecutable(folder.Trim().Trim('"'));
            if (executable != null) return executable;
        }
        return null;
    }

    internal static ManagedProcessJob Start(string executable, Uri proxy, string workingDirectory, Action<Action> release = null)
    {
        if (!IsFullPath(executable) || !String.Equals(Path.GetFileName(executable), ExecutableName, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("请选择原生 Claude Code 的 claude.exe 完整路径。", "executable");
        if (!IsFullPath(workingDirectory) || !Directory.Exists(workingDirectory))
            throw new ArgumentException("Claude Code 的工作目录不可用。", "workingDirectory");

        IPAddress address;
        if (proxy == null || !proxy.IsAbsoluteUri || proxy.Scheme != Uri.UriSchemeHttp ||
            !IPAddress.TryParse(proxy.DnsSafeHost, out address) || !IPAddress.IsLoopback(address) ||
            proxy.Port < 1 || proxy.AbsolutePath != "/" || proxy.UserInfo.Length != 0 ||
            proxy.Query.Length != 0 || proxy.Fragment.Length != 0)
            throw new ArgumentException("Claude Code 保护会话需要本地 HTTP 代理地址。", "proxy");

        string proxyHost = address.AddressFamily == AddressFamily.InterNetworkV6 ? "[::1]" : address.ToString();
        string proxyUrl = "http://" + proxyHost + ":" + proxy.Port.ToString(CultureInfo.InvariantCulture);
        var settings = new Dictionary<string, string>
        {
            { "HTTP_PROXY", proxyUrl }, { "http_proxy", proxyUrl },
            { "HTTPS_PROXY", proxyUrl }, { "https_proxy", proxyUrl },
            { "NO_PROXY", LoopbackBypass }, { "no_proxy", LoopbackBypass },
            { "ALL_PROXY", "" }, { "all_proxy", "" }
        };
        // Claude's session settings take precedence over ordinary user and project environment settings.
        var json = new JavaScriptSerializer().Serialize(new { env = settings });
        // All interpolated data is a validated loopback IP and port. JSON adds no delimiters apart from quotes.
        var start = new ProcessStartInfo(Path.GetFullPath(executable), "--settings \"" + json.Replace("\"", "\\\"") + "\"")
        {
            UseShellExecute = false,
            WorkingDirectory = Path.GetFullPath(workingDirectory)
        };
        start.EnvironmentVariables["HTTP_PROXY"] = proxyUrl;
        start.EnvironmentVariables["HTTPS_PROXY"] = proxyUrl;
        start.EnvironmentVariables["NO_PROXY"] = LoopbackBypass;
        start.EnvironmentVariables.Remove("ALL_PROXY");
        return ManagedProcessJob.Start(start, newConsole: true, release: release);
    }

    private static string ExistingExecutable(string folder)
    {
        try
        {
            if (!IsFullPath(folder)) return null;
            var executable = Path.GetFullPath(Path.Combine(folder, ExecutableName));
            return File.Exists(executable) ? executable : null;
        }
        catch (ArgumentException) { return null; }
        catch (NotSupportedException) { return null; }
        catch (IOException) { return null; }
    }

    private static string ExistingDesktopExecutable(string folder)
    {
        try
        {
            if (!IsFullPath(folder)) return null;
            var executable = Path.GetFullPath(Path.Combine(folder, "Claude.exe"));
            return File.Exists(executable) ? executable : null;
        }
        catch (ArgumentException) { return null; }
        catch (NotSupportedException) { return null; }
        catch (IOException) { return null; }
    }

    private static bool IsFullPath(string path)
    {
        return !String.IsNullOrWhiteSpace(path) && Path.IsPathRooted(path) && Path.GetPathRoot(path).Length >= 3;
    }

    private static string Combine(string root, params string[] parts)
    {
        if (String.IsNullOrEmpty(root)) return null;
        return Path.Combine(new[] { root }.Concat(parts).ToArray());
    }
}
