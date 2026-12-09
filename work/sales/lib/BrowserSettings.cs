using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Management;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

internal static class BrowserSettings
{
    public const string IpPure = "https://ippure.com/claude";
    public const string CleanIp = "https://cleanip.io/claude";

    public static string EdgePath()
    {
        var edge = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            "Microsoft", "Edge", "Application", "msedge.exe");
        if (!File.Exists(edge)) throw new IOException("未找到 Microsoft Edge。");
        return edge;
    }

    public static void RequireClosed(string profile)
    {
        if (IsOpen(profile))
            throw new IOException("请先关闭此工具打开的 Edge 窗口，再应用设置。");
    }

    public static bool IsOpen(string profile) { return ProfileProcesses(profile).Count != 0; }

    public static bool TryCloseProfile(string profile)
    {
        try
        {
            foreach (var pid in ProfileProcesses(profile))
            {
                try
                {
                    using (var process = Process.GetProcessById(pid))
                    {
                        for (var attempt = 0; attempt < 8 && !process.HasExited; attempt++)
                        {
                            process.Refresh();
                            if (process.CloseMainWindow()) { process.WaitForExit(2200); break; }
                            Thread.Sleep(200);
                        }
                    }
                }
                catch (ArgumentException) { }
                catch (InvalidOperationException) { }
            }
            return ProfileProcesses(profile).Count == 0;
        }
        catch (ManagementException) { return false; }
        catch (System.ComponentModel.Win32Exception) { return false; }
        catch (UnauthorizedAccessException) { return false; }
    }

    private static List<int> ProfileProcesses(string profile)
    {
        var matches = new List<int>();
        using (var query = new ManagementObjectSearcher("SELECT ProcessId, CommandLine FROM Win32_Process WHERE Name='msedge.exe'"))
        using (var results = query.Get())
        {
            foreach (ManagementObject result in results)
            {
                using (result)
                {
                    var command = result["CommandLine"] as string;
                    if (command != null && IsProfileProcess(command, profile)) matches.Add(Convert.ToInt32(result["ProcessId"]));
                }
            }
        }
        return matches;
    }

    internal static bool IsProfileProcess(string command, string profile)
    {
        if (command.IndexOf("--type=", StringComparison.OrdinalIgnoreCase) >= 0) return false;
        var prefix = System.Text.RegularExpressions.Regex.Escape("--user-data-dir=" + profile);
        var path = System.Text.RegularExpressions.Regex.Escape(profile);
        return System.Text.RegularExpressions.Regex.IsMatch(command,
            "(?:^|\\s)(?:\"" + prefix + "\"|--user-data-dir=\"" + path + "\"|" + prefix + ")(?=\\s|$)",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant);
    }

    public static string Configure(string profile, string language, string font, bool restrictWebRtc = true)
    {
        var folder = Path.Combine(profile, "Default");
        Directory.CreateDirectory(folder);
        var path = Path.Combine(folder, "Preferences");
        var serializer = new JavaScriptSerializer { MaxJsonLength = Int32.MaxValue, RecursionLimit = 128 };
        var prefs = File.Exists(path)
            ? serializer.Deserialize<Dictionary<string, object>>(File.ReadAllText(path))
            : new Dictionary<string, object>();
        if (prefs == null) throw new IOException("专用 Edge 配置无法读取。");

        var intl = Child(prefs, "intl");
        intl["selected_languages"] = language;
        intl["accept_languages"] = language;
        var dns = Child(prefs, "dns_over_https");
        dns["mode"] = "off";
        Child(prefs, "webrtc")["ip_handling_policy"] = restrictWebRtc ? "disable_non_proxied_udp" : "default";
        var web = Child(Child(prefs, "webkit"), "webprefs");
        var fonts = Child(web, "fonts");
        foreach (var family in new[] { "standard", "sansserif" })
        {
            var scripts = Child(fonts, family);
            scripts["Zyyy"] = font;
            scripts["Hant"] = font;
            scripts["Hans"] = font;
            scripts["Jpan"] = font;
        }
        Child(prefs, "background_mode")["enabled"] = false;
        var temp = path + ".pending";
        File.WriteAllText(temp, serializer.Serialize(prefs), new UTF8Encoding(false));
        if (File.Exists(path)) File.Replace(temp, path, null);
        else File.Move(temp, path);
        var statePath = Path.Combine(profile, "Local State");
        if (language == "ja" || File.Exists(statePath))
        {
            var state = File.Exists(statePath)
                ? serializer.Deserialize<Dictionary<string, object>>(File.ReadAllText(statePath))
                : new Dictionary<string, object>();
            if (state == null) throw new IOException("专用 Edge 应用语言配置无法读取。");
            var stateIntl = Child(state, "intl");
            if (language == "ja") stateIntl["app_locale"] = "ja";
            else if (Object.Equals("ja", stateIntl.ContainsKey("app_locale") ? stateIntl["app_locale"] : null))
                stateIntl.Remove("app_locale");
            var pendingState = statePath + ".pending";
            File.WriteAllText(pendingState, serializer.Serialize(state), new UTF8Encoding(false));
            if (File.Exists(statePath)) File.Replace(pendingState, statePath, null);
            else File.Move(pendingState, statePath);
        }
        return path;
    }

    private static Dictionary<string, object> Child(IDictionary<string, object> map, string name)
    {
        object value;
        var child = map.TryGetValue(name, out value) ? value as Dictionary<string, object> : null;
        if (child == null) map[name] = child = new Dictionary<string, object>();
        return child;
    }

    public static string Arguments(string profile, int port, string url = IpPure, bool restrictWebRtc = true, string language = null)
    {
        return "--user-data-dir=\"" + profile + "\" --no-first-run --disable-background-mode " +
            "--proxy-server=socks5://127.0.0.1:" + port + " --proxy-bypass-list=\"<-loopback>\" " +
            "--host-resolver-rules=\"MAP * ~NOTFOUND, EXCLUDE 127.0.0.1\" --disable-quic " +
            (language == "ja" ? "--lang=ja " : "") +
            (restrictWebRtc ? "--force-webrtc-ip-handling-policy=disable_non_proxied_udp " : "") + "\"" + url + "\"";
    }

    public static void Open(string edge, string profile, int port, string url = IpPure, bool restrictWebRtc = true, string language = null)
    {
        using (Process.Start(new ProcessStartInfo(edge, Arguments(profile, port, url, restrictWebRtc, language)) { UseShellExecute = false })) { }
    }

    public static string Zone(string id)
    {
        var command = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "tzutil.exe"),
            id == null ? "/g" : "/s \"" + id + "\"")
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true,
        };
        using (var tool = Process.Start(command))
        {
            var output = tool.StandardOutput.ReadToEnd().Trim();
            tool.WaitForExit();
            if (tool.ExitCode != 0) throw new IOException("Windows 时区设置失败。请检查系统时区权限。");
            return output;
        }
    }
}
