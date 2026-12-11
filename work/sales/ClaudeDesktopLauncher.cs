using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Diagnostics;

internal static class ClaudeDesktopLauncher
{
    private const string LoopbackBypass = "localhost,127.0.0.1,::1";

    internal static ManagedProcessJob Start(string executable, Uri proxy, string workingDirectory,
        Action<Action> release = null)
    {
        return ManagedProcessJob.Start(CreateStartInfo(executable, proxy, workingDirectory),
            newConsole: false, release: release);
    }

    internal static ProcessStartInfo CreateStartInfo(string executable, Uri proxy, string workingDirectory)
    {
        if (String.IsNullOrWhiteSpace(executable) || !Path.IsPathRooted(executable) ||
            !String.Equals(Path.GetFileName(executable), "Claude.exe", StringComparison.OrdinalIgnoreCase) ||
            !File.Exists(executable))
            throw new ArgumentException("请选择原生 Claude Desktop 的 Claude.exe 完整路径。", "executable");
        if (String.IsNullOrWhiteSpace(workingDirectory) || !Path.IsPathRooted(workingDirectory) ||
            !Directory.Exists(workingDirectory))
            throw new ArgumentException("Claude Desktop 的工作目录不可用。", "workingDirectory");

        IPAddress address;
        if (proxy == null || !proxy.IsAbsoluteUri || proxy.Scheme != Uri.UriSchemeHttp ||
            !IPAddress.TryParse(proxy.DnsSafeHost, out address) || !IPAddress.IsLoopback(address) ||
            proxy.Port < 1 || proxy.AbsolutePath != "/" || proxy.UserInfo.Length != 0 ||
            proxy.Query.Length != 0 || proxy.Fragment.Length != 0)
            throw new ArgumentException("Claude Desktop 保护会话需要本地 HTTP 代理地址。", "proxy");

        var proxyHost = address.AddressFamily == AddressFamily.InterNetworkV6 ? "[::1]" : address.ToString();
        var proxyUrl = "http://" + proxyHost + ":" + proxy.Port.ToString(System.Globalization.CultureInfo.InvariantCulture);
        var start = new ProcessStartInfo(Path.GetFullPath(executable)) {
            UseShellExecute = false,
            WorkingDirectory = Path.GetFullPath(workingDirectory),
            Arguments = "--proxy-server=\"" + proxyUrl + "\" --proxy-bypass-list=\"localhost;127.0.0.1;::1\""
        };
        start.EnvironmentVariables["HTTP_PROXY"] = proxyUrl;
        start.EnvironmentVariables["HTTPS_PROXY"] = proxyUrl;
        start.EnvironmentVariables["NO_PROXY"] = LoopbackBypass;
        start.EnvironmentVariables.Remove("ALL_PROXY");
        return start;
    }
}
