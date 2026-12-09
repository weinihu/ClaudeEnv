using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using YamlDotNet.RepresentationModel;

internal sealed class ExitEndpoint
{
    private static readonly Regex MarkdownLink = new Regex(
        @"\A\[(?:(?!\]\().)*\]\( *(?<destination><[^<>\s]+>|[^<>\s()]+) *\)\z");

    public string Scheme, Host, User, Password;
    public int Port;
    public string Address { get; private set; }

    public string ImportPreview
    {
        get
        {
            var address = Host.IndexOf(':') >= 0 ? "[" + Host + "]" : Host;
            return (Scheme == "http" ? "HTTP · " : "") + address + ":" + Port + (User == null ? " · 无认证" : " · 有认证");
        }
    }

    public static ExitEndpoint Parse(string input)
    {
        var text = (input ?? "").Trim();
        if (text.Any(Char.IsControl)) throw new FormatException("每次只导入一个代理地址，请检查是否粘贴了多行内容。");
        var wrapped = MarkdownLink.Match(text);
        if (wrapped.Success) text = wrapped.Groups["destination"].Value.Trim('<', '>');
        Uri uri;
        if (!Uri.TryCreate(text.Contains("://") ? text : "socks5://" + text, UriKind.Absolute, out uri) || uri.Host.Length == 0)
            throw new FormatException("请输入静态代理地址和端口。");
        if (uri.Scheme != "socks5" && uri.Scheme != Uri.UriSchemeHttp)
            throw new FormatException("第二跳支持 socks5:// 和 http://。请核对服务商提供的协议。");
        if (uri.Port < 1 || uri.Port > 65535 || uri.AbsolutePath != "/" || uri.Query.Length > 0 || uri.Fragment.Length > 0 ||
            (uri.IsDefaultPort && !text.TrimEnd('/').EndsWith(":" + uri.Port, StringComparison.Ordinal)))
            throw new FormatException("请填写代理主机和端口，例如 http://203.0.113.10:50100。");

        var host = uri.IdnHost;
        IPAddress ip;
        if (uri.HostNameType == UriHostNameType.IPv6 && IPAddress.TryParse(host.Trim('[', ']'), out ip)) host = ip.ToString();
        var result = new ExitEndpoint { Scheme = uri.Scheme, Host = host, Port = uri.Port, Address = text };
        var at = text.LastIndexOf('@');
        if (at >= 0)
        {
            var parts = uri.UserInfo.Split(new[] { ':' }, 2);
            if (parts.Length != 2 || parts.Any(String.IsNullOrEmpty))
                throw new FormatException("代理需要认证时，请同时填写用户名和密码。");
            var authorityStart = text.Contains("://") ? text.IndexOf("://", StringComparison.Ordinal) + 3 : 0;
            if (at >= authorityStart && Regex.IsMatch(text.Substring(authorityStart, at - authorityStart), @"%(?![0-9A-Fa-f]{2})"))
                throw new FormatException("代理用户名和密码中的百分号应写成 %25。");
            result.User = Uri.UnescapeDataString(parts[0]);
            result.Password = Uri.UnescapeDataString(parts[1]);
            if (result.User.Any(Char.IsControl) || result.Password.Any(Char.IsControl))
                throw new FormatException("代理用户名和密码不能包含控制字符。");
            if (result.Scheme == "socks5" && (Encoding.UTF8.GetByteCount(result.User) > 255 || Encoding.UTF8.GetByteCount(result.Password) > 255))
                throw new FormatException("SOCKS5 用户名和密码分别最多支持 255 字节。");
        }
        return result;
    }
}

internal sealed class ClashProfile
{
    private readonly YamlMappingNode[] physical;
    public readonly string[] Nodes;

    private ClashProfile(YamlMappingNode[] physical)
    {
        this.physical = physical;
        Nodes = physical.Select(node => Value(node, "name")).Distinct(StringComparer.Ordinal).ToArray();
    }

    private static string Value(YamlMappingNode node, string name)
    {
        YamlNode value;
        return node.Children.TryGetValue(new YamlScalarNode(name), out value) && value is YamlScalarNode
            ? ((YamlScalarNode)value).Value : null;
    }

    public static ClashProfile Read()
    {
        var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "io.github.clash-verge-rev.clash-verge-rev", "clash-verge.yaml");
        if (!File.Exists(path)) throw new IOException("未找到 Clash Verge Rev 当前配置。请先启用一个订阅。");
        try { using (var reader = File.OpenText(path)) return Parse(reader); }
        catch (YamlDotNet.Core.YamlException) { throw new IOException("无法读取 Clash 配置。请在 Clash 中重新启用订阅。"); }
    }

    internal static ClashProfile Parse(TextReader reader)
    {
        var yaml = new YamlStream();
        yaml.Load(reader);
        if (yaml.Documents.Count == 0) throw new IOException("当前 Clash 配置为空。");
        var root = yaml.Documents[0].RootNode as YamlMappingNode;
        YamlNode proxies;
        if (root == null || !root.Children.TryGetValue(new YamlScalarNode("proxies"), out proxies) || !(proxies is YamlSequenceNode))
            throw new IOException("当前配置没有可读取的独立节点。");
        return new ClashProfile(((YamlSequenceNode)proxies).Children.OfType<YamlMappingNode>()
            .Where(node => !String.IsNullOrWhiteSpace(Value(node, "name")) &&
                !String.IsNullOrWhiteSpace(Value(node, "server")) &&
                String.IsNullOrWhiteSpace(Value(node, "dialer-proxy"))).ToArray());
    }

    public string Build(string firstHop, ExitEndpoint endpoint, int port)
    {
        var first = physical.FirstOrDefault(node => Value(node, "name") == firstHop);
        if (first == null) throw new IOException("入口节点已变更。请刷新列表。");
        var upstream = new YamlMappingNode();
        foreach (var pair in first.Children) upstream.Add(pair.Key, pair.Value);
        upstream.Children[new YamlScalarNode("name")] = new YamlScalarNode("First-Hop");
        var exit = new YamlMappingNode("name", "Static-Out", "type", endpoint.Scheme, "dialer-proxy", "First-Hop");
        exit.Add("server", Quoted(endpoint.Host));
        exit.Add("port", endpoint.Port.ToString());
        if (endpoint.Scheme == "socks5") exit.Add("udp", "false");
        if (endpoint.User != null)
        {
            exit.Add("username", Quoted(endpoint.User));
            exit.Add("password", Quoted(endpoint.Password));
        }
        var root = new YamlMappingNode("socks-port", port.ToString(), "bind-address", "127.0.0.1",
            "allow-lan", "false", "ipv6", "true", "mode", "rule", "log-level", "silent");
        root.Add("proxies", new YamlSequenceNode(upstream, exit));
        root.Add("rules", new YamlSequenceNode("MATCH,Static-Out"));
        using (var writer = new StringWriter())
        {
            new YamlStream(new YamlDocument(root)).Save(writer, false);
            return writer.ToString();
        }
    }

    private static YamlScalarNode Quoted(string value)
    {
        return new YamlScalarNode(value) { Style = YamlDotNet.Core.ScalarStyle.DoubleQuoted };
    }

    public static string CorePath()
    {
        foreach (var process in Process.GetProcessesByName("clash-verge"))
        {
            using (process)
            {
                try
                {
                    var path = Path.Combine(Path.GetDirectoryName(process.MainModule.FileName), "verge-mihomo.exe");
                    if (File.Exists(path)) return path;
                }
                catch (System.ComponentModel.Win32Exception) { }
            }
        }
        throw new IOException("请先打开 Clash Verge Rev，以定位 Mihomo 内核。");
    }
}

internal sealed class ProxyChain : IDisposable
{
    private readonly Process core;
    private SecureDnsProxy gateway;
    internal int CorePort { get; private set; }
    public int Port { get { return gateway.Port; } }

    private ProxyChain(Process core) { this.core = core; }

    public static ProxyChain Start(ClashProfile profile, string node, ExitEndpoint endpoint, string directory,
        Func<string, IPAddress[]> resolveForTest = null, int dns = 0)
    {
        var core = ClashProfile.CorePath();
        Directory.CreateDirectory(directory);
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        var config = Path.Combine(directory, Guid.NewGuid().ToString("N") + ".yaml");
        File.WriteAllText(config, profile.Build(node, endpoint, port), new UTF8Encoding(false));
        ProxyChain chain = null;
        try
        {
            var arguments = "-d \"" + directory + "\" -f \"" + config + "\"";
            using (var test = Process.Start(Background(core, "-t " + arguments)))
            {
                if (!test.WaitForExit(6000)) { test.Kill(); throw new IOException("Mihomo 配置校验超时。"); }
                if (test.ExitCode != 0) throw new IOException("Mihomo 拒绝所选入口的配置。请选择一个可独立运行的节点。");
            }
            chain = new ProxyChain(Process.Start(Background(core, arguments))) { CorePort = port };
            for (var n = 0; n < 24 && !chain.core.HasExited; n++)
            {
                try
                {
                    using (var client = new TcpClient())
                    {
                        client.Connect(IPAddress.Loopback, port);
                        chain.gateway = new SecureDnsProxy(port, resolveForTest, dns);
                        return chain;
                    }
                }
                catch (SocketException) { Thread.Sleep(125); }
            }
            throw new IOException("Mihomo 未能启动本地代理。");
        }
        catch { if (chain != null) chain.Dispose(); throw; }
        finally
        {
            try { File.Delete(config); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    public void VerifyDns() { gateway.Verify().GetAwaiter().GetResult(); }
    public long BeginDnsCheck() { gateway.ResetProbeCache(); return gateway.ProbeTunnels; }
    public bool DnsObserved(long baseline) { return gateway.ProbeTunnels > baseline; }
    public Task<string> StunAddress() { return gateway.StunAddress(); }

    public sealed class ExitResult
    {
        public string ip { get; set; }
        public string country { get; set; }
        public string issue { get; set; }
        public int elapsedMs { get; set; }
    }

    private static ProcessStartInfo Background(string path, string args)
    {
        return new ProcessStartInfo(path, args) { UseShellExecute = false, CreateNoWindow = true, WindowStyle = ProcessWindowStyle.Hidden };
    }

    public void Dispose()
    {
        if (gateway != null) gateway.Dispose();
        try { if (!core.HasExited) { core.Kill(); core.WaitForExit(2000); } }
        finally { core.Dispose(); }
    }
}
