using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using YamlDotNet.Core;
using YamlDotNet.RepresentationModel;

internal sealed class RoutingPolicy
{
    public int version { get; set; }
    public string[] domains { get; set; }
    public string[] cidrs { get; set; }

    internal bool IsValid()
    {
        return version == 1 && domains != null && domains.Length <= 128 &&
            CommercialRouting.Hosts.All(host => domains.Any(domain => host == domain || host.EndsWith("." + domain, StringComparison.Ordinal))) &&
            domains.All(domain => domain != null && domain.Length <= 253 && Regex.IsMatch(domain, @"\A[a-z0-9-]+(\.[a-z0-9-]+)+\z")) &&
            domains.Distinct().Count() == domains.Length && cidrs != null && cidrs.Length <= 32 &&
            cidrs.All(IsCidr) && cidrs.Distinct().Count() == cidrs.Length;
    }

    private static bool IsCidr(string value)
    {
        if (value == null || !Regex.IsMatch(value, @"\A[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]{1,2}\z")) return false;
        var parts = value.Split('/');
        IPAddress ip;
        return IPAddress.TryParse(parts[0], out ip) && ip.ToString() == parts[0] && Int32.Parse(parts[1]) <= 32;
    }
}

internal sealed class CommercialRouting
{
    internal const string Group = "NetworkSettings-Claude";
    internal const string Exit = "NetworkSettings-Claude-Exit";
    internal static readonly string[] Hosts = { "claude.ai", "claude.com", "api.anthropic.com", "platform.claude.com" };
    private const string DiagnosticsDomain = "ip.net.coffee";
    private const string DiagnosticsOrigin = "https://" + DiagnosticsDomain;
    private const string IpCnHost = "my.ip.cn";
    private const string CloudflareIpv4 = "1.1.1.1";
    private const string TimedOut = "请求超时";
    private const string TlsHandshakeFailed = "TLS 握手失败 · curl 35";
    private const string ScopedDns = "https://8.8.8.8/dns-query#" + Group;
    private readonly JavaScriptSerializer json = new JavaScriptSerializer { MaxJsonLength = Int32.MaxValue };
    private readonly Func<string, string, string, string> send;
    private readonly Func<string, int, string> probe;
    private readonly Func<string, int, string> fetch;

    internal CommercialRouting() : this(Mihomo.SendLocal, Probe, FetchDiagnostic) { }
    internal CommercialRouting(Func<string, string, string, string> send, Func<string, int, string> probe,
        Func<string, int, string> fetch = null)
    { this.send = send; this.probe = probe; this.fetch = fetch; }

    internal sealed class Result
    {
        internal string[] Traces;
        internal string[] DnsFailures;
        internal bool Dns { get { return DnsFailures.Length == 0; } }
        internal int MixedPort;
        internal int RuleCount;
        internal bool RestoredPrevious;
        internal string DiagnosticIpv4;
        internal string DiagnosticDns;
        internal bool DiagnosticIpv4Matches;
        internal bool DiagnosticDnsVerified;
        internal bool ConsolePending
        { get { return Traces[3] == TlsHandshakeFailed || Traces[3] == TimedOut; } }
        internal bool CanKeepConfiguration
        {
            get
            {
                return Dns && Traces[0].StartsWith("JP · ", StringComparison.Ordinal) &&
                    Traces[1] == Traces[0] && Traces[2] == Traces[0] &&
                    (Traces[3] == Traces[0] || ConsolePending);
            }
        }
    }

    internal async Task<Result> Apply(ExitEndpoint endpoint, RoutingPolicy policy, string savedAddress)
    {
        ClashVergeLauncher.EnsureReady();
        var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "io.github.clash-verge-rev.clash-verge-rev", "clash-verge.yaml");
        if (!File.Exists(path)) throw new IOException("请在 Clash Verge Rev 中启用一个订阅。");
        var before = File.ReadAllText(path);
        return await Apply(before, () => File.ReadAllText(path), endpoint, policy, savedAddress).ConfigureAwait(false);
    }

    internal async Task<Result> Apply(string before, Func<string> readCurrent, ExitEndpoint endpoint, RoutingPolicy policy,
        string savedAddress = null)
    {
        var candidate = Compose(before, endpoint, policy);
        int initialPort;
        var mode = ReadMode(out initialPort);
        if (mode != "rule" && mode != "global" && mode != "direct")
            throw new IOException("无法读取 Clash 当前模式。");
        string previous = null;
        if (mode == "rule" && !String.IsNullOrEmpty(savedAddress))
        {
            ExitEndpoint savedEndpoint = null;
            try { savedEndpoint = ExitEndpoint.Parse(savedAddress); }
            catch (FormatException) { }
            if (savedEndpoint != null && HasFixedGroup()) previous = Compose(before, savedEndpoint, policy);
        }
        if (readCurrent() != before) throw new IOException("Clash 订阅正在更新，请稍后重试。");
        var touched = false;
        try
        {
            touched = true;
            Load(candidate, "rule");
            var resultSet = await Verify(policy).ConfigureAwait(false);
            if (readCurrent() != before) throw new IOException("检测期间 Clash 订阅发生变化，请重新设置。");
            if (!resultSet.CanKeepConfiguration)
            {
                touched = false;
                Restore(previous ?? before, mode, previous != null);
                resultSet.RestoredPrevious = previous != null;
            }
            return resultSet;
        }
        catch (Exception error)
        {
            if (touched && readCurrent() == before)
            {
                Restore(previous ?? before, mode, previous != null);
                var reason = error is IOException ? error.Message : "请检查 Clash 的运行状态。";
                throw new IOException((previous == null ? "已恢复订阅配置。" : "已恢复上次保存的部署。") + reason, error);
            }
            throw;
        }
    }

    internal async Task<Result> Verify(RoutingPolicy policy, int expectedPort = 0)
    {
        int port;
        if (ReadMode(out port) != "rule" || port < 1 || port > 65535)
            throw new IOException("Clash 未进入规则模式，或混合端口未启用。");
        if (expectedPort != 0 && port != expectedPort)
            throw new IOException("代理核心返回的混合端口与预期不一致。");

        var rules = Get<RuleResponse>("/rules").rules;
        var payloads = policy.domains.Concat(policy.cidrs);
        var size = policy.domains.Length + policy.cidrs.Length;
        if (!HasFixedGroup() ||
            rules == null || rules.Length < size || !rules.Take(size).All(rule => rule.proxy == Group) ||
            !rules.Take(size).Select(rule => rule.payload).SequenceEqual(payloads))
            throw new IOException("Clash 没有载入预期的分流规则与固定出口。");

        var dns = Task.Run(() => Hosts.Where(host => !CanResolve(host)).ToArray());
        var checks = Hosts.Select(host => Task.Run(() => probe(host, port))).ToArray();
        var hasDiagnosticRoutes = fetch != null && policy.domains.Contains(DiagnosticsDomain);
        var hasIpCnRoute = policy.domains.Contains(IpCnHost);
        var hasCloudflareRoute = policy.cidrs.Contains(CloudflareIpv4 + "/32");
        var diagnosticIpv4 = hasDiagnosticRoutes && (hasIpCnRoute || hasCloudflareRoute) ?
            Task.Run(() => CheckDiagnosticIpv4(port, hasIpCnRoute, hasCloudflareRoute)) : null;
        var diagnosticDns = hasDiagnosticRoutes ? Task.Run(() => CheckDiagnosticDns(port)) : null;
        var resultSet = new Result { RuleCount = size, MixedPort = port, Traces = await Task.WhenAll(checks).ConfigureAwait(false),
            DnsFailures = await dns.ConfigureAwait(false) };
        if (diagnosticIpv4 != null)
        {
            var result = await diagnosticIpv4.ConfigureAwait(false);
            resultSet.DiagnosticIpv4 = result;
            var headline = result.Split(new[] { "\r\n" }, StringSplitOptions.None)[0];
            resultSet.DiagnosticIpv4Matches = headline.StartsWith("JP · ", StringComparison.Ordinal) &&
                headline == resultSet.Traces[0];
        }
        if (diagnosticDns != null)
        {
            var result = await diagnosticDns.ConfigureAwait(false);
            resultSet.DiagnosticDns = result.Item1;
            resultSet.DiagnosticDnsVerified = result.Item2;
        }
        return resultSet;
    }

    private bool HasFixedGroup()
    {
        try
        {
            var group = Get<ProxyResponse>("/proxies/" + Group);
            return group.now == Exit && group.all != null && group.all.SequenceEqual(new[] { Exit });
        }
        catch (IOException error)
        {
            if (error.Message == "Clash 本地接口返回 HTTP 404。") return false;
            throw;
        }
    }

    private bool CanResolve(string host)
    {
        try
        {
            var result = Get<DnsResponse>("/dns/query?name=" + host + "&type=A");
            return result.Status == 0 && result.Answer != null && result.Answer.Length > 0;
        }
        catch (IOException) { return false; }
        catch (TimeoutException) { return false; }
    }
    private void Load(string payload, string mode)
    {
        send("PUT", "/configs?force=true", json.Serialize(new { payload }));
        send("PATCH", "/configs", json.Serialize(new { mode }));
    }

    private void Restore(string config, string mode, bool expectFixedGroup)
    {
        try
        {
            Load(config, mode);
            int port;
            if (ReadMode(out port) != mode || (expectFixedGroup && !HasFixedGroup())) throw new IOException();
        }
        catch (Exception error) { throw new IOException("无法确认 Clash 已恢复，请在 Clash 中重新启用当前订阅。", error); }
    }

    private string ReadMode(out int port)
    {
        var data = Get<Dictionary<string, object>>("/configs");
        object mixed, mode;
        data.TryGetValue("mixed-port", out mixed);
        data.TryGetValue("mode", out mode);
        port = Convert.ToInt32(mixed, CultureInfo.InvariantCulture);
        return mode as string;
    }

    internal static string Compose(string before, ExitEndpoint endpoint, RoutingPolicy policy, bool strictGroup = false)
    {
        if (!policy.IsValid()) throw new IOException("分流策略格式无效。");
        var stream = new YamlStream();
        using (var reader = new StringReader(before)) stream.Load(reader);
        if (stream.Documents.Count != 1 || !(stream.Documents[0].RootNode is YamlMappingNode))
            throw new IOException("Clash 当前配置格式不受支持。");
        var root = (YamlMappingNode)stream.Documents[0].RootNode;
        var proxies = Sequence(root, "proxies");
        var groups = Sequence(root, "proxy-groups");
        if (proxies.Children.Concat(groups.Children).OfType<YamlMappingNode>()
            .Any(row => new[] { Exit, Group }.Contains((Child(row, "name") as YamlScalarNode ?? new YamlScalarNode("")).Value)))
            throw new IOException("当前订阅使用了同名分流组，请联系卖家。");

        var exit = new YamlMappingNode("name", Exit, "type", endpoint.Scheme, "port", endpoint.Port.ToString(CultureInfo.InvariantCulture));
        exit.Add("server", Quoted(endpoint.Host));
        if (endpoint.Scheme == "socks5") exit.Add("udp", "false");
        if (endpoint.User != null)
        {
            exit.Add("username", Quoted(endpoint.User));
            exit.Add("password", Quoted(endpoint.Password));
        }
        proxies.Add(exit);
        var group = new YamlMappingNode("name", Group, "type", "select");
        if (strictGroup) group.Add("empty-fallback", "REJECT");
        group.Add("proxies", new YamlSequenceNode(new YamlScalarNode(Exit)));
        groups.Add(group);

        var dns = Child(root, "dns") as YamlMappingNode;
        var enabled = dns == null ? null : Child(dns, "enable") as YamlScalarNode;
        if (enabled == null || !String.Equals(enabled.Value, "true", StringComparison.OrdinalIgnoreCase))
            throw new IOException("当前 Clash 配置未启用 DNS，请启用 Clash DNS 后重试。");
        var dnsPolicy = Child(dns, "nameserver-policy") as YamlMappingNode;
        if (dnsPolicy == null && Child(dns, "nameserver-policy") != null)
            throw new IOException("当前 Clash DNS 策略格式不受支持。");
        if (dnsPolicy == null) { dnsPolicy = new YamlMappingNode(); dns.Add("nameserver-policy", dnsPolicy); }
        foreach (var domain in policy.domains)
            dnsPolicy.Children[new YamlScalarNode("+." + domain)] = new YamlSequenceNode(Quoted(ScopedDns));

        var rules = policy.domains.Select(domain => "DOMAIN-SUFFIX," + domain + "," + Group)
            .Concat(policy.cidrs.Select(cidr => "IP-CIDR," + cidr + "," + Group + ",no-resolve"))
            .Select(rule => (YamlNode)new YamlScalarNode(rule));
        root.Children[new YamlScalarNode("rules")] = new YamlSequenceNode(rules.Concat(Sequence(root, "rules").Children));
        root.Children[new YamlScalarNode("mode")] = new YamlScalarNode("rule");
        using (var writer = new StringWriter(CultureInfo.InvariantCulture)) { stream.Save(writer, false); return writer.ToString(); }
    }

    private static string ReadDiagnosticIpv4(string body, string field)
    {
        if (String.IsNullOrEmpty(body)) return null;
        var match = Regex.Match(body, field, RegexOptions.CultureInvariant);
        var ip = match.Groups["ip"].Value;
        IPAddress address;
        return match.Success && IPAddress.TryParse(ip, out address) &&
            address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && address.ToString() == ip ? ip : null;
    }

    private string CheckDiagnosticIpv4(int port, bool hasIpCnRoute, bool hasCloudflareRoute)
    {
        var ipCn = hasIpCnRoute ? ReadIpCn(fetch("https://" + IpCnHost + "/", port)) : null;
        var cloudflare = hasCloudflareRoute ? fetch("https://" + CloudflareIpv4 + "/cdn-cgi/trace", port) : null;
        var cloudflareIp = ReadDiagnosticIpv4(cloudflare, @"(?m)^ip=(?<ip>[0-9.]+)\r?$");
        if (ipCn != null && cloudflareIp != null && ipCn != cloudflareIp)
            return "IP.cn · " + ipCn + "\r\nCloudflare · " + cloudflareIp;
        var ip = ipCn ?? cloudflareIp;
        if (ip == null) return "测点未返回 IPv4";
        var country = cloudflareIp == null ? null : Regex.Match(cloudflare, @"(?m)^loc=(?<country>[A-Z]{2})\r?$").Groups["country"].Value;
        var location = ReadDiagnosticLocationData(fetch(DiagnosticsOrigin + "/api/geoip/" + Uri.EscapeDataString(ip), port));
        var region = String.IsNullOrEmpty(country) ? location == null ? null : location.Country : country;
        var display = (region ?? "地区未知") + " · " + ip;
        if (location != null) display += "\r\n" + location.Display;
        return display;
    }

    internal static string ReadIpCn(string body)
    { return ReadDiagnosticIpv4(body, @"\A[\s\uFEFF]*ip[：:][ \t]*(?<ip>[0-9.]+)[ \t]+归属地[：:]"); }

    private Tuple<string, bool> CheckDiagnosticDns(int port)
    {
        var token = Guid.NewGuid().ToString("N");
        for (var i = 1; i <= 2; i++)
            fetch("https://" + token + "-" + i + ".d." + DiagnosticsDomain + "/pixel.gif", port);
        for (var attempt = 0; attempt < 3; attempt++)
        {
            var rows = ReadDiagnosticJson<DnsDiagnostic>(fetch(DiagnosticsOrigin + "/api/dns/result/" + token, port));
            if (rows != null && rows.dns_servers != null && rows.dns_servers.Length > 0)
            {
                var servers = rows.dns_servers.Distinct().ToArray();
                if (servers.Length > 12) return Tuple.Create("解析器结果超出验证范围", false);
                var regions = servers.AsParallel().WithDegreeOfParallelism(4).Select(value =>
                {
                    IPAddress address;
                    var valid = IPAddress.TryParse(value, out address);
                    return new { Address = address, Country = valid ? CheckRegion(address.ToString(), port) : null };
                }).ToArray();
                var china = regions.FirstOrDefault(row => row.Country == "CN");
                if (china != null) return Tuple.Create("中国解析器 · " + china.Address, false);
                return regions.Any(row => row.Country == null) ? Tuple.Create("部分解析器地区未知", false) :
                    Tuple.Create("未发现中国解析器", true);
            }
            if (attempt < 2) System.Threading.Thread.Sleep(600);
        }
        return Tuple.Create("检测站未返回解析器", false);
    }

    private string CheckRegion(string ip, int port)
    {
        var data = ReadDiagnosticLocationData(fetch(DiagnosticsOrigin + "/api/geoip/" + Uri.EscapeDataString(ip), port));
        return data == null ? null : data.Country;
    }

    internal static string ReadDiagnosticLocation(string text)
    {
        var data = ReadDiagnosticLocationData(text);
        return data == null ? "来源 · ip.net.coffee\r\n查询时间 · 未知" : data.Display;
    }

    private static DiagnosticLocationData ReadDiagnosticLocationData(string text)
    {
        var data = ReadDiagnosticJson<DiagnosticRegion>(text);
        if (data == null) return null;
        var country = NormalizeCountry(data.country_code ?? data.country);
        var region = FirstValue(data.region_name, data.region);
        var city = data.city;
        var isp = FirstValue(data.isp, data.org);
        var asn = FirstValue(data.asn, data.as_name);
        return new DiagnosticLocationData(country, region, city, isp, asn);
    }

    private static string NormalizeCountry(string value)
    {
        return value != null && Regex.IsMatch(value, @"\A[A-Za-z]{2}\z") ? value.ToUpperInvariant() : null;
    }

    private static string FirstValue(params string[] values)
    {
        return values.FirstOrDefault(value => !String.IsNullOrWhiteSpace(value));
    }

    internal static T ReadDiagnosticJson<T>(string text) where T : class
    {
        if (String.IsNullOrEmpty(text)) return null;
        try { return new JavaScriptSerializer().Deserialize<T>(text); }
        catch (ArgumentException) { return null; }
        catch (InvalidOperationException) { return null; }
    }

    internal static string FetchDiagnostic(string url, int port)
    {
        var exe = Path.Combine(Environment.SystemDirectory, "curl.exe");
        if (!File.Exists(exe)) return null;
        try
        {
            var start = new ProcessStartInfo(exe, "-q --silent --fail --connect-timeout 3 --max-time 5 --max-filesize 262144" +
                " --noproxy \"\" --proxy http://127.0.0.1:" + port + " \"" + url + "\"")
                { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true };
            using (var process = Process.Start(start))
            {
                var output = process.StandardOutput.ReadToEndAsync();
                if (!process.WaitForExit(6500)) { process.Kill(); return null; }
                return process.ExitCode == 0 ? output.GetAwaiter().GetResult() : null;
            }
        }
        catch (IOException) { return null; }
        catch (System.ComponentModel.Win32Exception) { return null; }
    }

    private static YamlScalarNode Quoted(string value) { return new YamlScalarNode(value) { Style = ScalarStyle.DoubleQuoted }; }

    private static YamlNode Child(YamlMappingNode node, string name)
    { YamlNode value; return node.Children.TryGetValue(new YamlScalarNode(name), out value) ? value : null; }

    private static YamlSequenceNode Sequence(YamlMappingNode node, string name)
    {
        var value = Child(node, name);
        if (value is YamlSequenceNode) return (YamlSequenceNode)value;
        if (value != null) throw new IOException("当前 Clash 配置的 " + name + " 格式不受支持。");
        var sequence = new YamlSequenceNode();
        node.Add(name, sequence);
        return sequence;
    }

    internal static string Probe(string host, int port)
    {
        return RetryProbe(retry => ProbeOnce(host, port, retry));
    }

    internal static string RetryProbe(Func<bool, string> probe)
    {
        var result = probe(false);
        return result == TlsHandshakeFailed || result == TimedOut ? probe(true) : result;
    }

    private static string ProbeOnce(string host, int port, bool retry)
    {
        var exe = Path.Combine(Environment.SystemDirectory, "curl.exe");
        if (!File.Exists(exe)) return "系统未安装 curl";
        var start = new ProcessStartInfo(exe,
            "-q --silent --fail --connect-timeout 6 --max-time 12 --noproxy \"\" --proxy http://127.0.0.1:" + port +
            (retry ? " --http1.1" : "") + " https://" + host + "/cdn-cgi/trace")
            { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true };
        using (var process = Process.Start(start))
        {
            var output = process.StandardOutput.ReadToEndAsync();
            if (!process.WaitForExit(14000)) { process.Kill(); return TimedOut; }
            switch (process.ExitCode)
            {
                case 28: return TimedOut;
                case 35: return TlsHandshakeFailed;
                case 60: return "TLS 证书验证失败 · curl 60";
                case 0: break;
                default: return "请求失败 · curl " + process.ExitCode;
            }
            return ReadTrace(output.GetAwaiter().GetResult());
        }
    }

    internal static string ReadTrace(string text)
    {
        var lines = text.Split('\n').Select(line => line.Trim());
        var ip = lines.FirstOrDefault(line => line.StartsWith("ip=", StringComparison.Ordinal));
        var loc = lines.FirstOrDefault(line => Regex.IsMatch(line, @"\Aloc=[A-Z]{2}\z"));
        IPAddress parsed;
        if (ip == null || loc == null || !IPAddress.TryParse(ip.Substring(3), out parsed)) return "未取得有效出口";
        return loc.Substring(4) + " · " + parsed;
    }

    private T Get<T>(string route) { return json.Deserialize<T>(send("GET", route, null)); }
    private sealed class RuleResponse { public Rule[] rules { get; set; } }
    private sealed class Rule { public string proxy { get; set; } public string payload { get; set; } }
    private sealed class ProxyResponse { public string now { get; set; } public string[] all { get; set; } }
    private sealed class DnsResponse { public int Status { get; set; } public object[] Answer { get; set; } }
    private sealed class DnsDiagnostic { public string[] dns_servers { get; set; } }
    private sealed class DiagnosticRegion
    {
        public string country_code { get; set; }
        public string country { get; set; }
        public string region { get; set; }
        public string region_name { get; set; }
        public string city { get; set; }
        public string isp { get; set; }
        public string org { get; set; }
        public string asn { get; set; }
        public string as_name { get; set; }
    }

    private sealed class DiagnosticLocationData
    {
        internal readonly string Country;
        internal readonly string Display;

        internal DiagnosticLocationData(string country, string region, string city, string isp, string asn)
        {
            Country = country;
            Display = "国家 · " + (country ?? "未知") + "\r\n" +
                "地区 · " + (region ?? "未知") + "\r\n" +
                "城市 · " + (city ?? "未知") + "\r\n" +
                "ISP · " + (isp ?? "未知") + "\r\n" +
                "ASN · " + (asn ?? "未知") + "\r\n" +
                "来源 · ip.net.coffee\r\n查询时间 · " + DateTime.UtcNow.ToString("u", CultureInfo.InvariantCulture);
        }
    }
}
