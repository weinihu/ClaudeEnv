using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

internal static class StaticProxyCheck
{
    internal enum Outcome
    {
        NotRun, NotRequired, Passed, Failed, Timeout, Refused, Rejected, InvalidConfiguration,
        InvalidResponse, PolicyDenied, NetworkUnreachable, HostUnreachable, TtlExpired, Unsupported
    }

    internal sealed class ProbeResult
    {
        internal Outcome Dns, Tcp, Auth, Connect;

        internal string Report()
        {
            return "代理主机 DNS · " + Describe(Dns) + "\r\nTCP · " + Describe(Tcp) +
                "\r\nSOCKS5 认证 · " + Describe(Auth) + "\r\nSOCKS5 CONNECT · " + Describe(Connect);
        }
    }

    internal static async Task<string> Run(ExitEndpoint endpoint, string expected, Action<string> reportProgress = null)
    {
        var stages = "";
        if (endpoint.Scheme == "socks5")
        {
            var result = await Probe(endpoint).ConfigureAwait(false);
            stages = result.Report();
            if (reportProgress != null) reportProgress(stages);
            if (result.Connect != Outcome.Passed) return stages + "\r\n公网出口 · 未检测";
        }
        var cloudflare = Task.Run(() => Fetch(endpoint, GuardedSession.TraceUrl));
        var ipify = Task.Run(() => Fetch(endpoint, "https://api.ipify.org/"));
        var trace = await cloudflare.ConfigureAwait(false);
        var second = await ipify.ConfigureAwait(false);
        if (reportProgress != null) reportProgress("Cloudflare · " + trace.Item2 + "\r\nipify · " + second.Item2);
        return Summarize(trace.Item1, second.Item1, expected) + (stages.Length == 0 ? "" : "\r\n\r\n" + stages) +
            "\r\n\r\nCloudflare · " + trace.Item2 + "\r\nipify · " + second.Item2;
    }

    internal static async Task<ProbeResult> Probe(ExitEndpoint endpoint, int timeoutMs = 5000,
        Func<string, Task<IPAddress[]>> resolve = null)
    {
        var result = new ProbeResult();
        var socks = endpoint.Scheme == "socks5";
        byte[] user = null, password = null;
        if (socks && (endpoint.User != null || endpoint.Password != null))
        {
            user = Encoding.UTF8.GetBytes(endpoint.User ?? "");
            password = Encoding.UTF8.GetBytes(endpoint.Password ?? "");
            if (user.Length < 1 || user.Length > 255 || password.Length < 1 || password.Length > 255)
            {
                result.Auth = Outcome.InvalidConfiguration;
                return result;
            }
        }

        IPAddress literal;
        IPAddress[] addresses;
        if (IPAddress.TryParse(endpoint.Host, out literal))
        {
            result.Dns = Outcome.NotRequired;
            addresses = new[] { literal };
        }
        else
        {
            try
            {
                var lookup = (resolve ?? Dns.GetHostAddressesAsync)(endpoint.Host);
                if (!await CompletesWithin(lookup, timeoutMs).ConfigureAwait(false))
                {
                    result.Dns = Outcome.Timeout;
                    return result;
                }
                addresses = await lookup.ConfigureAwait(false);
                result.Dns = addresses.Length == 0 ? Outcome.Failed : Outcome.Passed;
            }
            catch (SocketException error)
            {
                result.Dns = error.SocketErrorCode == SocketError.TimedOut ? Outcome.Timeout : Outcome.Failed;
                return result;
            }
        }
        if (addresses.Length == 0) return result;
        var dialTime = Stopwatch.StartNew();
        var sawTimeout = false;
        var allRefused = true;
        for (var index = 0; index < addresses.Length; index++)
        {
            var remaining = timeoutMs - (int)dialTime.ElapsedMilliseconds;
            if (remaining <= 0) { sawTimeout = true; break; }
            var address = addresses[index];
            using (var client = new TcpClient(address.AddressFamily))
            {
                try
                {
                    var connect = client.ConnectAsync(address, endpoint.Port);
                    var attemptMs = Math.Max(1, remaining / (addresses.Length - index));
                    if (!await CompletesWithin(connect, attemptMs).ConfigureAwait(false))
                    {
                        sawTimeout = true;
                        continue;
                    }
                    await connect.ConfigureAwait(false);
                }
                catch (SocketException error)
                {
                    sawTimeout |= error.SocketErrorCode == SocketError.TimedOut;
                    allRefused &= error.SocketErrorCode == SocketError.ConnectionRefused;
                    continue;
                }
                result.Tcp = Outcome.Passed;
                if (socks)
                    await Task.Run(() => ProbeSocks5(client.GetStream(), user, password, timeoutMs, result)).ConfigureAwait(false);
                return result;
            }
        }
        result.Tcp = sawTimeout ? Outcome.Timeout : allRefused ? Outcome.Refused : Outcome.Failed;
        return result;
    }

    private static async Task<bool> CompletesWithin(Task operation, int timeoutMs)
    {
        using (var stop = new CancellationTokenSource())
        {
            var timer = Task.Delay(timeoutMs, stop.Token);
            if (await Task.WhenAny(operation, timer).ConfigureAwait(false) == operation)
            {
                stop.Cancel();
                return true;
            }
        }
        // Windows can complete a DNS lookup or disposed connection with an error after the deadline.
        var observeFault = operation.ContinueWith(task => GC.KeepAlive(task.Exception), TaskContinuationOptions.OnlyOnFaulted);
        GC.KeepAlive(observeFault);
        return false;
    }

    private static void ProbeSocks5(NetworkStream stream, byte[] user, byte[] password, int timeoutMs, ProbeResult result)
    {
        var clock = Stopwatch.StartNew();
        var authFinished = false;
        try
        {
            var method = user == null ? (byte)0 : (byte)2;
            WriteFrame(stream, new byte[] { 5, 1, method }, clock, timeoutMs);
            var selection = ReadFrame(stream, 2, clock, timeoutMs);
            if (selection[0] != 5 || (selection[1] != method && selection[1] != 255))
            {
                result.Auth = Outcome.InvalidResponse;
                return;
            }
            if (selection[1] == 255) { result.Auth = Outcome.Rejected; return; }
            if (user != null)
            {
                var credentials = new[] { (byte)1, (byte)user.Length }.Concat(user)
                    .Concat(new[] { (byte)password.Length }).Concat(password).ToArray();
                WriteFrame(stream, credentials, clock, timeoutMs);
                var auth = ReadFrame(stream, 2, clock, timeoutMs);
                if (auth[0] != 1) { result.Auth = Outcome.InvalidResponse; return; }
                if (auth[1] != 0) { result.Auth = Outcome.Rejected; return; }
            }
            result.Auth = user == null ? Outcome.NotRequired : Outcome.Passed;
            authFinished = true;
            clock.Restart();

            var target = new Uri(GuardedSession.TraceUrl);
            var domain = Encoding.ASCII.GetBytes(target.IdnHost);
            // Forward the original hostname so the SOCKS5 service resolves the target.
            var request = new byte[] { 5, 1, 0, 3, (byte)domain.Length }.Concat(domain)
                .Concat(new[] { (byte)(target.Port >> 8), (byte)(target.Port & 255) }).ToArray();
            WriteFrame(stream, request, clock, timeoutMs);
            var reply = ReadFrame(stream, 4, clock, timeoutMs);
            if (reply[0] != 5 || reply[2] != 0)
            {
                result.Connect = Outcome.InvalidResponse;
                return;
            }
            var addressLength = reply[3] == 1 ? 4 : reply[3] == 4 ? 16 :
                reply[3] == 3 ? ReadFrame(stream, 1, clock, timeoutMs)[0] : 0;
            if (addressLength == 0)
            {
                result.Connect = Outcome.InvalidResponse;
                return;
            }
            ReadFrame(stream, addressLength + 2, clock, timeoutMs);
            switch (reply[1])
            {
                case 0: result.Connect = Outcome.Passed; break;
                case 1: result.Connect = Outcome.Failed; break;
                case 2: result.Connect = Outcome.PolicyDenied; break;
                case 3: result.Connect = Outcome.NetworkUnreachable; break;
                case 4: result.Connect = Outcome.HostUnreachable; break;
                case 5: result.Connect = Outcome.Refused; break;
                case 6: result.Connect = Outcome.TtlExpired; break;
                case 7:
                case 8: result.Connect = Outcome.Unsupported; break;
                default: result.Connect = Outcome.InvalidResponse; break;
            }
        }
        catch (TimeoutException)
        {
            RecordSocksFailure(result, authFinished, Outcome.Timeout);
        }
        catch (IOException error)
        {
            var socket = error.InnerException as SocketException;
            var outcome = socket != null && socket.SocketErrorCode == SocketError.TimedOut
                ? Outcome.Timeout : error is EndOfStreamException ? Outcome.InvalidResponse : Outcome.Failed;
            RecordSocksFailure(result, authFinished, outcome);
        }
    }

    private static void RecordSocksFailure(ProbeResult result, bool authFinished, Outcome outcome)
    {
        if (authFinished) result.Connect = outcome;
        else result.Auth = outcome;
    }

    private static int TimeRemaining(Stopwatch clock, int timeoutMs)
    {
        var remaining = timeoutMs - (int)clock.ElapsedMilliseconds;
        if (remaining <= 0) throw new TimeoutException();
        return remaining;
    }

    private static void WriteFrame(NetworkStream stream, byte[] frame, Stopwatch clock, int timeoutMs)
    {
        stream.WriteTimeout = TimeRemaining(clock, timeoutMs);
        stream.Write(frame, 0, frame.Length);
    }

    private static byte[] ReadFrame(NetworkStream stream, int size, Stopwatch clock, int timeoutMs)
    {
        var frame = new byte[size];
        for (var offset = 0; offset < size;)
        {
            stream.ReadTimeout = TimeRemaining(clock, timeoutMs);
            var count = stream.Read(frame, offset, size - offset);
            if (count == 0) throw new EndOfStreamException();
            offset += count;
        }
        return frame;
    }

    private static string Describe(Outcome result)
    {
        switch (result)
        {
            case Outcome.NotRequired: return "无需检测";
            case Outcome.Passed: return "通过";
            case Outcome.Failed: return "失败";
            case Outcome.Timeout: return "超时";
            case Outcome.Refused: return "连接被拒绝";
            case Outcome.Rejected: return "认证被拒绝";
            case Outcome.InvalidConfiguration: return "凭据格式无效，每项须为 1～255 字节";
            case Outcome.InvalidResponse: return "代理返回了无效的协议响应";
            case Outcome.PolicyDenied: return "被代理策略拒绝";
            case Outcome.NetworkUnreachable: return "上游无法到达目标网络";
            case Outcome.HostUnreachable: return "上游报告目标主机不可达";
            case Outcome.TtlExpired: return "上游报告 TTL 到期";
            case Outcome.Unsupported: return "代理不支持此请求";
            default: return "未检测";
        }
    }

    internal static string Summarize(string trace, string second, string expected)
    {
        var result = trace == null ? null : CommercialRouting.ReadTrace(trace);
        var parts = (result ?? "").Split(new[] { " · " }, StringSplitOptions.None);
        var first = parts.Length == 2 ? Address(parts[1]) : null;
        var ip = Address(second);
        var measurements = "\r\nCloudflare · " + (first == null ? "无有效地址" : result) + "\r\nipify · " + (ip ?? "无有效地址");
        if (first == null || ip == null) return "未完成双测点验证" + measurements;
        IPAddress firstAddress = IPAddress.Parse(first), secondAddress = IPAddress.Parse(ip);
        if (firstAddress.AddressFamily != secondAddress.AddressFamily)
            return "测点返回不同地址族，无法比较固定 IPv4" + measurements;
        if (firstAddress.AddressFamily != AddressFamily.InterNetwork)
            return "两个测点均返回 IPv6，仍需验证固定 IPv4" + measurements;
        if (first != ip) return "两个测点出口不一致" + measurements;
        if (expected != null && ip != expected) return "实测出口与预期不符 · 预期 " + expected + measurements;
        if (parts[0] != "JP") return "代理可用 · 实测地区为 " + parts[0] + measurements;
        return (expected == null ? "代理可用 · 两个测点的日本出口一致" : "代理可用 · 出口符合预期") + measurements;
    }

    internal static string Address(string body)
    {
        var text = (body ?? "").Trim();
        IPAddress address;
        return IPAddress.TryParse(text, out address) &&
            (address.AddressFamily == AddressFamily.InterNetworkV6 || address.ToString() == text)
            ? address.ToString() : null;
    }

    internal static string CurlProxy(ExitEndpoint endpoint)
    {
        var host = endpoint.Host.Contains(":") ? "[" + endpoint.Host + "]" : endpoint.Host;
        var auth = endpoint.User == null ? "" : Uri.EscapeDataString(endpoint.User) + ":" +
            Uri.EscapeDataString(endpoint.Password) + "@";
        return (endpoint.Scheme == "socks5" ? "socks5h" : "http") + "://" + auth + host + ":" + endpoint.Port;
    }

    private static Tuple<string, string> Fetch(ExitEndpoint endpoint, string url)
    {
        var exe = Path.Combine(Environment.SystemDirectory, "curl.exe");
        if (!File.Exists(exe)) return Tuple.Create<string, string>(null, "系统未安装 curl");
        var start = new ProcessStartInfo(exe, "-q --config - --silent --fail --connect-timeout 5 --max-time 10" +
            " --max-filesize 16384 --noproxy \"\" --proto =https \"" + url + "\"")
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true,
            RedirectStandardOutput = true
        };
        var watch = Stopwatch.StartNew();
        try
        {
            using (var process = Process.Start(start))
            {
                var output = process.StandardOutput.ReadToEndAsync();
                using (var config = process.StandardInput) config.WriteLine("proxy = \"" + CurlProxy(endpoint) + "\"");
                if (!process.WaitForExit(11500))
                {
                    process.Kill();
                    return Tuple.Create<string, string>(null, "请求超时");
                }
                switch (process.ExitCode)
                {
                    case 0: return Tuple.Create(output.GetAwaiter().GetResult(), watch.ElapsedMilliseconds + " ms");
                    case 5: return Tuple.Create<string, string>(null, "无法解析代理主机");
                    case 7: return Tuple.Create<string, string>(null, "无法连接代理");
                    case 28: return Tuple.Create<string, string>(null, "请求超时");
                    case 35: return Tuple.Create<string, string>(null, "TLS 握手失败");
                    case 60: return Tuple.Create<string, string>(null, "TLS 证书校验失败");
                    case 67: return Tuple.Create<string, string>(null, "代理身份验证失败");
                    case 97: return Tuple.Create<string, string>(null, "代理协议握手失败");
                    default: return Tuple.Create<string, string>(null, "请求失败 · curl " + process.ExitCode);
                }
            }
        }
        catch (IOException) { return Tuple.Create<string, string>(null, "无法读取代理响应"); }
        catch (System.ComponentModel.Win32Exception) { return Tuple.Create<string, string>(null, "无法启动检测"); }
    }
}
