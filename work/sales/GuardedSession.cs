using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

internal sealed class GuardedRelay : IDisposable
{
    private readonly object sync = new object();
    private readonly TcpListener listener = new TcpListener(IPAddress.Loopback, 0);
    private readonly HashSet<TcpClient> sockets = new HashSet<TcpClient>();
    private readonly TaskCompletionSource<string> tripped = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly Stopwatch lease = new Stopwatch();
    private readonly Timer watchdog;
    private readonly int upstreamPort, leaseMilliseconds;
    private string failure;
    private bool disposed;

    internal int Port { get; private set; }
    internal string Failure { get { lock (sync) return failure; } }
    internal Task<string> Tripped { get { return tripped.Task; } }

    internal GuardedRelay(int upstreamPort, int leaseMilliseconds)
    {
        this.upstreamPort = upstreamPort;
        this.leaseMilliseconds = leaseMilliseconds;
        listener.ExclusiveAddressUse = true;
        listener.Start(128);
        Port = ((IPEndPoint)listener.LocalEndpoint).Port;
        watchdog = new Timer(_ => Expire(), null, 100, 100);
        Task.Run((Func<Task>)Accept);
    }

    internal bool Renew()
    {
        lock (sync)
        {
            Expire();
            if (disposed || failure != null) return false;
            lease.Restart();
            return true;
        }
    }

    internal void RunWithLease(Action action)
    {
        lock (sync)
        {
            Expire();
            if (disposed || failure != null || !lease.IsRunning) throw new IOException(failure ?? "代理出口尚未验证");
            action();
        }
    }

    private void Expire()
    {
        lock (sync)
        {
            if (lease.IsRunning && lease.ElapsedMilliseconds >= leaseMilliseconds)
                Trip("出口复验超时");
        }
    }

    internal void Trip(string reason)
    {
        lock (sync)
        {
            if (failure != null) return;
            failure = reason;
            lease.Stop();
            foreach (var socket in sockets) socket.Close();
            sockets.Clear();
            tripped.TrySetResult(failure);
        }
    }

    private async Task Accept()
    {
        while (true)
        {
            TcpClient client;
            try { client = await listener.AcceptTcpClientAsync().ConfigureAwait(false); }
            catch (SocketException) { Trip("本地代理监听已停止"); return; }
            catch (ObjectDisposedException) { return; }
            var transfer = Forward(client);
        }
    }

    private async Task Forward(TcpClient client)
    {
        using (client)
        using (var upstream = new TcpClient())
        {
            try
            {
                Task connection;
                lock (sync)
                {
                    Expire();
                    if (disposed || failure != null || !lease.IsRunning || sockets.Count >= 256) return;
                    sockets.Add(client);
                    sockets.Add(upstream);
                    connection = upstream.ConnectAsync(IPAddress.Loopback, upstreamPort);
                }
                await connection.ConfigureAwait(false);
                var input = client.GetStream();
                var output = upstream.GetStream();
                var upload = input.CopyToAsync(output, 16384);
                var download = output.CopyToAsync(input, 16384);
                await Task.WhenAny(upload, download).ConfigureAwait(false);
                client.Close();
                upstream.Close();
                await Task.WhenAll(upload, download).ConfigureAwait(false);
            }
            catch (IOException) { }
            catch (SocketException) { Trip("专用代理不可用"); }
            catch (ObjectDisposedException) { }
            finally
            {
                lock (sync)
                {
                    sockets.Remove(upstream);
                    sockets.Remove(client);
                }
            }
        }
    }

    public void Dispose()
    {
        lock (sync)
        {
            if (disposed) return;
            disposed = true;
            Trip("保护已停止");
            listener.Stop();
            watchdog.Dispose();
        }
    }
}

internal sealed class GuardedSession : IDisposable
{
    internal const string TraceUrl = "https://www.cloudflare.com/cdn-cgi/trace";
    private const string AlternateTraceUrl = "https://1.1.1.1/cdn-cgi/trace";
    private const string IpWitness = "https://api.ipify.org/";
    private const string DnsUrl = "https://dns.google/resolve?name=claude.ai&type=A";
    private readonly Process core;
    private readonly Action stopCore;
    private readonly GuardedRelay relay;
    private readonly CancellationTokenSource stop = new CancellationTokenSource();
    private readonly Func<string, int, string> fetch;
    private readonly int corePort;
    private Task monitor;
    private bool disposed;

    internal int Port { get { return relay.Port; } }
    internal string Exit { get; private set; }
    internal string Failure { get { return relay.Failure; } }
    internal Task<string> Tripped { get { return relay.Tripped; } }
    internal void ResumeProtectedProcess(Action resume)
    {
        relay.RunWithLease(() =>
        {
            if (core.HasExited) throw new IOException("专用代理已退出");
            resume();
        });
    }

    internal static string BrowserArguments(string profile, int port, string url)
    {
        return "--disable-extensions --disable-background-networking " + BrowserSettings.Arguments(profile, port, url);
    }

    private GuardedSession(Process core, int corePort, Action stopCore, Func<string, int, string> fetch, int leaseMilliseconds)
    {
        this.core = core;
        this.corePort = corePort;
        this.stopCore = stopCore;
        this.fetch = fetch;
        relay = new GuardedRelay(corePort, leaseMilliseconds);
    }

    internal static GuardedSession Start(string corePath, string folder, ExitEndpoint endpoint, RoutingPolicy policy, string expectedExit)
    {
        Directory.CreateDirectory(folder);
        var reserve = new TcpListener(IPAddress.Loopback, 0);
        reserve.Start();
        var port = ((IPEndPoint)reserve.LocalEndpoint).Port;
        reserve.Stop();
        var config = Path.Combine(folder, Guid.NewGuid().ToString("N") + ".yaml");
        var baseline = "mixed-port: " + port + "\nbind-address: 127.0.0.1\nallow-lan: false\nlog-level: silent\n" +
            "dns:\n  enable: true\n  nameserver: ['https://8.8.8.8/dns-query#" + CommercialRouting.Group + "']\n" +
            "rules: [\"MATCH," + CommercialRouting.Group + "\"]\n";
        Process core = null;
        try
        {
            File.WriteAllText(config, CommercialRouting.Compose(baseline, endpoint, policy, strictGroup: true), new UTF8Encoding(false));
            core = Process.Start(new ProcessStartInfo(corePath, "-d \"" + folder + "\" -f \"" + config + "\"")
                { UseShellExecute = false, CreateNoWindow = true, WindowStyle = ProcessWindowStyle.Hidden });
            for (var attempt = 0; ; attempt++)
            {
                if (core.HasExited || attempt >= 32) throw new IOException("专用代理启动失败。");
                try { using (var check = new TcpClient("127.0.0.1", port)) { } break; }
                catch (SocketException) { Thread.Sleep(125); }
            }
            File.Delete(config);
        }
        catch
        {
            if (core != null) StopCore(core);
            throw;
        }
        finally { if (File.Exists(config)) File.Delete(config); }
        return Start(core, port, () => StopCore(core), expectedExit, CommercialRouting.FetchDiagnostic, 10000);
    }

    internal static GuardedSession Start(PrivateMihomoRuntime runtime, string expectedExit,
        Func<string, int, string> fetch = null, int leaseMilliseconds = 10000)
    {
        return Start(runtime.Core, runtime.Port, runtime.Dispose, expectedExit, fetch ?? CommercialRouting.FetchDiagnostic, leaseMilliseconds);
    }

    private static GuardedSession Start(Process core, int port, Action stopCore, string expectedExit,
        Func<string, int, string> fetch, int leaseMilliseconds)
    {
        GuardedSession session = null;
        try
        {
            session = new GuardedSession(core, port, stopCore, fetch, leaseMilliseconds);
            core.Exited += session.CoreExited;
            core.EnableRaisingEvents = true;
            NetworkChange.NetworkAddressChanged += session.NetworkChanged;
            NetworkChange.NetworkAvailabilityChanged += session.NetworkUnavailable;
            string exit, reason;
            if (core.HasExited) throw new IOException("专用代理已退出");
            if (!session.Verify(expectedExit, out exit, out reason)) throw new IOException(session.Failure ?? reason);
            if (!session.relay.Renew()) throw new IOException(session.Failure ?? "专用代理不可用");
            session.Exit = exit;
            session.monitor = Task.Run((Func<Task>)session.Monitor);
            return session;
        }
        catch
        {
            if (session != null) session.Dispose();
            else stopCore();
            throw;
        }
    }

    private bool Verify(string expected, out string exit, out string reason)
    {
        var trace = Task.Run(() =>
        {
            var body = fetch(TraceUrl, corePort);
            var primary = body == null ? null : CommercialRouting.ReadTrace(body);
            if (primary != null && primary.Contains(" · ")) return primary;
            body = fetch(AlternateTraceUrl, corePort);
            return body == null ? null : CommercialRouting.ReadTrace(body);
        });
        var other = Task.Run(() => fetch(IpWitness, corePort));
        var dns = Task.Run(() => fetch(DnsUrl, corePort));
        var text = other.GetAwaiter().GetResult();
        IPAddress address;
        var ip = text == null ? null : text.Trim();
        if (!IPAddress.TryParse(ip, out address) || address.AddressFamily != AddressFamily.InterNetwork || address.ToString() != ip)
            ip = null;
        return CheckHealth(trace.GetAwaiter().GetResult(), ip, dns.GetAwaiter().GetResult(), expected, out exit, out reason);
    }

    internal static bool CheckHealth(string trace, string ip, string dns, string expected, out string exit, out string reason)
    {
        exit = null;
        reason = "Cloudflare 出口探测失败";
        if (trace == null || !trace.Contains(" · ")) return false;
        reason = "第二出口测点不可用";
        if (ip == null) return false;
        if (trace != "JP · " + ip || (expected != null && expected != ip))
        {
            reason = "出口不一致或已变更";
            return false;
        }
        reason = "加密 DNS 校验失败";
        var answer = CommercialRouting.ReadDiagnosticJson<DnsAnswer>(dns);
        if (answer == null || answer.Status != 0 || answer.Answer == null || !answer.Answer.Any(record =>
        {
            IPAddress address;
            return record != null && record.type == 1 && IPAddress.TryParse(record.data, out address) &&
                address.AddressFamily == AddressFamily.InterNetwork;
        })) return false;
        exit = ip;
        reason = null;
        return true;
    }

    private async Task Monitor()
    {
        try
        {
            while (Failure == null)
            {
                await Task.Delay(2000, stop.Token).ConfigureAwait(false);
                string exit, reason;
                if (!Verify(Exit, out exit, out reason)) { relay.Trip(reason); return; }
                if (!relay.Renew()) return;
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception) { relay.Trip("无法完成出口复验"); }
    }

    private void CoreExited(object sender, EventArgs args) { relay.Trip("专用代理已退出"); }
    private void NetworkChanged(object sender, EventArgs args) { relay.Trip("网络地址已变化"); }
    private void NetworkUnavailable(object sender, NetworkAvailabilityEventArgs args)
    { if (!args.IsAvailable) relay.Trip("网络已断开"); }

    public void Dispose()
    {
        if (disposed) return;
        disposed = true;
        relay.Dispose();
        stop.Cancel();
        NetworkChange.NetworkAddressChanged -= NetworkChanged;
        NetworkChange.NetworkAvailabilityChanged -= NetworkUnavailable;
        core.Exited -= CoreExited;
        try { stopCore(); }
        finally
        {
            if (monitor == null) stop.Dispose();
            else monitor.ContinueWith(_ => stop.Dispose(), TaskScheduler.Default);
        }
    }

    private static void StopCore(Process process)
    {
        using (process)
        {
            try { if (!process.HasExited) { process.Kill(); process.WaitForExit(1500); } }
            catch (InvalidOperationException) { }
        }
    }

    private sealed class DnsAnswer { public int Status { get; set; } public DnsRecord[] Answer { get; set; } }
    private sealed class DnsRecord { public int type { get; set; } public string data { get; set; } }
}
