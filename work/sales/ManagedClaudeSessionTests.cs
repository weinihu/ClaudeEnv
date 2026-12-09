using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

internal static class ManagedClaudeSessionTests
{
    private const string FixtureRoot = "--managed-claude-fixture-root";
    private const string FixtureChild = "--managed-claude-fixture-child";
    private const string ExpectedExit = "203.0.113.10";
    private const string OtherExit = "203.0.113.11";
    private const string IpWitness = "https://api.ipify.org/";
    private const string DnsWitness = "https://dns.google/resolve?name=claude.ai&type=A";
    private const int Timeout = 8000;

    internal static bool RunFixture(string[] args)
    {
        if (args.Length == 1 && args[0] == FixtureChild)
        {
            Thread.Sleep(Timeout * 4);
            return true;
        }
        if (args.Length != 2 || args[0] != FixtureRoot) return false;

        var port = Int32.Parse(args[1], CultureInfo.InvariantCulture);
        using (var client = new TcpClient(IPAddress.Loopback.ToString(), port))
        using (var channel = client.GetStream())
        using (var child = Process.Start(FixtureStart(FixtureChild)))
        using (var writer = new BinaryWriter(channel))
        {
            writer.Write(child.Id);
            writer.Flush();
            channel.ReadTimeout = Timeout * 4;
            channel.ReadByte();
        }
        return true;
    }

    internal static void Run(RoutingPolicy policy)
    {
        TestStartupRejected(policy, OtherExit, "出口不一致");
        TestStartupRejected(policy, null, "第二出口测点不可用");
        TestStartupRejected(policy, ExpectedExit, "加密 DNS 校验失败", dnsWorks: false);
        Console.WriteLine("MANAGED_CLAUDE_UNHEALTHY_START=PASS");

        TestFailureBeforeResume(policy);
        Console.WriteLine("MANAGED_CLAUDE_SUSPENDED_START_REJECTED=PASS");

        TestRunningSession(policy, (runtime, probes, session, fixture) => session.Dispose(), "保护已停止");
        Console.WriteLine("MANAGED_CLAUDE_OWNER_CLOSE=PASS");

        TestRunningSession(policy, (runtime, probes, session, fixture) => Volatile.Write(ref probes.Exit, OtherExit), "出口不一致");
        Console.WriteLine("MANAGED_CLAUDE_EXIT_CHANGE=PASS");

        TestRunningSession(policy, (runtime, probes, session, fixture) => runtime.Core.Kill(), "专用代理已退出");
        Console.WriteLine("MANAGED_CLAUDE_CORE_EXIT=PASS");

        TestRunningSession(policy, (runtime, probes, session, fixture) =>
        {
            Volatile.Write(ref probes.BlockTrace, 1);
            Check(probes.TraceBlocked.Task.Wait(Timeout), "a recheck is still pending when exercising the health lease");
        }, "出口复验超时", leaseMilliseconds: 4500);
        Console.WriteLine("MANAGED_CLAUDE_LEASE_EXPIRY=PASS");

        TestRunningSession(policy, (runtime, probes, session, fixture) => fixture.FinishRoot(), ManagedClaudeSession.Completed);
        Console.WriteLine("MANAGED_CLAUDE_NATURAL_EXIT=PASS");
    }

    private static void TestFailureBeforeResume(RoutingPolicy policy)
    {
        using (var probes = new Probes())
        using (var runtime = StartRuntime(policy, 1))
        using (var core = HoldProcess(runtime.Core.Id))
        using (var route = GuardedSession.Start(runtime, ExpectedExit, probes.Fetch))
        {
            var enteredRelease = false;
            var resumed = false;
            var mixedPort = runtime.Port;
            IOException failure = null;
            try
            {
                using (ManagedClaudeSession.Start(route, (port, release) =>
                {
                    return ManagedProcessJob.Start(FixtureStart(FixtureChild), newConsole: false, release: resume =>
                    {
                        enteredRelease = true;
                        Volatile.Write(ref probes.Exit, OtherExit);
                        Check(route.Tripped.Wait(Timeout), "the route trips while Claude is suspended");
                        release(() =>
                        {
                            resumed = true;
                            resume();
                        });
                    });
                })) { }
            }
            catch (IOException error) { failure = error; }

            Check(enteredRelease && !resumed, "a route failure keeps the suspended process from running");
            Check(failure != null && failure.Message.Contains("出口不一致"), "startup reports the route failure");
            Check(core.WaitForExit(Timeout) && !CanConnect(route.Port) && !CanConnect(mixedPort),
                "a startup failure closes the relay and its private core");
        }
    }

    private static void TestStartupRejected(RoutingPolicy policy, string exit, string expectedReason, bool dnsWorks = true)
    {
        using (var probes = new Probes { Exit = exit, DnsWorks = dnsWorks })
        using (var runtime = StartRuntime(policy, 1))
        using (var core = HoldProcess(runtime.Core.Id))
        {
            var launched = false;
            var mixedPort = runtime.Port;
            IOException failure = null;
            try
            {
                using (var route = GuardedSession.Start(runtime, ExpectedExit, probes.Fetch))
                using (ManagedClaudeSession.Start(route, (port, release) =>
                {
                    launched = true;
                    throw new InvalidOperationException("An unhealthy route reached the launch callback.");
                })) { }
            }
            catch (IOException error) { failure = error; }

            Check(failure != null && failure.Message.Contains(expectedReason), "initial check reports " + expectedReason);
            Check(!launched, "an unhealthy route never launches Claude");
            Check(core.WaitForExit(Timeout) && !CanConnect(mixedPort), "an unhealthy route stops its private core");
        }
    }

    private static void TestRunningSession(RoutingPolicy policy,
        Action<PrivateMihomoRuntime, Probes, ManagedClaudeSession, ProcessFixture> trigger, string expectedReason,
        int leaseMilliseconds = 10000)
    {
        var upstream = new TcpListener(IPAddress.Loopback, 0);
        upstream.Start();
        try
        {
            var upstreamPort = ((IPEndPoint)upstream.LocalEndpoint).Port;
            using (var probes = new Probes())
            using (var fixture = new ProcessFixture())
            using (var runtime = StartRuntime(policy, upstreamPort))
            using (var core = HoldProcess(runtime.Core.Id))
            using (var route = GuardedSession.Start(runtime, ExpectedExit, probes.Fetch, leaseMilliseconds))
            using (var session = ManagedClaudeSession.Start(route, (port, release) =>
            {
                Check(port == route.Port && port != runtime.Port, "Claude launches through the guarded relay");
                return fixture.Launch(release);
            }))
            using (var client = new TcpClient(IPAddress.Loopback.ToString(), route.Port))
            using (var tunnel = client.GetStream())
            {
                fixture.ReadChild();
                Check(session.Status == null && session.Exit == ExpectedExit && fixture.IsAlive,
                    "the healthy route starts a Claude process and its descendant");

                tunnel.ReadTimeout = tunnel.WriteTimeout = Timeout;
                const string target = "claude-probe.invalid";
                var request = Encoding.ASCII.GetBytes("CONNECT " + target + ":443 HTTP/1.1\r\nHost: " + target + ":443\r\n\r\n");
                tunnel.Write(request, 0, request.Length);
                Check(upstream.Server.Poll(Timeout * 1000, SelectMode.SelectRead), "the relay reaches the loopback SOCKS5 upstream");

                using (var peer = upstream.AcceptTcpClient())
                using (var socks = peer.GetStream())
                {
                    socks.ReadTimeout = socks.WriteTimeout = Timeout;
                    EstablishSocksTunnel(socks, tunnel, target);
                    trigger(runtime, probes, session, fixture);

                    Check(SpinWait.SpinUntil(() => session.Status != null, Timeout), "the managed session records a stop reason");
                    Check(session.Status.Contains(expectedReason), "the managed session reports " + expectedReason + ", got " + session.Status);
                    Check(fixture.WaitForExit() && core.WaitForExit(Timeout), "the Claude process tree and private core exit");
                    Check(IsClosed(tunnel), "the relay closes an existing tunnel");
                    Check(!CanConnect(route.Port) && !CanConnect(runtime.Port), "the stopped session refuses new relay and core connections");
                }
            }
        }
        finally { upstream.Stop(); }
    }

    private static PrivateMihomoRuntime StartRuntime(RoutingPolicy policy, int upstreamPort)
    {
        var endpoint = ExitEndpoint.Parse("socks5://127.0.0.1:" + upstreamPort.ToString(CultureInfo.InvariantCulture));
        return PrivateMihomoRuntime.Start(endpoint, policy);
    }

    private static void EstablishSocksTunnel(Stream socks, Stream tunnel, string target)
    {
        Check(socks.ReadByte() == 5, "the core sends a SOCKS5 greeting");
        var count = socks.ReadByte();
        Check(count == 1 && socks.ReadByte() == 0, "the fixture uses a no-authentication SOCKS5 connection");
        socks.Write(new byte[] { 5, 0 }, 0, 2);

        var header = ReadBytes(socks, 4);
        Check(header[0] == 5 && header[1] == 1 && header[3] == 3, "the core sends a domain CONNECT");
        var hostname = Encoding.ASCII.GetString(ReadBytes(socks, ReadBytes(socks, 1)[0]));
        var port = ReadBytes(socks, 2);
        Check(hostname == target && port[0] == 1 && port[1] == 187, "SOCKS5 receives the requested host and port");
        socks.Write(new byte[] { 5, 0, 0, 1, 127, 0, 0, 1, 0, 0 }, 0, 10);

        var response = new StringBuilder();
        while (response.Length < 1024)
        {
            var value = tunnel.ReadByte();
            if (value < 0) break;
            response.Append((char)value);
            if (response.Length >= 4 && response.ToString(response.Length - 4, 4) == "\r\n\r\n") break;
        }
        Check(response.ToString().StartsWith("HTTP/1.1 200", StringComparison.Ordinal), "the live relay accepts HTTP CONNECT");
        tunnel.WriteByte(42);
        Check(socks.ReadByte() == 42, "the live relay carries bytes upstream");
        socks.WriteByte(67);
        Check(tunnel.ReadByte() == 67, "the live relay carries bytes downstream");
    }

    private static byte[] ReadBytes(Stream stream, int count)
    {
        var bytes = new byte[count];
        var read = 0;
        while (read < count)
        {
            var step = stream.Read(bytes, read, count - read);
            if (step == 0) throw new EndOfStreamException();
            read += step;
        }
        return bytes;
    }

    private static bool IsClosed(Stream stream)
    {
        try { return stream.ReadByte() == -1; }
        catch (IOException error)
        {
            var socketError = error.InnerException as SocketException;
            return socketError != null && (socketError.SocketErrorCode == SocketError.ConnectionReset ||
                socketError.SocketErrorCode == SocketError.ConnectionAborted);
        }
    }

    private static bool CanConnect(int port)
    {
        try { using (new TcpClient(IPAddress.Loopback.ToString(), port)) return true; }
        catch (SocketException error)
        {
            if (error.SocketErrorCode != SocketError.ConnectionRefused) throw;
            return false;
        }
    }

    private static ProcessStartInfo FixtureStart(string arguments)
    {
        return new ProcessStartInfo(Assembly.GetExecutingAssembly().Location, arguments)
        { UseShellExecute = false, CreateNoWindow = true };
    }

    private static Process HoldProcess(int pid)
    {
        var process = Process.GetProcessById(pid);
        try
        {
            Check(process.Handle != IntPtr.Zero, "the fixture holds the original process identity");
            return process;
        }
        catch { process.Dispose(); throw; }
    }

    private static void Check(bool condition, string test)
    {
        if (!condition) throw new Exception("Failed: " + test);
    }

    private sealed class Probes : IDisposable
    {
        internal string Exit = ExpectedExit;
        internal bool DnsWorks = true;
        internal int BlockTrace;
        internal readonly TaskCompletionSource<bool> TraceBlocked = new TaskCompletionSource<bool>();
        private readonly TaskCompletionSource<bool> release = new TaskCompletionSource<bool>();

        internal string Fetch(string url, int port)
        {
            if (url == DnsWitness) return DnsWorks ? "{\"Status\":0,\"Answer\":[{\"type\":1,\"data\":\"192.0.2.12\"}]}" : null;
            var exit = Volatile.Read(ref Exit);
            if (url == IpWitness) return exit;
            if (url == GuardedSession.TraceUrl && Volatile.Read(ref BlockTrace) != 0)
            {
                TraceBlocked.TrySetResult(true);
                release.Task.Wait(Timeout);
            }
            return "ip=" + (exit ?? ExpectedExit) + "\nloc=JP\n";
        }

        public void Dispose()
        {
            release.TrySetResult(true);
        }
    }

    private sealed class ProcessFixture : IDisposable
    {
        private readonly TcpListener listener = new TcpListener(IPAddress.Loopback, 0);
        private TcpClient channel;
        private Process root, child;
        internal bool IsAlive { get { return !root.HasExited && !child.HasExited; } }

        internal ProcessFixture() { listener.Start(); }

        internal ManagedProcessJob Launch(Action<Action> release)
        {
            var port = ((IPEndPoint)listener.LocalEndpoint).Port.ToString(CultureInfo.InvariantCulture);
            var job = ManagedProcessJob.Start(FixtureStart(FixtureRoot + " " + port), newConsole: false, release: release);
            try { root = HoldProcess(job.Process.Id); return job; }
            catch { job.Dispose(); throw; }
        }

        internal void ReadChild()
        {
            Check(listener.Server.Poll(Timeout * 1000, SelectMode.SelectRead), "the root process starts its descendant");
            channel = listener.AcceptTcpClient();
            channel.ReceiveTimeout = Timeout;
            using (var reader = new BinaryReader(channel.GetStream(), Encoding.UTF8, true))
                child = HoldProcess(reader.ReadInt32());
        }

        internal void FinishRoot() { channel.GetStream().WriteByte(1); }
        internal bool WaitForExit() { return root.WaitForExit(Timeout) && child.WaitForExit(Timeout); }

        public void Dispose()
        {
            if (channel != null) channel.Dispose();
            if (root != null) root.Dispose();
            if (child != null) child.Dispose();
            listener.Stop();
        }
    }
}
