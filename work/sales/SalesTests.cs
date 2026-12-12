using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.IO.Pipes;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using YamlDotNet.RepresentationModel;

internal static class SalesTests
{
    private const string Baseline = "mode: rule\nmixed-port: 17897\ndns:\n  enable: true\n  nameserver: [1.1.1.1]\n" +
        "  nameserver-policy:\n    '+.example.org': [8.8.4.4]\nrules:\n  - MATCH,DIRECT\n";
    private static readonly JavaScriptSerializer Json = new JavaScriptSerializer();

    [STAThread]
    private static void Main(string[] args)
    {
        try { Run(args); }
        catch (Exception error)
        {
            Console.OutputEncoding = Encoding.UTF8;
            Console.Error.WriteLine(error.GetType().FullName + ": " + error.Message);
            Console.Error.WriteLine(error.StackTrace);
            Environment.ExitCode = 1;
        }
    }

    private static void Run(string[] args)
    {
        if (ManagedClaudeSessionTests.RunFixture(args)) return;
        if (args.Length == 1 && args[0] == ProtectionControlTests.Mode)
        {
            ProtectionControlTests.Run();
            return;
        }
        if (args.Length == 1 && args[0] == "--protection-service-install")
        {
            ProtectionServiceInstallTests.Run();
            return;
        }
        if (args.Length == 1 && args[0] == "--protection-service-lifecycle")
        {
            ProtectionServiceLifecycleTests.Run();
            return;
        }
        if (args.Length == 1 && args[0] == "--protection-service-recovery")
        {
            ProtectionServiceRecoveryTests.Run();
            return;
        }
        if (args.Length == 1 && args[0] == "--protection-service-host")
        {
            ProtectionServiceHostTests.Run(null);
            return;
        }
        if (args.Length == 1 && args[0] == "--protected-relay-tunnel")
        {
            ProtectionRelayTunnelTests.Run();
            return;
        }
        if (args.Length == 1 && args[0] == "--protection-service-control")
        {
            ProtectionServiceControlTests.Run();
            return;
        }
        if (args.Length == 1 && args[0] == "--protection-service-run")
        {
            ProtectionServiceRunTests.Run();
            return;
        }
        if (args.Length == 1 && args[0] == "--protection-service-runtime")
        {
            ProtectionServiceRuntimeTests.Run();
            return;
        }
        if (args.Length == 1 && args[0] == "--protection-broker-launch")
        {
            ProtectionBrokerLaunchTests.Run();
            return;
        }
        if (args.Length == 1 && args[0] == "--protection-appcontainer-launch")
        {
            ProtectionAppContainerLaunchTests.Run();
            return;
        }
        if (args.Length == 1 && args[0] == "--protection-broker-orchestration")
        {
            ProtectionBrokerChildOrchestrationTests.Run();
            return;
        }
        if (args.Length == 1 && args[0] == "--protection-broker-session-adapter")
        {
            ProtectionBrokerSessionAdapterTests.Run();
            return;
        }
        if (args.Length == 1 && args[0] == "--protected-claude-launch")
        {
            ProtectedClaudeLauncherTests.Run();
            ClaudeDesktopLauncherTests.Run();
            return;
        }
        if (args.Length == 1 && args[0] == "--protection-service-deployment")
        {
            ProtectionServiceDeploymentTests.Run();
            return;
        }
        if (args.Length == 2 && args[0] == "--protection-service-host")
        {
            ProtectionServiceHostTests.Run(args[1]);
            return;
        }
        if (args.Length == 2 && args[0] == ProtectionControlTests.ClientMode)
        {
            ProtectionControlTests.RunPipeClient(args[1]);
            return;
        }
        if (args.Length == 1 && args[0] == "--protected-host-protocol")
        {
            TestProtectedHostProtocol();
            return;
        }
        if (args.Length == 1 && args[0] == "--adapter-tunnel-protocol")
        {
            TestAdapterTunnelProtocol();
            return;
        }
        if (args.Length == 1 && args[0] == "--protected-connect-parser")
        {
            TestProtectedConnectParser();
            return;
        }
        if (args.Length == 1 && args[0] == "--protected-connect-listener")
        {
            TestProtectedConnectListener();
            return;
        }
        if (args.Length == 1 && args[0] == "--protected-wfp-policy")
        {
            WindowsWfpPolicySessionTests.Run();
            return;
        }
        if (args.Length == 1 && args[0] == "--windows-registry-proxy-environment")
        {
            TestWindowsRegistryProxyEnvironment();
            return;
        }
        if (args.Length == 1 && args[0] == "--browser-probe-fixture")
        {
            TestBrowserProbeRuntime();
            return;
        }
        if (args.Length == 1 && args[0] == "--private-runtime-fixture-exit") return;
        if (args.Length == 1 && args[0] == "--private-runtime-fixture-wait")
        {
            Thread.Sleep(15000);
            return;
        }
        AppDomain.CurrentDomain.AssemblyResolve += (sender, eventArgs) => {
            if (new AssemblyName(eventArgs.Name).Name != "YamlDotNet") return null;
            using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("YamlDotNet.dll"))
            using (var copy = new MemoryStream()) { stream.CopyTo(copy); return Assembly.Load(copy.ToArray()); }
        };
        var policy = Json.Deserialize<RoutingPolicy>(File.ReadAllText(args[0]));
        TestBrowserProbeAsset();
        TestBrowserProbePolicy();
        TestRouting(policy);
        TestCircuitBreaker();
        TestLocalTools();
        TestStaticSocks5();
        TestClaudeProxyEnvironment();
        TestClashVergeLauncher();
        if (args.Length > 1 && args[1] == "standalone-core") TestStandaloneCore();
        if (args.Length > 1 && args[1] == "private-runtime") TestPrivateRuntime(policy);
        if (args.Length > 1 && args[1] == "managed-claude") ManagedClaudeSessionTests.Run(policy);
        if (args.Length > 1 && args[1] == "native-claude-version") CheckNativeClaudeVersion();
        if (args.Length > 1 && args[1] == "clash-path")
        {
            Check(File.Exists(ClashVergeLauncher.FindExecutable()), "installed Clash Verge executable resolves for launch");
            Console.WriteLine("CLASH_LAUNCH_PATH=PASS");
        }
        if (args.Length > 1 && args[1] == "live")
        {
            string card = Console.ReadLine();
            using (var license = new LicenseClient())
            {
                var token = license.Activate(card);
                var authorized = license.Check(token);
                Check(authorized.domains.SequenceEqual(policy.domains), "C# device proof and policy round trip");
            }
        }
        if (args.Length > 1 && args[1] == "render") Render(args[2]);
        if (args.Length > 1 && args[1] == "clash-ready") ClashVergeLauncher.EnsureReady();
        if (args.Length > 1 && args[1] == "activate-ui") TestActivationUI(Console.ReadLine(), args[2]);
        if (args.Length > 1 && args[1] == "trial") TestTrial(policy, args[2]);
        if (args.Length > 1 && args[1] == "fixture")
            File.WriteAllText(args[2], CommercialRouting.Compose(Baseline,
                ExitEndpoint.Parse("socks5://example:example@203.0.113.10:1080"), policy));
        if (args.Length > 1 && args[1] == "core")
            TestCore(policy, args[2], args[3], args[4], args.Length > 5 ? Int32.Parse(args[5]) : 0);
        if (args.Length > 1 && args[1] == "guard-core")
            TestGuardCore(policy, args[2], args[3], args[4], args.Length > 5 ? Int32.Parse(args[5]) : 0);
        if (args.Length > 1 && args[1] == "static-connect") TestStaticProxyConnectivity(args[2]);
        if (args.Length > 1 && args[1] == "static-check")
        {
            if (args.Length < 5) throw new ArgumentException("static-check requires a fixture port and expected exit IP.");
            var result = StaticProxyCheck.Run(ReadFixtureExit(args[2], args.Length > 3 ? Int32.Parse(args[3]) : 0),
                args[4]).GetAwaiter().GetResult();
            var matches = result.StartsWith("代理可用 · 出口符合预期", StringComparison.Ordinal);
            Console.WriteLine(matches ? "STATIC_PROXY_EGRESS=PASS" : "STATIC_PROXY_EGRESS=FAIL");
            Check(matches, "static proxy returns the expected exit on both endpoints");
        }
        Console.WriteLine("Commercial client checks passed.");
    }

    private static void TestBrowserProbeAsset()
    {
        using (var resource = Assembly.GetExecutingAssembly().GetManifestResourceStream("BrowserProbe.js"))
        {
            Check(resource != null, "browser probe JavaScript is embedded in the client");
            using (var reader = new StreamReader(resource))
            {
                var script = reader.ReadToEnd();
                Check(script.Contains("RTCPeerConnection"), "browser probe inspects WebRTC ICE candidates");
                Check(script.Contains("navigator.language"), "browser probe reports the browser language");
                Check(script.Contains("latencies"), "browser probe reports latency samples");
            }
        }
        Console.WriteLine("BROWSER_PROBE_ASSET=PASS");
    }

    private static void TestBrowserProbePolicy()
    {
        Check(BrowserProbe.IsSafeForProtectedBrowser(new BrowserProbe.Ice { complete = true, publicUdp = 0 }),
            "protected browser accepts a completed ICE check with no public UDP candidates");
        Check(!BrowserProbe.IsSafeForProtectedBrowser(new BrowserProbe.Ice { complete = false, publicUdp = 0 }),
            "protected browser rejects an incomplete ICE check");
        Check(!BrowserProbe.IsSafeForProtectedBrowser(new BrowserProbe.Ice { complete = true, publicUdp = 1 }),
            "protected browser rejects a public UDP candidate");
        Console.WriteLine("BROWSER_PROBE_POLICY=PASS");
    }

    private static void TestBrowserProbeRuntime()
    {
        var edge = BrowserSettings.EdgePath();
        var result = BrowserProbe.Run(edge, 1, "en-US", "Arial", true, null, true)
            .GetAwaiter().GetResult();
        Check(result != null && result.rtc != null, "browser probe returns an ICE result");
        Check(result.language != null && result.language.StartsWith("en", StringComparison.OrdinalIgnoreCase),
            "browser probe returns the browser language");
        Check(result.zone != null && result.zone.Length > 0, "browser probe returns the browser time zone");
        Check(result.latencies != null && result.latencies.Length == 0,
            "latency-only browser probe does not perform external latency requests");
        Console.WriteLine("BROWSER_PROBE_RUNTIME=PASS");
    }

    private static void TestProtectedHostProtocol()
    {
        foreach (var message in new[] {
            "{\"command\":\"Start\",\"runToken\":\"fixture\"}",
            "{\"command\":\"Prepared\",\"processId\":42}",
            "{\"command\":\"Resume\"}",
            "{\"command\":\"Running\",\"processId\":42}",
            "{\"command\":\"Stop\"}",
            "{\"command\":\"Start\",\"workingDirectory\":\"项目\"}"
        })
        {
            using (var stream = new MemoryStream())
            {
                ProtectedHostProtocol.WriteMessage(stream, message);
                stream.Position = 0;
                Check(ProtectedHostProtocol.ReadMessage(stream) == message, "protected host pipe message round-trips exactly");
            }
        }

        using (var empty = new MemoryStream())
            Check(ProtectedHostProtocol.ReadMessage(empty) == null, "protected host recognizes clean pipe closure between messages");

        ExpectProtocolFailure(new byte[] { 0, 0, 0, 0 }, "protected host rejects an empty framed message");
        ExpectProtocolFailure(new byte[] { 1, 0, 1, 0 }, "protected host rejects a message above the size limit");
        ExpectProtocolFailure(new byte[] { 1, 0 }, "protected host rejects a truncated frame header");
        ExpectProtocolFailure(new byte[] { 3, 0, 0, 0, (byte)'{' }, "protected host rejects a truncated frame body");
        var badRead = ExpectProtocolFailure(new byte[] { 2, 0, 0, 0, 0xc3, 0x28 }, "protected host rejects invalid UTF-8");
        Check(badRead.InnerException == null && badRead.Message == "The protected host message is not valid UTF-8.",
            "protected host read error redacts invalid UTF-8 bytes");

        using (var stream = new MemoryStream())
        {
            InvalidDataException badWrite = null;
            try { ProtectedHostProtocol.WriteMessage(stream, "\ud800"); }
            catch (InvalidDataException error) { badWrite = error; }
            Check(badWrite != null, "protected host rejects invalid UTF-16 before writing UTF-8");
            Check(badWrite.InnerException == null && badWrite.Message == "The protected host message cannot be encoded as UTF-8.",
                "protected host write error redacts invalid UTF-16 characters");
            Check(stream.Length == 0, "protected host writes no frame for invalid UTF-16");
        }

        var oversizedWriteRejected = false;
        try
        {
            using (var stream = new MemoryStream()) ProtectedHostProtocol.WriteMessage(stream, new string('x', 10000), 64);
        }
        catch (InvalidDataException) { oversizedWriteRejected = true; }
        Check(oversizedWriteRejected, "protected host rejects an oversized outgoing message");
        Console.WriteLine("PROTECTED_HOST_PROTOCOL=PASS");
    }

    private static void TestAdapterTunnelProtocol()
    {
        using (var wire = new MemoryStream())
        {
            var protocol = new AdapterTunnelProtocol(null, wire, AdapterTunnelEndpoint.Adapter);
            protocol.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Open, 0x0102030405060708UL,
                new byte[] { (byte)'x' }));
            var expectedWire = new byte[] {
                10, 0, 0, 0,
                (byte)AdapterTunnelFrameType.Open,
                8, 7, 6, 5, 4, 3, 2, 1,
                (byte)'x'
            };
            Check(wire.ToArray().SequenceEqual(expectedWire),
                "adapter tunnel wire format uses little-endian length and stream id fields");
        }

        var frames = new[] {
            new AdapterTunnelFrame(AdapterTunnelFrameType.Open, 1, Encoding.UTF8.GetBytes("api.anthropic.com:443")),
            new AdapterTunnelFrame(AdapterTunnelFrameType.Opened, 1, new byte[] { 0x00, 0xc8 }),
            new AdapterTunnelFrame(AdapterTunnelFrameType.Data, 1, new byte[] { 0x16, 0x03, 0x01 }),
            new AdapterTunnelFrame(AdapterTunnelFrameType.Close, 1, new byte[] { 0x01 }),
            new AdapterTunnelFrame(AdapterTunnelFrameType.Error, 2, Encoding.UTF8.GetBytes("upstream refused"))
        };
        using (var adapterToBroker = new TestDuplexStream())
        using (var brokerToAdapter = new TestDuplexStream())
        {
            var adapter = new AdapterTunnelProtocol(brokerToAdapter.Reader, adapterToBroker.Writer, AdapterTunnelEndpoint.Adapter);
            var broker = new AdapterTunnelProtocol(adapterToBroker.Reader, brokerToAdapter.Writer, AdapterTunnelEndpoint.Broker);
            adapter.WriteFrame(frames[0]);
            Check(SameFrame(frames[0], broker.ReadFrame()), "adapter tunnel open frame round-trips");
            broker.WriteFrame(frames[1]);
            Check(SameFrame(frames[1], adapter.ReadFrame()), "adapter tunnel open response round-trips");
            adapter.WriteFrame(frames[2]);
            Check(SameFrame(frames[2], broker.ReadFrame()), "adapter tunnel data frame round-trips");
            adapter.WriteFrame(frames[3]);
            Check(SameFrame(frames[3], broker.ReadFrame()), "adapter tunnel supports a one-direction half-close");
            var dataAfterLocalHalfCloseRejected = false;
            try { adapter.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Data, 1, new byte[] { 0x16 })); }
            catch (InvalidDataException) { dataAfterLocalHalfCloseRejected = true; }
            Check(dataAfterLocalHalfCloseRejected, "adapter tunnel rejects data after the sender half-closes");
            broker.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Data, 1, new byte[] { 0x16, 0x03, 0x03 }));
            Check(adapter.ReadFrame().Payload.SequenceEqual(new byte[] { 0x16, 0x03, 0x03 }),
                "adapter tunnel permits the reverse direction after a half-close");
            broker.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Close, 1, new byte[] { 0x01 }));
            Check(adapter.ReadFrame().Type == AdapterTunnelFrameType.Close, "adapter tunnel completes a stream after both half-closes");

            adapter.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Open, 2, Encoding.UTF8.GetBytes("api.anthropic.com:443")));
            broker.ReadFrame();
            broker.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Error, 2, frames[4].Payload));
            Check(SameFrame(frames[4], adapter.ReadFrame()), "adapter tunnel error frame round-trips");

            adapter.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Open, 3, Encoding.UTF8.GetBytes("api.anthropic.com:443")));
            broker.ReadFrame();
            broker.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Opened, 3, new byte[] { 0x01, 0x97 }));
            adapter.ReadFrame();
            var dataAfterRefusalRejected = false;
            try { adapter.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Data, 3, new byte[] { 0x01 })); }
            catch (InvalidDataException) { dataAfterRefusalRejected = true; }
            Check(dataAfterRefusalRejected, "adapter tunnel blocks data after an unsuccessful upstream open");
            adapter.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Close, 3, new byte[] { 0x01 }));
            broker.ReadFrame();
            broker.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Close, 3, new byte[] { 0x01 }));
            adapter.ReadFrame();
            Check(adapter.ReadFrame() == null && broker.ReadFrame() == null,
                "adapter tunnel recognizes clean end of input between frames");
        }

        using (var adapterToBroker = new TestDuplexStream())
        using (var brokerToAdapter = new TestDuplexStream())
        {
            var writer = new AdapterTunnelProtocol(brokerToAdapter.Reader, adapterToBroker.Writer, AdapterTunnelEndpoint.Adapter);
            var reader = new AdapterTunnelProtocol(adapterToBroker.Reader, brokerToAdapter.Writer, AdapterTunnelEndpoint.Broker);
            const int concurrentStreams = 8;
            const int framesPerStream = 25;
            for (var worker = 1; worker <= concurrentStreams; worker++)
                writer.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Open, (ulong)worker, Encoding.UTF8.GetBytes("api.anthropic.com:443")));
            for (var worker = 1; worker <= concurrentStreams; worker++) reader.ReadFrame();
            for (var worker = 1; worker <= concurrentStreams; worker++)
                reader.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Opened, (ulong)worker, new byte[] { 0x00, 0xc8 }));
            for (var worker = 1; worker <= concurrentStreams; worker++) writer.ReadFrame();
            var writers = Enumerable.Range(1, concurrentStreams).Select(worker => Task.Run(() => {
                for (var index = 0; index < framesPerStream; index++)
                {
                    var streamId = (ulong)worker;
                    var payload = BitConverter.GetBytes(streamId);
                    writer.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Data, streamId, payload));
                }
            })).ToArray();
            Task.WaitAll(writers);

            var countsByStream = new Dictionary<ulong, int>();
            for (var index = 0; index < concurrentStreams * framesPerStream; index++)
            {
                var concurrentFrame = reader.ReadFrame();
                Check(concurrentFrame.Type == AdapterTunnelFrameType.Data &&
                    BitConverter.ToUInt64(concurrentFrame.Payload, 0) == concurrentFrame.StreamId,
                    "concurrent adapter tunnel writes preserve frame boundaries and stream isolation");
                if (!countsByStream.ContainsKey(concurrentFrame.StreamId)) countsByStream[concurrentFrame.StreamId] = 0;
                countsByStream[concurrentFrame.StreamId]++;
            }
            Check(countsByStream.Count == concurrentStreams && countsByStream.Values.All(value => value == framesPerStream),
                "concurrent adapter tunnel writer emits isolated frames for every active stream");
        }

        ExpectAdapterTunnelFailure(FrameBytes(0), "adapter tunnel rejects an empty frame");
        ExpectAdapterTunnelFailure(FrameBytes(8), "adapter tunnel rejects a frame without a complete stream id");
        ExpectAdapterTunnelFailure(FrameBytes(AdapterTunnelProtocol.MaximumFrameLength + 1), "adapter tunnel rejects an oversized frame before allocation");
        ExpectAdapterTunnelFailure(FrameBytes(10).Concat(new byte[] { 3, 1, 0, 0, 0, 0, 0, 0, 0 }).ToArray(), "adapter tunnel rejects a truncated frame body");
        ExpectAdapterTunnelFailure(EncodeRawFrame(255, 1, new byte[0]), "adapter tunnel rejects an unknown frame type");
        ExpectAdapterTunnelFailure(EncodeRawFrame((byte)AdapterTunnelFrameType.Data, 0, new byte[] { 1 }), "adapter tunnel rejects stream id zero");
        ExpectAdapterTunnelFailure(EncodeRawFrame((byte)AdapterTunnelFrameType.Data, 1, new byte[0]), "adapter tunnel rejects empty data frames");
        ExpectAdapterTunnelFailure(EncodeRawFrame((byte)AdapterTunnelFrameType.Close, 1, new byte[] { 0x80 }), "adapter tunnel rejects unsupported close flags");
        ExpectAdapterTunnelFailure(EncodeRawFrame((byte)AdapterTunnelFrameType.Opened, 1, new byte[] { 0 }), "adapter tunnel rejects malformed open response frames");
        ExpectAdapterTunnelFailure(EncodeRawFrame((byte)AdapterTunnelFrameType.Open, 1, Encoding.UTF8.GetBytes("api.anthropic.com:443")),
            AdapterTunnelEndpoint.Adapter, "adapter endpoint rejects a peer-initiated stream");
        ExpectAdapterTunnelFailure(EncodeRawFrame((byte)AdapterTunnelFrameType.Open, 1, new byte[] { 0xc3, 0x28 }), "adapter tunnel rejects invalid UTF-8 authorities");
        ExpectAdapterTunnelFailure(EncodeRawFrame((byte)AdapterTunnelFrameType.Open, 1, Encoding.UTF8.GetBytes(new string('a', 4097))), "adapter tunnel rejects oversized authorities");
        ExpectAdapterTunnelFailure(EncodeRawFrame((byte)AdapterTunnelFrameType.Data, 77, new byte[] { 0x01 }), "adapter tunnel rejects data for an unknown stream");
        ExpectAdapterTunnelFailure(EncodeRawFrame((byte)AdapterTunnelFrameType.Open, 77, Encoding.UTF8.GetBytes("api.anthropic.com:443"))
            .Concat(EncodeRawFrame((byte)AdapterTunnelFrameType.Open, 77, Encoding.UTF8.GetBytes("api.anthropic.com:443"))).ToArray(),
            "adapter tunnel rejects duplicate stream ids");
        ExpectAdapterTunnelFailure(EncodeRawFrame((byte)AdapterTunnelFrameType.Open, 78, Encoding.UTF8.GetBytes("api.anthropic.com:443"))
            .Concat(EncodeRawFrame((byte)AdapterTunnelFrameType.Data, 78, new byte[] { 0x01 })).ToArray(),
            "adapter tunnel rejects data before the open handshake completes");
        ExpectAdapterTunnelFailure(EncodeRawFrame((byte)AdapterTunnelFrameType.Open, 79, Encoding.UTF8.GetBytes("api.anthropic.com:443"))
            .Concat(EncodeRawFrame((byte)AdapterTunnelFrameType.Opened, 79, new byte[] { 0x00, 0x00 })).ToArray(),
            "adapter tunnel rejects invalid HTTP open status codes");
        ExpectAdapterTunnelFramesAccepted(WriteOpenFrames(AdapterTunnelProtocol.MaximumConcurrentStreams),
            "adapter tunnel accepts exactly its maximum concurrent streams");
        ExpectAdapterTunnelFailure(WriteFramesBeyondConcurrentLimit(), "adapter tunnel enforces its concurrent stream limit");

        var largePayload = new byte[AdapterTunnelProtocol.MaximumFrameLength - AdapterTunnelProtocol.FrameHeaderLength];
        var oversizedPayloadRejected = false;
        try
        {
            using (var output = new MemoryStream())
                new AdapterTunnelProtocol(null, output, AdapterTunnelEndpoint.Adapter)
                    .WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Data, 1, new byte[largePayload.Length + 1]));
        }
        catch (InvalidDataException) { oversizedPayloadRejected = true; }
        Check(oversizedPayloadRejected, "adapter tunnel rejects oversized outgoing frames");

        using (var adapterToBroker = new TestDuplexStream())
        using (var brokerToAdapter = new TestDuplexStream())
        {
            var adapter = new AdapterTunnelProtocol(brokerToAdapter.Reader, adapterToBroker.Writer, AdapterTunnelEndpoint.Adapter);
            var broker = new AdapterTunnelProtocol(adapterToBroker.Reader, brokerToAdapter.Writer, AdapterTunnelEndpoint.Broker);
            adapter.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Open, 1, Encoding.UTF8.GetBytes("api.anthropic.com:443")));
            broker.ReadFrame();
            broker.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Opened, 1, new byte[] { 0x00, 0xc8 }));
            adapter.ReadFrame();
            var maximumPayload = new byte[AdapterTunnelProtocol.MaximumDataLength];
            adapter.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Data, 1, maximumPayload));
            Check(broker.ReadFrame().Payload.Length == AdapterTunnelProtocol.MaximumDataLength,
                "adapter tunnel accepts the maximum allowed data payload");
        }

        var brokerOpenRejected = false;
        try
        {
            using (var output = new MemoryStream())
                new AdapterTunnelProtocol(null, output, AdapterTunnelEndpoint.Broker)
                    .WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Open, 1, Encoding.UTF8.GetBytes("api.anthropic.com:443")));
        }
        catch (InvalidDataException) { brokerOpenRejected = true; }
        Check(brokerOpenRejected, "broker endpoint cannot initiate an adapter tunnel stream");
        Console.WriteLine("ADAPTER_TUNNEL_PROTOCOL=PASS");
    }

    private static void TestProtectedConnectParser()
    {
        var requestHeader = Encoding.ASCII.GetBytes(
            "CONNECT api.anthropic.com:443 HTTP/1.1\r\n" +
            "Host: api.anthropic.com:443\r\n" +
            "Proxy-Connection: keep-alive\r\n\r\n");
        var firstTunnelBytes = new byte[] { 0x16, 0x03, 0x01, 0x00 };
        var request = ProtectedHttpConnectAdapter.ParseConnectRequest(requestHeader.Concat(firstTunnelBytes).ToArray());
        Check(request.Authority == "api.anthropic.com:443", "CONNECT parser preserves the authority form");
        Check(request.InitialTunnelData.SequenceEqual(firstTunnelBytes), "CONNECT parser preserves bytes following the request headers");

        var ipv6 = ProtectedHttpConnectAdapter.ParseConnectRequest(Encoding.ASCII.GetBytes(
            "CONNECT [2606:4700::1111]:443 HTTP/1.1\r\nHost: [2606:4700::1111]:443\r\n\r\n"));
        Check(ipv6.Authority == "[2606:4700::1111]:443", "CONNECT parser accepts bracketed IPv6 authority syntax");

        ExpectConnectParserFailure("GET api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n", 405,
            "CONNECT parser rejects non-CONNECT methods");
        ExpectConnectParserFailure("CONNECT api.anthropic.com:8443 HTTP/1.1\r\nHost: api.anthropic.com:8443\r\n\r\n", 400,
            "CONNECT parser rejects unsupported ports");
        ExpectConnectParserFailure("CONNECT user@api.anthropic.com:443 HTTP/1.1\r\nHost: user@api.anthropic.com:443\r\n\r\n", 400,
            "CONNECT parser rejects credentials in the authority");
        ExpectConnectParserFailure("CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: other.example:443\r\n\r\n", 400,
            "CONNECT parser rejects a mismatched Host header");
        ExpectConnectParserFailure("CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n" +
            "Host: api.anthropic.com:443\r\n\r\n", 400,
            "CONNECT parser rejects duplicate Host headers");
        ExpectConnectParserFailure("CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n" +
            "Proxy-Authorization: Basic Zm9vOmJhcg==\r\n\r\n", 400,
            "CONNECT parser rejects proxy credentials from Claude");
        ExpectConnectParserFailure("CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n" +
            "Content-Length: 1\r\n\r\n", 400,
            "CONNECT parser rejects request bodies");
        ExpectConnectParserFailure("CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n" +
            "Transfer-Encoding: chunked\r\n\r\n", 400,
            "CONNECT parser rejects transfer encoding");
        ExpectConnectParserFailure("CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n",
            "CONNECT parser rejects an incomplete header terminator");

        var oversizedHeader = "CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n" +
            "X-Padding: " + new string('a', ProtectedHttpConnectAdapter.MaximumHeaderBytes) + "\r\n\r\n";
        ExpectConnectParserFailure(oversizedHeader, 431, "CONNECT parser rejects headers above the configured byte limit");

        var boundListener = ProtectedHttpConnectAdapter.BindLoopback(0);
        try
        {
            var endpoint = (IPEndPoint)boundListener.LocalEndpoint;
            Check(endpoint.Address.Equals(IPAddress.Loopback) && boundListener.ExclusiveAddressUse,
                "protected HTTP CONNECT listener binds exclusively to IPv4 loopback");
        }
        finally { boundListener.Stop(); }
        Console.WriteLine("PROTECTED_CONNECT_PARSER=PASS");
    }

    private static void TestProtectedConnectListener()
    {
        using (var cancelled = new CancellationTokenSource())
        using (var busyResponse = new MemoryStream())
        {
            cancelled.Cancel();
            ProtectedHttpConnectAdapter.WriteBusyResponse(busyResponse, cancelled.Token).GetAwaiter().GetResult();
            Check(busyResponse.Length == 0,
                "loopback adapter treats a busy response canceled during shutdown as normal cleanup");
        }

        var reserved = ProtectedHttpConnectAdapter.BindLoopback(0);
        var port = ((IPEndPoint)reserved.LocalEndpoint).Port;
        reserved.Stop();

        using (var stop = new CancellationTokenSource())
        {
            var handlerRequest = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            var adapter = ProtectedHttpConnectAdapter.Run(port, async (request, stream, token) => {
                var tunnelBytes = new byte[3];
                var copied = Math.Min(request.InitialTunnelData.Length, tunnelBytes.Length);
                Buffer.BlockCopy(request.InitialTunnelData, 0, tunnelBytes, 0, copied);
                var offset = copied;
                while (offset < tunnelBytes.Length)
                {
                    var read = await stream.ReadAsync(tunnelBytes, offset, tunnelBytes.Length - offset, token).ConfigureAwait(false);
                    if (read == 0) throw new EndOfStreamException("The fixture tunnel ended before its initial bytes arrived.");
                    offset += read;
                }
                handlerRequest.TrySetResult(request.Authority + "|" + BitConverter.ToString(tunnelBytes));
                var response = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
                await stream.WriteAsync(response, 0, response.Length, token).ConfigureAwait(false);
                var acknowledgement = new byte[1];
                await stream.ReadAsync(acknowledgement, 0, acknowledgement.Length, token).ConfigureAwait(false);
            }, stop.Token);

            using (var client = new TcpClient(AddressFamily.InterNetwork))
            {
                client.Connect(IPAddress.Loopback, port);
                using (var stream = client.GetStream())
                {
                    var request = Encoding.ASCII.GetBytes(
                        "CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n");
                    var complete = request.Concat(new byte[] { 0x16, 0x03, 0x01 }).ToArray();
                    WriteStreamBytes(stream, complete);
                    Check(ReadConnectStatus(stream) == 200, "loopback adapter hands a valid CONNECT request to its tunnel handler");
                    stream.WriteByte(0x5a);
                    Check(handlerRequest.Task.Wait(5000) && handlerRequest.Task.Result == "api.anthropic.com:443|16-03-01",
                        "loopback adapter preserves initial tunnel bytes after the CONNECT headers");
                }
            }

            using (var client = new TcpClient(AddressFamily.InterNetwork))
            {
                client.Connect(IPAddress.Loopback, port);
                using (var stream = client.GetStream())
                {
                    var request = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
                    stream.Write(request, 0, request.Length);
                    Check(ReadConnectStatus(stream) == 405, "loopback adapter rejects non-CONNECT methods before tunnel setup");
                }
            }

            var pendingClient = new TcpClient(AddressFamily.InterNetwork);
            pendingClient.Connect(IPAddress.Loopback, port);
            var pendingStream = pendingClient.GetStream();
            pendingStream.ReadTimeout = 3000;
            var partialRequest = Encoding.ASCII.GetBytes("CONNECT api.anthropic.com:443 HTTP/1.1\r\n");
            pendingStream.Write(partialRequest, 0, partialRequest.Length);
            stop.Cancel();
            Check(adapter.Wait(5000), "loopback adapter stops its listener and client tasks on cancellation");
            var pendingReadRejected = false;
            try { pendingReadRejected = pendingStream.ReadByte() < 0; }
            catch (IOException) { pendingReadRejected = true; }
            finally { pendingClient.Dispose(); }
            Check(pendingReadRejected, "loopback adapter closes clients with incomplete request headers on cancellation");
        }
        TestProtectedConnectCallbackFailure();
        TestProtectedConnectConnectionLimit();
        Console.WriteLine("PROTECTED_CONNECT_LISTENER=PASS");
    }

    private static void TestProtectedConnectCallbackFailure()
    {
        using (var stop = new CancellationTokenSource())
        {
            var reserved = ProtectedHttpConnectAdapter.BindLoopback(0);
            var port = ((IPEndPoint)reserved.LocalEndpoint).Port;
            reserved.Stop();
            var callbackReached = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var adapter = ProtectedHttpConnectAdapter.Run(port, (request, stream, token) => {
                callbackReached.TrySetResult(true);
                throw new IOException("fixture tunnel failure");
            }, stop.Token);

            using (var client = new TcpClient(AddressFamily.InterNetwork))
            {
                client.Connect(IPAddress.Loopback, port);
                var request = Encoding.ASCII.GetBytes(
                    "CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n");
                WriteStreamBytes(client.GetStream(), request);
                Check(callbackReached.Task.Wait(5000), "loopback adapter invokes the tunnel callback for a valid request");

                var stoppedForCallbackFailure = false;
                try { stoppedForCallbackFailure = adapter.Wait(5000); }
                catch (AggregateException) { stoppedForCallbackFailure = true; }
                finally
                {
                    if (!stoppedForCallbackFailure)
                    {
                        stop.Cancel();
                        try { adapter.Wait(5000); }
                        catch (AggregateException) { }
                    }
                }
                Check(stoppedForCallbackFailure && adapter.IsFaulted,
                    "loopback adapter propagates tunnel I/O failures to its session owner");
            }
        }
        Console.WriteLine("PROTECTED_CONNECT_CALLBACK_FAILURE=PASS");
    }

    private static void TestProtectedConnectConnectionLimit()
    {
        using (var stop = new CancellationTokenSource())
        {
            var reserved = ProtectedHttpConnectAdapter.BindLoopback(0);
            var port = ((IPEndPoint)reserved.LocalEndpoint).Port;
            reserved.Stop();
            var handlersReady = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var enteredHandlers = 0;
            var adapter = ProtectedHttpConnectAdapter.Run(port, async (request, stream, token) => {
                if (Interlocked.Increment(ref enteredHandlers) == ProtectedHttpConnectAdapter.MaximumConcurrentConnections)
                    handlersReady.TrySetResult(true);
                await Task.Delay(Timeout.Infinite, token).ConfigureAwait(false);
            }, stop.Token);
            var clients = new List<TcpClient>();
            try
            {
                for (var index = 0; index < ProtectedHttpConnectAdapter.MaximumConcurrentConnections; index++)
                {
                    var client = new TcpClient(AddressFamily.InterNetwork);
                    clients.Add(client);
                    client.Connect(IPAddress.Loopback, port);
                    var request = Encoding.ASCII.GetBytes(
                        "CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n");
                    WriteStreamBytes(client.GetStream(), request);
                }

                Check(handlersReady.Task.Wait(5000), "loopback adapter admits its configured maximum concurrent clients");
                using (var overflow = new TcpClient(AddressFamily.InterNetwork))
                {
                    overflow.Connect(IPAddress.Loopback, port);
                    var request = Encoding.ASCII.GetBytes(
                        "CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n");
                    WriteStreamBytes(overflow.GetStream(), request);
                    Check(ReadConnectStatus(overflow.GetStream()) == 503,
                        "loopback adapter rejects clients above its configured concurrency limit");
                }
            }
            finally
            {
                stop.Cancel();
                foreach (var client in clients) client.Dispose();
                try { adapter.Wait(5000); }
                catch (AggregateException) { }
            }
        }
        Console.WriteLine("PROTECTED_CONNECT_CONNECTION_LIMIT=PASS");
    }

    private static void WriteStreamBytes(Stream stream, byte[] bytes)
    {
        stream.Write(bytes, 0, bytes.Length);
        stream.Flush();
    }

    private static void ExpectConnectParserFailure(string request, int expectedStatus, string check)
    {
        var rejected = false;
        try { ProtectedHttpConnectAdapter.ParseConnectRequest(Encoding.ASCII.GetBytes(request)); }
        catch (ProtectedConnectRequestException error) { rejected = error.StatusCode == expectedStatus; }
        Check(rejected, check);
    }

    private static void ExpectConnectParserFailure(string request, string check)
    {
        var rejected = false;
        try { ProtectedHttpConnectAdapter.ParseConnectRequest(Encoding.ASCII.GetBytes(request)); }
        catch (ProtectedConnectRequestException) { rejected = true; }
        Check(rejected, check);
    }

    private static bool SameFrame(AdapterTunnelFrame expected, AdapterTunnelFrame actual)
    {
        return actual != null && actual.Type == expected.Type && actual.StreamId == expected.StreamId &&
            actual.Payload.SequenceEqual(expected.Payload);
    }

    private static byte[] WriteFramesBeyondConcurrentLimit()
    {
        return WriteOpenFrames(AdapterTunnelProtocol.MaximumConcurrentStreams + 1);
    }

    private static byte[] WriteOpenFrames(int streamCount)
    {
        using (var frames = new MemoryStream())
        {
            for (var streamId = 1; streamId <= streamCount; streamId++)
            {
                var frame = EncodeRawFrame((byte)AdapterTunnelFrameType.Open, (ulong)streamId,
                    Encoding.UTF8.GetBytes("api.anthropic.com:443"));
                frames.Write(frame, 0, frame.Length);
            }
            return frames.ToArray();
        }
    }

    private static void ExpectAdapterTunnelFramesAccepted(byte[] wire, string check)
    {
        using (var stream = new MemoryStream(wire))
        {
            var protocol = new AdapterTunnelProtocol(stream, null, AdapterTunnelEndpoint.Broker);
            var framesRead = 0;
            while (protocol.ReadFrame() != null) framesRead++;
            Check(framesRead == AdapterTunnelProtocol.MaximumConcurrentStreams, check);
        }
    }

    private static byte[] FrameBytes(int frameLength)
    {
        return new[] { (byte)frameLength, (byte)(frameLength >> 8), (byte)(frameLength >> 16), (byte)(frameLength >> 24) };
    }

    private static byte[] EncodeRawFrame(byte frameType, ulong streamId, byte[] payload)
    {
        var frameLength = AdapterTunnelProtocol.FrameHeaderLength + payload.Length;
        var frame = new byte[4 + frameLength];
        Buffer.BlockCopy(FrameBytes(frameLength), 0, frame, 0, 4);
        frame[4] = frameType;
        for (var i = 0; i < 8; i++) frame[5 + i] = (byte)(streamId >> (i * 8));
        Buffer.BlockCopy(payload, 0, frame, 13, payload.Length);
        return frame;
    }

    private static void ExpectAdapterTunnelFailure(byte[] wire, string check)
    {
        ExpectAdapterTunnelFailure(wire, AdapterTunnelEndpoint.Broker, check);
    }

    private static void ExpectAdapterTunnelFailure(byte[] wire, AdapterTunnelEndpoint endpoint, string check)
    {
        var rejected = false;
        try
        {
            using (var stream = new MemoryStream(wire))
            {
                var protocol = new AdapterTunnelProtocol(stream, null, endpoint);
                while (protocol.ReadFrame() != null) { }
            }
        }
        catch (InvalidDataException) { rejected = true; }
        Check(rejected, check);
    }

    private sealed class TestDuplexStream : IDisposable
    {
        private readonly MemoryStream _buffer = new MemoryStream();
        private readonly object _gate = new object();
        private readonly ReaderEnd _reader;
        private readonly WriterEnd _writer;

        internal TestDuplexStream()
        {
            _reader = new ReaderEnd(this);
            _writer = new WriterEnd(this);
        }

        internal Stream Reader { get { return _reader; } }
        internal Stream Writer { get { return _writer; } }

        public void Dispose() { _buffer.Dispose(); }

        private sealed class ReaderEnd : Stream
        {
            private readonly TestDuplexStream _owner;
            private long _position;
            internal ReaderEnd(TestDuplexStream owner) { _owner = owner; }
            public override bool CanRead { get { return true; } }
            public override bool CanSeek { get { return false; } }
            public override bool CanWrite { get { return false; } }
            public override long Length { get { lock (_owner._gate) return _owner._buffer.Length; } }
            public override long Position { get { return _position; } set { throw new NotSupportedException(); } }
            public override int Read(byte[] buffer, int offset, int count)
            {
                lock (_owner._gate)
                {
                    _owner._buffer.Position = _position;
                    var read = _owner._buffer.Read(buffer, offset, count);
                    _position = _owner._buffer.Position;
                    return read;
                }
            }
            public override int ReadByte()
            {
                lock (_owner._gate)
                {
                    _owner._buffer.Position = _position;
                    var value = _owner._buffer.ReadByte();
                    _position = _owner._buffer.Position;
                    return value;
                }
            }
            public override void Flush() { }
            public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
            public override void SetLength(long value) { throw new NotSupportedException(); }
            public override void Write(byte[] buffer, int offset, int count) { throw new NotSupportedException(); }
        }

        private sealed class WriterEnd : Stream
        {
            private readonly TestDuplexStream _owner;
            internal WriterEnd(TestDuplexStream owner) { _owner = owner; }
            public override bool CanRead { get { return false; } }
            public override bool CanSeek { get { return false; } }
            public override bool CanWrite { get { return true; } }
            public override long Length { get { lock (_owner._gate) return _owner._buffer.Length; } }
            public override long Position { get { return Length; } set { throw new NotSupportedException(); } }
            public override void Write(byte[] buffer, int offset, int count)
            {
                lock (_owner._gate)
                {
                    _owner._buffer.Position = _owner._buffer.Length;
                    _owner._buffer.Write(buffer, offset, count);
                }
            }
            public override void Flush() { }
            public override int Read(byte[] buffer, int offset, int count) { throw new NotSupportedException(); }
            public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
            public override void SetLength(long value) { throw new NotSupportedException(); }
        }
    }

    private static InvalidDataException ExpectProtocolFailure(byte[] frame, string check)
    {
        try
        {
            using (var stream = new MemoryStream(frame)) ProtectedHostProtocol.ReadMessage(stream);
        }
        catch (InvalidDataException error) { return error; }
        throw new InvalidOperationException(check);
    }

    private static void TestActivationUI(string issuedCard, string folder)
    {
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        var state = new LocalLicense();
        var saves = 0;
        using (var form = new SalesWindow(state, null, () => saves++))
        {
            form.Show();
            Application.DoEvents();
            var card = Find<TextBox>(form, "card-input");
            var proxy = Find<TextBox>(form, "proxy-input");
            var apply = Find<Button>(form, "apply-settings");
            var status = Find<Label>(form, "status-detail");
            Check(card.Visible && card.Focused && card.UseSystemPasswordChar, "first launch opens on a masked card field");
            Check(!proxy.Visible && apply.Text == "激活卡密", "activation can be done without a proxy");
            Capture(form, folder, "activation.png");
            apply.PerformClick();
            Application.DoEvents();
            Check(apply.Enabled && card.Focused && status.Text.Contains("卡密") && saves == 0, "empty card is actionable");
            card.Text = "NS-" + new string('0', 48);
            apply.PerformClick();
            AwaitButton(apply);
            Check(card.Visible && status.Text.Contains("无效") && saves == 0, "invalid card does not unlock settings");
            card.Text = issuedCard;
            apply.PerformClick();
            AwaitButton(apply);
            Check(!card.Visible && card.TextLength == 0 && proxy.Visible,
                "valid card unlocks the proxy form. Status: " + status.Text);
            Check(proxy.Enabled && proxy.TabStop,
                "proxy is ready for keyboard input (enabled=" + proxy.Enabled + ", tabStop=" + proxy.TabStop +
                ", focused=" + proxy.Focused + ", parentEnabled=" + proxy.Parent.Enabled + ")");
            Check(!String.IsNullOrWhiteSpace(state.Token) && saves == 1 && apply.Text == "一键部署并检测",
                "activation is saved exactly once");
            Check(status.Text.Contains("静态代理"), "successful activation explains what is needed for setup");
            Capture(form, folder, "activation-complete.png");
            using (var client = new LicenseClient())
            {
                var clientId = Find<TextBox>(form, "client-id").Text;
                Check(clientId == client.ClientId && clientId.Length == 32, "client ID is stable across sessions");
                client.RegisterProxy(state.Token, ExitEndpoint.Parse("socks5://example:private@203.0.113.17:1080"));
                client.RegisterProxy(state.Token, ExitEndpoint.Parse("http://example:private@203.0.113.18:8080"));
                Console.WriteLine("Fixture client ID: " + clientId);
            }
            form.Close();
        }
    }

    private static void AwaitButton(Button button)
    {
        var timer = Stopwatch.StartNew();
        while (!button.Enabled && timer.ElapsedMilliseconds < 25000)
        {
            Application.DoEvents();
            Thread.Sleep(15);
        }
        Check(button.Enabled, "activation completed");
        Application.DoEvents();
    }

    private static void TestTrial(RoutingPolicy policy, string folder)
    {
        var assembly = Assembly.GetExecutingAssembly();
        Check(assembly.GetManifestResourceInfo("trial-policy") != null, "trial policy is embedded");
        var load = typeof(SalesWindow).GetMethod("ReadTrialPolicy", BindingFlags.Static | BindingFlags.NonPublic);
        Check(load != null, "standalone trial has an internal policy loader");
        var embedded = (RoutingPolicy)load.Invoke(null, new object[0]);
        Check(embedded.domains.SequenceEqual(policy.domains) && embedded.cidrs.SequenceEqual(policy.cidrs),
            "standalone trial reads its bundled route policy");
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        var state = new LocalLicense();
        var saved = 0;
        using (var form = new SalesWindow(state, embedded, () => saved++))
        {
            form.Show();
            Application.DoEvents();
            Check(form.Text.Contains("免卡密试用"), "trial window identifies its edition");
            Check(!Find<TextBox>(form, "card-input").Visible, "standalone trial requires no card");
            Check(Find<TextBox>(form, "proxy-input").Focused, "trial opens ready for proxy input");
            var primary = Find<Button>(form, "apply-settings");
            Check(primary.Text == "一键部署并检测", "trial presents a single action");
            form.Size = form.MinimumSize;
            Application.DoEvents();
            Check(primary.Right <= primary.Parent.ClientSize.Width, "trial action fits the minimum width");
            var results = Find<Panel>(form, "results-column");
            Check(Find<Panel>(form, "result-row-7").Bottom <= results.ClientSize.Height,
                "trial shows every result row at minimum size");
            var guard = Find<Button>(form, "guarded-browse");
            Check(guard.Visible && guard.Bottom <= guard.Parent.ClientSize.Height, "guard button fits at minimum size");
            var launch = Find<Button>(form, "launch-managed-claude");
            Check(launch.Visible == PrivateMihomoRuntime.Available, "managed Claude entry is specific to the preview");
            if (launch.Visible)
            {
                Check(launch.Left >= guard.Right && launch.Right <= launch.Parent.ClientSize.Width,
                    "managed Claude entry fits beside protected Edge at minimum size");
                var status = Find<Label>(form, "managed-claude-status");
                Check(status.Bottom <= status.Parent.ClientSize.Height, "managed Claude status fits at minimum size");
                var settings = Find<Button>(form, "claude-launch-settings");
                Check(settings.Visible && settings.Right <= settings.Parent.ClientSize.Width,
                    "preview provides launch settings");
            }
            Capture(form, folder, "standalone-trial.png");
            primary.PerformClick();
            Application.DoEvents();
            Check(primary.Enabled && Find<Label>(form, "status-detail").Text.Contains("静态代理地址"),
                "incomplete trial input returns to the proxy form");
            if (launch.Visible)
            {
                var activityTab = Find<Button>(form, "run-activity-tab");
                activityTab.PerformClick();
                Application.DoEvents();
                var events = Find<ListView>(form, "activity-events");
                Check(events.Visible && events.Items.Count == 1 && events.Items[0].SubItems[2].Text == "地址无效",
                    "failed validation displays an activity event");
                events.Items[0].Selected = true;
                Application.DoEvents();
                var eventDetail = Find<Label>(form, "activity-detail");
                Check(eventDetail.Visible && eventDetail.Text.Contains("认证格式") &&
                    eventDetail.Bottom <= eventDetail.Parent.ClientSize.Height, "selected activity shows its detail at minimum size");
                Check(!Find<Panel>(form, "result-row-7").Visible, "activity tab hides connection details");
                Capture(form, folder, "preview-activity.png");
                Find<Button>(form, "connection-details-tab").PerformClick();
                Check(Find<Panel>(form, "result-row-7").Visible && !events.Visible, "details tab restores connection checks");
                TestLaunchSettings(form, state, folder);
                Check(saved == 1, "launch settings invokes persistent state storage once");
            }
            form.Close();
        }
    }

    private static void TestLaunchSettings(Form main, LocalLicense state, string folder)
    {
        var executable = Path.Combine(folder, "claude.exe");
        File.Copy(Assembly.GetExecutingAssembly().Location, executable, true);
        Exception failure = null;
        using (var timer = new System.Windows.Forms.Timer { Interval = 60 })
        {
            timer.Tick += (sender, args) =>
            {
                var dialog = main.OwnedForms.FirstOrDefault(window => window.Text == "Claude Code 启动配置");
                if (dialog == null) return;
                timer.Stop();
                try
                {
                    Find<TextBox>(dialog, "claude-settings-executable").Text = executable;
                    Find<TextBox>(dialog, "claude-settings-folder").Text = folder;
                    Capture(dialog, folder, "preview-launch-settings.png");
                    Find<Button>(dialog, "claude-settings-save").PerformClick();
                }
                catch (Exception error) { failure = error; }
                finally { if (!dialog.IsDisposed && dialog.Visible) dialog.Close(); }
            };
            timer.Start();
            Find<Button>(main, "claude-launch-settings").PerformClick();
        }
        File.Delete(executable);
        if (failure != null) throw failure;
        Check(String.Equals(state.ClaudeCodeExecutable, Path.GetFullPath(executable), StringComparison.OrdinalIgnoreCase) &&
            String.Equals(state.ClaudeCodeWorkingDirectory, Path.GetFullPath(folder), StringComparison.OrdinalIgnoreCase),
            "launch dialog stores the chosen executable and project directory");
    }

    private static void CheckNativeClaudeVersion()
    {
        var executable = ClaudeCodeLauncher.ResolveExecutable(null);
        using (var process = Process.Start(new ProcessStartInfo(executable,
            "--settings \"{\\\"env\\\":{\\\"HTTPS_PROXY\\\":\\\"http://127.0.0.1:1\\\"}}\" --version")
        { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true }))
        {
            var output = process.StandardOutput.ReadToEndAsync();
            var error = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(8000)) { process.Kill(); throw new IOException("Claude version command timed out."); }
            Check(process.ExitCode == 0 && System.Text.RegularExpressions.Regex.IsMatch(output.GetAwaiter().GetResult(), @"\b\d+\.\d+\.\d+\b"),
                "native executable accepts --settings and --version");
            error.GetAwaiter().GetResult();
            Console.WriteLine("CLAUDE_NATIVE_VERSION=PASS");
        }
    }

    private static void TestRouting(RoutingPolicy policy)
    {
        Check(policy.IsValid(), "valid policy");
        var http = ExitEndpoint.Parse("http://example:p%40ss@203.0.113.10:50100");
        Check(http.Scheme == "http" && http.Password == "p@ss", "HTTP import and URL decoding");
        var socks = ExitEndpoint.Parse("socks5://203.0.113.10:50101");
        Check(socks.Scheme == "socks5" && socks.Port == 50101, "SOCKS5 import");
        var yaml = CommercialRouting.Compose(Baseline, http, policy);
        Check(yaml.Contains("MATCH,DIRECT") && yaml.Contains("+.example.org") &&
            yaml.Contains("p@ss") && !yaml.Contains("dialer-proxy"), "scope, credentials and fixed exit");
        Check(yaml.Contains("DOMAIN-SUFFIX,2026.ip138.com," + CommercialRouting.Group) &&
            yaml.Contains("DOMAIN-SUFFIX,my.ip.cn," + CommercialRouting.Group) &&
            yaml.Contains("IP-CIDR,1.1.1.1/32," + CommercialRouting.Group) &&
            yaml.Contains("+.ip.net.coffee"), "external IPv4 and DNS diagnostics are explicitly routed");
        Check(CommercialRouting.ReadTrace("ip=203.0.113.10\nloc=JP\n") == "JP · 203.0.113.10", "trace parse");
        Check(CommercialRouting.ReadTrace("ip=invalid\nloc=JP\n") == "未取得有效出口", "bad trace");
        var retries = new List<bool>();
        var recovered = CommercialRouting.RetryProbe(retry =>
        {
            retries.Add(retry);
            return retry ? "JP · 203.0.113.10" : "TLS 握手失败 · curl 35";
        });
        Check(recovered == "JP · 203.0.113.10" && retries.SequenceEqual(new[] { false, true }), "transient failure retries exactly once");
        retries.Clear();
        var certificate = CommercialRouting.RetryProbe(retry => { retries.Add(retry); return "TLS 证书验证失败 · curl 60"; });
        Check(certificate.Contains("证书") && retries.SequenceEqual(new[] { false }), "certificate errors are not softened");

        var loads = new System.Collections.Generic.List<string>();
        var ruleRows = policy.domains.Concat(policy.cidrs).Select(payload => new { proxy = CommercialRouting.Group, payload }).ToArray();
        Func<string, string, string, string> send = (method, route, body) => {
            if (method == "PUT") loads.Add(Json.Deserialize<System.Collections.Generic.Dictionary<string, string>>(body)["payload"]);
            if (method != "GET") return "";
            if (route == "/configs") return "{\"mode\":\"rule\",\"mixed-port\":17897}";
            if (route == "/rules") return Json.Serialize(new { rules = ruleRows });
            if (route.StartsWith("/proxies/")) return Json.Serialize(new { now = CommercialRouting.Exit, all = new[] { CommercialRouting.Exit } });
            return "{\"Status\":0,\"Answer\":[{}]}";
        };
        var success = new CommercialRouting(send, (host, port) => "JP · 203.0.113.10")
            .Apply(Baseline, () => Baseline, http, policy).GetAwaiter().GetResult();
        Check(success.CanKeepConfiguration && !success.ConsolePending && loads.Count == 1, "successful apply");
        loads.Clear();
        var partial = new CommercialRouting(send, (host, port) => host == "platform.claude.com" ? "TLS 握手失败 · curl 35" : "JP · 203.0.113.10")
            .Apply(Baseline, () => Baseline, http, policy).GetAwaiter().GetResult();
        Check(partial.CanKeepConfiguration && partial.ConsolePending && loads.Count == 1, "console probe failure retains independently verified core routes");
        loads.Clear();
        var mismatch = new CommercialRouting(send, (host, port) => host == "platform.claude.com" ? "JP · 203.0.113.11" : "JP · 203.0.113.10")
            .Apply(Baseline, () => Baseline, http, policy).GetAwaiter().GetResult();
        Check(!mismatch.CanKeepConfiguration && loads.Count == 2 && loads[1] == Baseline, "confirmed console mismatch still rolls back");
        loads.Clear();
        var certificateFailure = new CommercialRouting(send, (host, port) =>
            host == "platform.claude.com" ? "TLS 证书验证失败 · curl 60" : "JP · 203.0.113.10")
            .Apply(Baseline, () => Baseline, http, policy).GetAwaiter().GetResult();
        Check(!certificateFailure.CanKeepConfiguration && loads.Count == 2, "console certificate errors still roll back");
        loads.Clear();
        var failure = new CommercialRouting(send, (host, port) => host == "claude.ai" ? "US · 203.0.113.11" : "JP · 203.0.113.10")
            .Apply(Baseline, () => Baseline, http, policy).GetAwaiter().GetResult();
        Check(!failure.CanKeepConfiguration && loads.Count == 2 && loads[1] == Baseline, "wrong exit restored baseline");
        loads.Clear();
        var replacementFailure = new CommercialRouting(send, (host, port) => "US · 203.0.113.11")
            .Apply(Baseline, () => Baseline, socks, policy, http.Address).GetAwaiter().GetResult();
        Check(replacementFailure.RestoredPrevious && loads.Count == 2 && loads[1] == yaml, "failed replacement restores the saved deployment");
        Func<string, string, string, string> oneBadDns = (method, route, body) =>
            route == "/dns/query?name=claude.com&type=A" ? "{\"Status\":2}" : send(method, route, body);
        var dnsFailure = new CommercialRouting(oneBadDns, (host, port) => "JP · 203.0.113.10")
            .Apply(Baseline, () => Baseline, http, policy).GetAwaiter().GetResult();
        Check(!dnsFailure.CanKeepConfiguration && dnsFailure.DnsFailures.SequenceEqual(new[] { "claude.com" }), "DNS failure identifies the affected domain");
        Check(SalesWindow.CheckWindowsProxy(17897, true, "http=localhost:17897;https=127.0.0.1:17897", "<local>", false).Item2,
            "Windows HTTPS proxy points to Clash");
        Check(!SalesWindow.CheckWindowsProxy(17897, true, "http=127.0.0.1:17897", null, false).Item2 &&
            !SalesWindow.CheckWindowsProxy(17897, true, "127.0.0.1:17897", "*.claude.com", false).Item2 &&
            !SalesWindow.CheckWindowsProxy(17897, true, "127.0.0.1:17897", null, true).Item2,
            "Windows proxy requires matching HTTPS, without a relevant bypass or PAC");
        TestDiagnostics(send, http, policy);
    }

    private static void TestDiagnostics(Func<string, string, string, string> send, ExitEndpoint endpoint, RoutingPolicy policy)
    {
        Func<string, string, string, string, CommercialRouting.Result> check = (ipCn, cloudflare, country, resolver) =>
        {
            Func<string, int, string> fetch = (url, port) =>
            {
                if (url == "https://2026.ip138.com/") return "<title>Referrer 12.68.186.164</title>";
                if (url == "https://my.ip.cn/") return ipCn;
                if (url == "https://1.1.1.1/cdn-cgi/trace") return cloudflare;
                if (url.Contains("/api/dns/result/")) return resolver == null ? "{\"dns_servers\":[]}" :
                    "{\"dns_servers\":[\"" + resolver + "\"]}";
                if (resolver != null && url.EndsWith("/api/geoip/" + resolver, StringComparison.Ordinal)) return "{\"country_code\":\"cn\"}";
                if (url.Contains("/api/geoip/")) return "{\"country_code\":\"" + country + "\"}";
                return null;
            };
            return new CommercialRouting(send, (host, port) => "JP · 203.0.113.10", fetch)
                .Apply(Baseline, () => Baseline, endpoint, policy).GetAwaiter().GetResult();
        };
        var leak = check("ip：203.0.113.11 归属地：中国", null, "cn", "192.0.2.53");
        Check(!leak.DiagnosticIpv4Matches && leak.DiagnosticIpv4.StartsWith("CN · ") &&
            !leak.DiagnosticDnsVerified && leak.DiagnosticDns.Contains("中国解析器"), "diagnostics report observed China egress and resolver");
        var missing = check("ip：203.0.113.10 归属地：日本", "ip=203.0.113.10\nloc=JP\n", "jp", null);
        Check(missing.DiagnosticIpv4Matches, "matching IPv4 fields win over unrelated addresses in IP138 HTML");
        Check(!missing.DiagnosticDnsVerified &&
            missing.DiagnosticDns.Contains("未返回"), "no DNS data remains unverified");
        var location = CommercialRouting.ReadDiagnosticLocation(
            "{\"country_code\":\"JP\",\"region\":\"Tokyo\",\"city\":\"Tokyo\",\"isp\":\"Example ISP\",\"asn\":\"AS64500\"}");
        Check(location.Contains("城市 · Tokyo") && location.Contains("ISP · Example ISP") &&
            location.Contains("ASN · AS64500") && location.Contains("来源 · ip.net.coffee"),
            "diagnostic location reports optional city ISP ASN and source");
        var wrongIp = check("ip：203.0.113.11 归属地：日本", null, "jp", null);
        Check(!wrongIp.DiagnosticIpv4Matches && wrongIp.DiagnosticIpv4.StartsWith("JP · "), "another Japan IP does not match fixed exit");
        var invalidPage = check("<title>Other address 12.68.186.164</title>", "ip=203.0.113.10\nloc=JP\n", "jp", null);
        Check(invalidPage.DiagnosticIpv4Matches, "ignore page content and fall back to the Cloudflare trace field");
        var conflict = check("ip：12.68.186.164 归属地：美国", "ip=203.0.113.10\nloc=JP\n", "us", null);
        Check(!conflict.DiagnosticIpv4Matches && conflict.DiagnosticIpv4.Contains("12.68.186.164") &&
            conflict.DiagnosticIpv4.Contains("203.0.113.10"), "disagreeing sources report both addresses without passing");
        var noAddress = check("ip：1203.0.113.10 归属地：日本", "ip=::ffff:203.0.113.10\nloc=JP\n", "jp", null);
        Check(!noAddress.DiagnosticIpv4Matches && noAddress.DiagnosticIpv4.Contains("未返回"), "reject partial and embedded IPv4 strings");
    }

    private static void TestLocalTools()
    {
        const string testIp = "203.0.113.10";
        const string trace = "ip=203.0.113.10\nloc=JP\n";
        Check(StaticProxyCheck.Summarize(trace, testIp, testIp).Contains("符合预期"), "exact exit matches");
        Check(StaticProxyCheck.Summarize(trace, testIp, "203.0.113.11").Contains("与预期不符"), "wrong pinned exit is reported");
        Check(StaticProxyCheck.Summarize(trace, "203.0.113.11", testIp).Contains("不一致"), "conflicting measurements are reported");
        Check(StaticProxyCheck.Summarize(trace, null, testIp).Contains("未完成"), "a missing witness cannot confirm an exit");
        var proxy = ExitEndpoint.Parse("socks5://user:p%40ss@203.0.113.10:50101");
        Check(StaticProxyCheck.CurlProxy(proxy) == "socks5h://user:p%40ss@203.0.113.10:50101", "authenticated SOCKS5 uses remote DNS");
        var folder = Path.Combine(Path.GetTempPath(), "ns-cleanup-fixture-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            var candidates = ClaudeCleanup.Candidates(folder, Path.Combine(folder, "Roaming"), Path.Combine(folder, "Local"));
            var data = Path.Combine(folder, ".claude.json");
            File.WriteAllText(data, "{}");
            Check(ClaudeCleanup.SafeTree(data) && candidates.ContainsKey(data) &&
                !candidates.ContainsKey(Path.Combine(folder, "Source", ".claude")), "cleanup is limited to recognized paths");
            var installed = new[] { ClaudeCleanup.Package.WinGet, ClaudeCleanup.Package.Desktop };
            var failed = ClaudeCleanup.ProcessBatch(installed, new[] { data },
                package => package == ClaudeCleanup.Package.WinGet ? "卸载未完成" : null,
                path => ClaudeCleanup.RecyclePath(path, false));
            Check(failed[installed[0]] != null && failed[installed[1]] == null &&
                failed[data] == "等待程序卸载后重试" && File.Exists(data),
                "failed uninstall preserves the selected file and reports individual results");
            var retried = ClaudeCleanup.ProcessBatch(new[] { installed[0] }, new[] { data },
                package => null, path => ClaudeCleanup.RecyclePath(path, false));
            Check(retried[data] == null && !File.Exists(data), "successful retry recycles the selected fixture");
        }
        finally { Directory.Delete(folder); }
    }

    private static void TestClaudeProxyEnvironment()
    {
        var store = new MemoryProxyEnvironmentStore();
        store.Values[ClaudeProxyEnvironment.HttpProxy] = new ProxyEnvironmentValue
        {
            Exists = true, Value = "http://previous-proxy:8080", Kind = (int)RegistryValueKind.ExpandString
        };
        store.Values[ClaudeProxyEnvironment.NoProxy] = new ProxyEnvironmentValue
        {
            Exists = true, Value = "localhost,corp.example", Kind = (int)RegistryValueKind.ExpandString
        };
        ClaudeProxyEnvironmentState snapshot = null;
        var saves = 0;
        Action<ClaudeProxyEnvironmentState> persist = value => { snapshot = value; saves++; };

        snapshot = ClaudeProxyEnvironment.Apply(snapshot, 17897, store, persist);
        Check(store.Values[ClaudeProxyEnvironment.HttpProxy].Value == "http://127.0.0.1:17897" &&
            store.Values[ClaudeProxyEnvironment.HttpsProxy].Value == "http://127.0.0.1:17897",
            "Claude Code uses the local HTTP mixed port for both proxy variables");
        Check(store.Values[ClaudeProxyEnvironment.NoProxy].Value.Contains("corp.example") &&
            store.Values[ClaudeProxyEnvironment.NoProxy].Value.Contains("127.0.0.1") &&
            store.Values[ClaudeProxyEnvironment.NoProxy].Value.Contains("::1") &&
            store.Values[ClaudeProxyEnvironment.NoProxy].Kind == (int)RegistryValueKind.ExpandString,
            "proxy setup preserves existing NO_PROXY entries and bypasses loopback");
        Check(ClaudeProxyEnvironment.IsApplied(snapshot, store), "environment status confirms all applied values");
        Check(snapshot.OriginalHttpProxy.Value == "http://previous-proxy:8080" &&
            snapshot.OriginalHttpProxy.Kind == (int)RegistryValueKind.ExpandString &&
            !snapshot.OriginalHttpsProxy.Exists && saves == 1,
            "first setup persists the exact current-user environment before applying values");

        snapshot = ClaudeProxyEnvironment.Apply(snapshot, 17898, store, persist);
        Check(store.Values[ClaudeProxyEnvironment.HttpProxy].Value == "http://127.0.0.1:17898" &&
            snapshot.OriginalHttpProxy.Value == "http://previous-proxy:8080",
            "reapplying updates the mixed port without replacing the original snapshot");

        store.Values[ClaudeProxyEnvironment.HttpsProxy] = new ProxyEnvironmentValue
        {
            Exists = true, Value = "http://manually-changed:9000", Kind = (int)RegistryValueKind.String
        };
        Check(!ClaudeProxyEnvironment.IsApplied(snapshot, store), "environment status detects a later manual change");
        var restored = ClaudeProxyEnvironment.Restore(snapshot, store, persist);
        Check(restored.RestoredCount == 2 && restored.PreservedCount == 1 && snapshot == null,
            "restore preserves environment variables changed manually since setup");
        Check(store.Values[ClaudeProxyEnvironment.HttpProxy].Value == "http://previous-proxy:8080" &&
            store.Values[ClaudeProxyEnvironment.HttpProxy].Kind == (int)RegistryValueKind.ExpandString &&
            store.Values[ClaudeProxyEnvironment.NoProxy].Value == "localhost,corp.example" &&
            store.Values[ClaudeProxyEnvironment.NoProxy].Kind == (int)RegistryValueKind.ExpandString &&
            store.Values[ClaudeProxyEnvironment.HttpsProxy].Value == "http://manually-changed:9000",
            "restore returns untouched variables and preserves the later manual HTTPS proxy");

        var absentStore = new MemoryProxyEnvironmentStore();
        var absentSnapshot = (ClaudeProxyEnvironmentState)null;
        Action<ClaudeProxyEnvironmentState> persistAbsent = value => absentSnapshot = value;
        absentSnapshot = ClaudeProxyEnvironment.Apply(null, 17897, absentStore, persistAbsent);
        var absentRestore = ClaudeProxyEnvironment.Restore(absentSnapshot, absentStore, persistAbsent);
        Check(absentRestore.RestoredCount == 3 && absentSnapshot == null && absentStore.Values.Count == 0,
            "restore removes variables that were absent before setup");

        var failingStore = new MemoryProxyEnvironmentStore();
        failingStore.Values[ClaudeProxyEnvironment.HttpProxy] = new ProxyEnvironmentValue
        { Exists = true, Value = "http://old:1", Kind = (int)RegistryValueKind.String };
        var failureSnapshot = (ClaudeProxyEnvironmentState)null;
        failingStore.FailOnWrite = 2;
        var failed = false;
        try
        {
            ClaudeProxyEnvironment.Apply(null, 17897, failingStore, value => failureSnapshot = value);
        }
        catch (IOException) { failed = true; }
        Check(failed && failureSnapshot == null &&
            failingStore.Values[ClaudeProxyEnvironment.HttpProxy].Value == "http://old:1" &&
            !failingStore.Values.ContainsKey(ClaudeProxyEnvironment.HttpsProxy),
            "a partial registry write rolls back and clears the saved snapshot");

        var restoreStore = new MemoryProxyEnvironmentStore();
        ClaudeProxyEnvironmentState restoreSnapshot = null;
        Action<ClaudeProxyEnvironmentState> persistRestore = value => restoreSnapshot = value;
        restoreSnapshot = ClaudeProxyEnvironment.Apply(null, 17897, restoreStore, persistRestore);
        restoreStore.FailOnWrite = 4;
        var restoreFailed = false;
        try { ClaudeProxyEnvironment.Restore(restoreSnapshot, restoreStore, persistRestore); }
        catch (IOException) { restoreFailed = true; }
        Check(restoreFailed && restoreSnapshot != null && ClaudeProxyEnvironment.IsApplied(restoreSnapshot, restoreStore),
            "a partial restore rolls back and retains its snapshot for retry");
        restoreStore.FailOnWrite = 0;
        var restoredAfterRetry = ClaudeProxyEnvironment.Restore(restoreSnapshot, restoreStore, persistRestore);
        Check(restoredAfterRetry.RestoredCount == 3 && restoreSnapshot == null && restoreStore.Values.Count == 0,
            "a failed restore can be retried to completion");

        var persistFailureStore = new MemoryProxyEnvironmentStore();
        var persistFailed = false;
        try { ClaudeProxyEnvironment.Apply(null, 17897, persistFailureStore, value => { throw new IOException("save failed"); }); }
        catch (IOException) { persistFailed = true; }
        Check(persistFailed && persistFailureStore.Values.Count == 0,
            "a snapshot persistence failure leaves the environment untouched");
    }

    private static void TestWindowsRegistryProxyEnvironment()
    {
        const string rootPath = @"Software\ClaudeEnv\ProxyEnvironmentTests";
        var path = rootPath + "\\" + Guid.NewGuid().ToString("N");
        var store = (IUserProxyEnvironmentStore)Activator.CreateInstance(
            typeof(RegistryUserProxyEnvironmentStore), BindingFlags.Instance | BindingFlags.NonPublic,
            null, new object[] { path, false }, null);
        var originalHttp = ProxyEnvironmentValue.StringValue("http://existing.invalid:8080",
            (int)RegistryValueKind.ExpandString);
        var originalHttps = ProxyEnvironmentValue.StringValue("http://secure-existing.invalid:8443");
        ClaudeProxyEnvironmentState state = null;
        try
        {
            store.Write(ClaudeProxyEnvironment.HttpProxy, originalHttp);
            store.Write(ClaudeProxyEnvironment.HttpsProxy, originalHttps);
            state = ClaudeProxyEnvironment.Apply(state, 19001, store, value => state = value);
            Check(ClaudeProxyEnvironment.IsApplied(state, store),
                "current-user registry accepts the managed loopback proxy values");
            Check(store.Read(ClaudeProxyEnvironment.HttpProxy).Value == "http://127.0.0.1:19001" &&
                store.Read(ClaudeProxyEnvironment.HttpsProxy).Value == "http://127.0.0.1:19001" &&
                store.Read(ClaudeProxyEnvironment.NoProxy).Value.Contains("::1"),
                "registry setup applies both proxy schemes and loopback bypasses");

            var restored = ClaudeProxyEnvironment.Restore(state, store, value => state = value);
            Check(restored.RestoredCount == 3 && restored.PreservedCount == 0 && state == null,
                "registry restore clears the saved snapshot after restoring all owned values");
            Check(store.Read(ClaudeProxyEnvironment.HttpProxy).SameAs(originalHttp) &&
                store.Read(ClaudeProxyEnvironment.HttpsProxy).SameAs(originalHttps) &&
                !store.Read(ClaudeProxyEnvironment.NoProxy).Exists,
                "registry restore preserves original values, registry types, and missing values");
            var license = new LocalLicense { Token = "fixture-card-token", Proxy = "socks5://fixture.invalid:1080",
                GuardedProxyHash = "fixture-digest", GuardedExit = "192.0.2.10", ClaudeCodeExecutable = "fixture.exe",
                ClaudeCodeWorkingDirectory = path };
            license.ProxyEnvironment = ClaudeProxyEnvironment.Apply(null, 19001, store, value => license.ProxyEnvironment = value);
            var changed = ProxyEnvironmentValue.StringValue("http://changed.invalid:8181");
            store.Write(ClaudeProxyEnvironment.HttpsProxy, changed);
            var saves = 0;
            SalesWindow.RestoreCustomerEnvironment(license, store, () => saves++);
            SalesWindow.RestoreCustomerEnvironment(license, store, () => saves++);
            Check(saves == 1 && license.Token == "fixture-card-token" && license.ProxyEnvironment == null &&
                license.Proxy == null && license.GuardedProxyHash == null && license.GuardedExit == null &&
                license.ClaudeCodeExecutable == null && license.ClaudeCodeWorkingDirectory == null,
                "package restore clears its settings once and preserves card activation");
            Check(store.Read(ClaudeProxyEnvironment.HttpProxy).SameAs(originalHttp) &&
                store.Read(ClaudeProxyEnvironment.HttpsProxy).SameAs(changed) && !store.Read(ClaudeProxyEnvironment.NoProxy).Exists,
                "package restore does not overwrite proxy values changed by the user");
            Console.WriteLine("WINDOWS_CUSTOMER_PROFILE_RESTORE=PASS");
            Console.WriteLine("WINDOWS_REGISTRY_PROXY_ENVIRONMENT=PASS");
        }
        finally
        {
            try
            {
                if (state != null) ClaudeProxyEnvironment.Restore(state, store, value => state = value);
            }
            finally
            {
                Registry.CurrentUser.DeleteSubKeyTree(path, false);
                using (var parent = Registry.CurrentUser.OpenSubKey(rootPath, true))
                    if (parent != null && parent.SubKeyCount == 0 && parent.ValueCount == 0)
                        Registry.CurrentUser.DeleteSubKeyTree(rootPath, false);
            }
        }
    }

    private static void TestClashVergeLauncher()
    {
        Check(ClashVergeLauncher.ExecutableFromDisplayIcon("\"C:\\Program Files\\Clash Verge\\clash-verge.exe\",0") ==
            "C:\\Program Files\\Clash Verge\\clash-verge.exe", "quoted Clash display icons resolve their executable");
        Check(ClashVergeLauncher.ExecutableFromDisplayIcon("C:\\Clash\\clash-verge.exe,0") ==
            "C:\\Clash\\clash-verge.exe", "unquoted Clash display icons resolve their executable");
        Check(ClashVergeLauncher.ExecutableFromDisplayIcon(null) == null,
            "missing Clash display icons do not produce a launch path");
    }

    private static void TestStandaloneCore()
    {
        const string archiveHash = "f6b855de8722781caea62686f0301f89625fc558d48c1103ffdd98dad7f7f488";
        const string coreHash = "3252ed9449c0e904fd07452b18366b90da77e14a5696e567de11d7839d6cf4b6";
        var folder = Path.Combine(Path.GetTempPath(), "ns-mihomo-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            using (var resource = Assembly.GetExecutingAssembly().GetManifestResourceStream("mihomo-runtime.zip"))
            {
                Check(resource != null, "standalone Mihomo archive is embedded");
                var license = Assembly.GetExecutingAssembly().GetManifestResourceStream("mihomo-runtime-LICENSE.txt");
                var licenseText = "";
                if (license != null) using (var reader = new StreamReader(license)) licenseText = reader.ReadToEnd();
                Check(licenseText.Contains("GNU GENERAL PUBLIC LICENSE") && licenseText.Contains("Version 3, 29 June 2007"),
                    "the test bundle carries Mihomo's GPLv3 license notice");
                using (var archiveBytes = new MemoryStream())
                {
                    resource.CopyTo(archiveBytes);
                    var bytes = archiveBytes.ToArray();
                    Check(Hash(bytes) == archiveHash, "embedded Mihomo archive matches the pinned official release");
                    using (var zipBytes = new MemoryStream(bytes))
                    using (var archive = new ZipArchive(zipBytes, ZipArchiveMode.Read))
                    {
                        var entry = archive.Entries.SingleOrDefault(item => item.FullName == "mihomo-windows-amd64.exe");
                        Check(entry != null && entry.Length <= 128 * 1024 * 1024,
                            "Mihomo archive contains only the expected bounded executable entry");
                        var core = Path.Combine(folder, "mihomo.exe");
                        using (var input = entry.Open())
                        using (var output = File.Create(core)) input.CopyTo(output);
                        Check(FileHash(core) == coreHash, "extracted Mihomo executable matches the pinned binary hash");
                        var version = RunMihomoVersion(core, folder);
                        Check(version.Contains("Mihomo Meta v1.19.34 windows amd64"),
                            "extracted core reports the pinned Mihomo version");
                        TestStandaloneCoreProcess(core, folder);
                        TestStandaloneSocksTunnel(core, folder);
                    }
                }
            }
        }
        finally
        {
            if (Directory.Exists(folder)) Directory.Delete(folder, true);
        }
    }

    private static void TestStandaloneCoreProcess(string core, string folder)
    {
        var port = ReserveLoopbackPort();
        var config = Path.Combine(folder, "standalone.yaml");
        var yaml = "mixed-port: " + port + "\nbind-address: 127.0.0.1\nallow-lan: false\n" +
            "mode: rule\nlog-level: silent\ndns:\n  enable: true\n  nameserver: [1.1.1.1]\n" +
            "proxies:\n  - name: Test-SOCKS5\n    type: socks5\n    server: 203.0.113.1\n" +
            "    port: 1080\n    username: test-user\n    password: test-password\n    udp: false\n" +
            "proxy-groups:\n  - name: Test-Route\n    type: select\n    proxies: [Test-SOCKS5]\n" +
            "rules:\n  - MATCH,Test-Route\n";
        File.WriteAllText(config, yaml, new UTF8Encoding(false));

        var validation = RunMihomo(core, "-t", folder, config, 15000);
        Check(validation.Item1 == 0, "Mihomo validates an isolated loopback SOCKS5 config: " + validation.Item2);
        Console.WriteLine("MIHOMO_CONFIG_TEST=PASS");

        Process process = null;
        try
        {
            process = StartMihomo(core, folder, config);
            Check(WaitForPort(port, process, 10000), "standalone Mihomo opens its mixed port without Clash Verge");
            var listeners = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners()
                .Where(listener => listener.Port == port).ToArray();
            Check(listeners.Any(listener => listener.Address.Equals(IPAddress.Loopback)) &&
                listeners.All(listener => listener.Address.Equals(IPAddress.Loopback)) &&
                yaml.Contains("bind-address: 127.0.0.1") && yaml.Contains("allow-lan: false"),
                "standalone proxy listener is bound exclusively to IPv4 loopback");
            Console.WriteLine("MIHOMO_LOOPBACK_LISTENER=PASS");
        }
        finally
        {
            if (process != null)
            {
                if (!process.HasExited) { process.Kill(); process.WaitForExit(5000); }
                process.Dispose();
            }
        }
        Check(!WaitForPort(port, null, 1000), "stopping standalone Mihomo closes the mixed port");
        Console.WriteLine("MIHOMO_SHUTDOWN=PASS");
    }

    private enum SocksFixtureResult { Success, AuthRejected, ConnectRejected, ConnectTimeout }

    private static void TestPrivateRuntime(RoutingPolicy policy)
    {
        Check(PrivateMihomoRuntime.Available, "preview bundle contains the private Mihomo resource");
        var upstream = new TcpListener(IPAddress.Loopback, 0);
        upstream.Start();
        try
        {
            var upstreamPort = ((IPEndPoint)upstream.LocalEndpoint).Port;
            var endpoint = ExitEndpoint.Parse("socks5://probe-user:p%40ss%25word%3Acolon@127.0.0.1:" + upstreamPort);
            TestPrivateRuntimeSuccess(endpoint, policy, upstream);
            TestPrivateRuntimeStartupFailure(endpoint, policy, true, false);
            TestPrivateRuntimeStartupFailure(endpoint, policy, false, false);
            TestPrivateRuntimeStartupFailure(endpoint, policy, false, true);
            Check(!upstream.Pending(), "startup failures do not contact the SOCKS5 upstream");
        }
        finally { upstream.Stop(); }
    }

    private static void TestPrivateRuntimeSuccess(ExitEndpoint endpoint, RoutingPolicy policy, TcpListener upstream)
    {
        const string target = "claude-probe.invalid";
        string folder = null;
        var ports = new int[2];
        Process child = null;
        try
        {
            using (var runtime = PrivateMihomoRuntime.Start(endpoint, policy, start =>
            {
                folder = start.WorkingDirectory;
                ReadPrivateRuntimePorts(folder, ports);
                CheckPrivateRuntimeAcl(folder);
                var job = ManagedProcessJob.Start(start);
                try
                {
                    child = ObserveProcess(job.Process.Id);
                    return job;
                }
                catch
                {
                    job.Dispose();
                    throw;
                }
            }, 5000))
            {
                Check(runtime.IsRunning && runtime.Port == ports[0] && ports[0] != ports[1], "private runtime starts on distinct proxy and controller ports");
                Check(!File.Exists(Path.Combine(folder, "private-config.yaml")), "private configuration is removed after startup");
                foreach (var port in ports)
                {
                    var listeners = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners()
                        .Where(listener => listener.Port == port).ToArray();
                    Check(listeners.Length == 1 && listeners[0].Address.Equals(IPAddress.Loopback), "private runtime listens exclusively on IPv4 loopback");
                }
                Check(runtime.Send("GET", "/version", null).Contains("v1.19.34"), "private runtime controller accepts the owned bearer token");
                var unauthenticated = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + ports[1] + "/version");
                unauthenticated.Proxy = null;
                unauthenticated.Timeout = 4000;
                HttpStatusCode? status = null;
                try { using (unauthenticated.GetResponse()) { } }
                catch (WebException error)
                {
                    using (var response = error.Response as HttpWebResponse)
                        if (response != null) status = response.StatusCode;
                }
                Check(status == HttpStatusCode.Unauthorized, "private controller rejects a request without its bearer token");
                TestPrivateRuntimeVerification(runtime, policy, ports[1]);

                using (var client = new TcpClient(IPAddress.Loopback.ToString(), runtime.Port))
                using (var stream = client.GetStream())
                {
                    SendFixtureConnect(stream, target);
                    Check(upstream.Server.Poll(5000000, SelectMode.SelectRead), "private runtime reaches the SOCKS5 loopback upstream");
                    using (var peer = upstream.AcceptTcpClient())
                    using (var tunnel = peer.GetStream())
                    {
                        tunnel.ReadTimeout = tunnel.WriteTimeout = 5000;
                        Check(ReplyToSocksFixture(tunnel, target, SocksFixtureResult.Success), "private runtime forwards the CONNECT domain");
                        CheckSocksPayload(stream, tunnel);
                    }
                }
            }
            CheckPrivateRuntimeCleanup(folder, ports, child);
        }
        finally { if (child != null) child.Dispose(); }
        Console.WriteLine("PRIVATE_RUNTIME_TUNNEL_AND_CLEANUP=PASS");
    }

    private static void TestPrivateRuntimeVerification(PrivateMihomoRuntime runtime, RoutingPolicy policy, int controllerPort)
    {
        var probes = 0;
        var dnsRequests = 0;
        var verifier = new CommercialRouting((method, path, payload) =>
        {
            // Use the real controller for configuration and rules, and keep DNS and egress offline.
            if (!path.StartsWith("/dns/query?", StringComparison.Ordinal))
                return runtime.Send(method, path, payload);
            Interlocked.Increment(ref dnsRequests);
            return "{\"Status\":0,\"Answer\":[{}]}";
        }, (host, port) =>
        {
            Check(port == runtime.Port, "egress probes use the owned mixed port");
            Interlocked.Increment(ref probes);
            return "JP · 203.0.113.10";
        });
        var result = verifier.Verify(policy, runtime.Port).GetAwaiter().GetResult();
        Check(result.MixedPort == runtime.Port && result.RuleCount == policy.domains.Length + policy.cidrs.Length &&
            result.CanKeepConfiguration && probes == CommercialRouting.Hosts.Length && dnsRequests == CommercialRouting.Hosts.Length,
            "route verification checks the real runtime configuration and reports its owned port");

        IOException mismatchedPort = null;
        try { verifier.Verify(policy, controllerPort).GetAwaiter().GetResult(); }
        catch (IOException error) { mismatchedPort = error; }
        Check(mismatchedPort != null && mismatchedPort.Message.Contains("混合端口与预期不一致") &&
            probes == CommercialRouting.Hosts.Length && dnsRequests == CommercialRouting.Hosts.Length,
            "a port mismatch prevents DNS and egress probes");
        Console.WriteLine("PRIVATE_RUNTIME_ROUTE_VERIFICATION=PASS");
    }

    private static void TestPrivateRuntimeStartupFailure(ExitEndpoint endpoint, RoutingPolicy policy, bool earlyExit, bool foreignListeners)
    {
        var expected = earlyExit ? "提前退出" : "启动超时";
        var ports = new int[2];
        var foreign = new List<TcpListener>();
        string folder = null;
        Process child = null;
        try
        {
            IOException failure = null;
            try
            {
                using (PrivateMihomoRuntime.Start(endpoint, policy, start =>
                {
                    folder = start.WorkingDirectory;
                    ReadPrivateRuntimePorts(folder, ports);
                    if (foreignListeners)
                        foreach (var port in ports)
                        {
                            var listener = new TcpListener(IPAddress.Loopback, port) { ExclusiveAddressUse = true };
                            foreign.Add(listener);
                            listener.Start();
                        }
                    start.FileName = Assembly.GetExecutingAssembly().Location;
                    start.Arguments = earlyExit ? "--private-runtime-fixture-exit" : "--private-runtime-fixture-wait";
                    var job = ManagedProcessJob.Start(start);
                    try
                    {
                        if (earlyExit) Check(job.Process.WaitForExit(5000), "early-exit child terminates");
                        else child = ObserveProcess(job.Process.Id);
                        return job;
                    }
                    catch
                    {
                        job.Dispose();
                        throw;
                    }
                }, 1000)) { }
            }
            catch (IOException error) { failure = error; }
            Check(failure != null && failure.Message.Contains(expected), "private runtime reports " + expected);
            Check(foreign.All(listener => !listener.Pending()), "foreign listeners receive no readiness requests");
            Check(child == null || child.WaitForExit(5000), "private runtime stops its child after failed startup");
        }
        finally
        {
            foreach (var listener in foreign) listener.Stop();
            if (child != null) child.Dispose();
        }
        CheckPrivateRuntimeCleanup(folder, ports, null);
        Console.WriteLine(earlyExit ? "PRIVATE_RUNTIME_EARLY_EXIT=PASS" :
            foreignListeners ? "PRIVATE_RUNTIME_FOREIGN_LISTENERS=PASS" : "PRIVATE_RUNTIME_STARTUP_TIMEOUT=PASS");
    }

    private static Process ObserveProcess(int pid)
    {
        var process = Process.GetProcessById(pid);
        try
        {
            Check(process.Handle != IntPtr.Zero, "test holds the managed process handle until cleanup");
            return process;
        }
        catch
        {
            process.Dispose();
            throw;
        }
    }

    private static void ReadPrivateRuntimePorts(string folder, int[] ports)
    {
        var yaml = new YamlStream();
        using (var reader = File.OpenText(Path.Combine(folder, "private-config.yaml"))) yaml.Load(reader);
        var config = (YamlMappingNode)yaml.Documents[0].RootNode;
        ports[0] = Int32.Parse(Scalar(config, "mixed-port"));
        ports[1] = new Uri("http://" + Scalar(config, "external-controller")).Port;
    }

    private static void CheckPrivateRuntimeAcl(string folder)
    {
        using (var current = WindowsIdentity.GetCurrent())
        {
            var directory = Directory.GetAccessControl(folder);
            Check(directory.AreAccessRulesProtected, "private runtime directory disables ACL inheritance");
            foreach (var security in new FileSystemSecurity[] { directory, File.GetAccessControl(Path.Combine(folder, "private-config.yaml")) })
            {
                var grants = security.GetAccessRules(true, true, typeof(SecurityIdentifier)).OfType<FileSystemAccessRule>()
                    .Where(rule => rule.AccessControlType == AccessControlType.Allow).ToArray();
                Check(grants.Length > 0 && grants.All(rule => rule.IdentityReference.Equals(current.User)),
                    "private runtime folder and config grant access only to the current user");
            }
        }
    }

    private static void CheckPrivateRuntimeCleanup(string folder, int[] ports, Process child)
    {
        Check(child == null || child.WaitForExit(5000), "owned process exits after private runtime cleanup");
        Check(!String.IsNullOrEmpty(folder) && !Directory.Exists(folder), "private runtime removes its working directory");
        foreach (var port in ports)
            Check(port > 0 && !WaitForPort(port, null, 500), "private runtime closes its loopback listener");
    }

    private static void TestStandaloneSocksTunnel(string core, string folder)
    {
        foreach (SocksFixtureResult result in Enum.GetValues(typeof(SocksFixtureResult)))
        {
            var upstream = new TcpListener(IPAddress.Loopback, 0);
            upstream.Start();
            try
            {
                var upstreamPort = ((IPEndPoint)upstream.LocalEndpoint).Port;
                TestStandaloneSocksCase(core, folder, upstreamPort, (client, target) =>
                {
                    if (result == SocksFixtureResult.AuthRejected || result == SocksFixtureResult.ConnectRejected)
                    {
                        TestSocksRejection(client, upstream, target, result);
                        return;
                    }

                    Check(upstream.Server.Poll(5000000, SelectMode.SelectRead), "Mihomo opens the SOCKS5 upstream");
                    using (var peer = upstream.AcceptTcpClient())
                    using (var tunnel = peer.GetStream())
                    {
                        tunnel.ReadTimeout = tunnel.WriteTimeout = 5000;
                        Check(ReplyToSocksFixture(tunnel, target, result), "Mihomo sends SOCKS5 CONNECT");
                        if (result == SocksFixtureResult.ConnectTimeout)
                        {
                            var elapsed = Stopwatch.StartNew();
                            CheckConnectFailed(client, "SOCKS5 CONNECT response timeout");
                            Check(elapsed.ElapsedMilliseconds >= 1000, "Mihomo waits for the unanswered SOCKS5 CONNECT");
                            Check(ConnectionClosed(tunnel), "Mihomo closes the unanswered SOCKS5 upstream");
                        }
                        else
                        {
                            CheckSocksPayload(client, tunnel);
                        }
                    }
                });
            }
            finally { upstream.Stop(); }
            Console.WriteLine("MIHOMO_SOCKS5_" + result.ToString().ToUpperInvariant() + "=PASS");
        }

        // Keep the port reserved without listening so no other process can accept the connection.
        using (var refused = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
        {
            refused.ExclusiveAddressUse = true;
            refused.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            var upstreamPort = ((IPEndPoint)refused.LocalEndPoint).Port;
            TestStandaloneSocksCase(core, folder, upstreamPort, (stream, target) =>
                CheckConnectFailed(stream, "upstream TCP refusal"));
        }
        Console.WriteLine("MIHOMO_SOCKS5_TCP_REFUSED=PASS");
        Console.WriteLine("MIHOMO_SOCKS5_CONNECT_AND_AUTH=PASS");
    }

    private static void TestStandaloneSocksCase(string core, string folder, int upstreamPort, Action<Stream, string> probe)
    {
        const string target = "claude-probe.invalid";
        var endpoint = ExitEndpoint.Parse("socks5://probe-user:p%40ss%25word%3Acolon@127.0.0.1:" + upstreamPort);
        var port = ReserveLoopbackPort();
        var config = Path.Combine(folder, "tunnel.yaml");
        var baseline = "mixed-port: " + port + "\nbind-address: 127.0.0.1\nallow-lan: false\n" +
            "mode: rule\nlog-level: silent\ndns:\n  enable: true\n  nameserver: [127.0.0.1]\n" +
            "rules: [\"MATCH," + CommercialRouting.Group + "\"]\n";
        var policy = new RoutingPolicy { version = 1, domains = CommercialRouting.Hosts, cidrs = new string[0] };
        File.WriteAllText(config, CommercialRouting.Compose(baseline, endpoint, policy, strictGroup: true), new UTF8Encoding(false));
        using (var process = StartMihomo(core, folder, config))
        {
            try
            {
                Check(WaitForPort(port, process, 10000), "Mihomo tunnel listener starts");
                using (var client = new TcpClient(IPAddress.Loopback.ToString(), port))
                using (var stream = client.GetStream())
                {
                    SendFixtureConnect(stream, target);
                    probe(stream, target);
                }
            }
            finally
            {
                if (!process.HasExited) process.Kill();
                Check(process.WaitForExit(5000), "Mihomo tunnel fixture process exits on cleanup");
                Check(!WaitForPort(port, null, 500), "Mihomo tunnel fixture closes its mixed port");
            }
        }
    }

    private static void SendFixtureConnect(Stream stream, string target)
    {
        stream.ReadTimeout = 8000;
        stream.WriteTimeout = 5000;
        var request = Encoding.ASCII.GetBytes("CONNECT " + target + ":443 HTTP/1.1\r\nHost: " + target + ":443\r\n\r\n");
        stream.Write(request, 0, request.Length);
    }

    private static void TestSocksRejection(Stream client, TcpListener listener, string target, SocksFixtureResult result)
    {
        using (var stop = new CancellationTokenSource())
        {
            // Mihomo retries rejected upstream connections. Give each attempt the same response.
            var rejected = Task.Run(() =>
            {
                var attempts = 0;
                while (!stop.IsCancellationRequested)
                {
                    if (!listener.Server.Poll(100000, SelectMode.SelectRead)) continue;
                    using (var peer = listener.AcceptTcpClient())
                    using (var upstream = peer.GetStream())
                    {
                        upstream.ReadTimeout = upstream.WriteTimeout = 1500;
                        ReplyToSocksFixture(upstream, target, result);
                        attempts++;
                    }
                }
                return attempts;
            });
            var failure = result == SocksFixtureResult.AuthRejected ? "SOCKS5 authentication rejection" : "SOCKS5 CONNECT rejection";
            try { CheckConnectFailed(client, failure); }
            finally
            {
                stop.Cancel();
                Check(rejected.Wait(5000), "SOCKS5 rejection fixture stops after cancellation");
            }
            Check(rejected.Result > 0, failure + " was exercised at the upstream");
        }
    }

    private static bool ReplyToSocksFixture(Stream upstream, string target, SocksFixtureResult result)
    {
        var greeting = ReadBytes(upstream, 2);
        Check(greeting[0] == 5 && ReadBytes(upstream, greeting[1]).Contains((byte)2),
            "Mihomo offers SOCKS5 username/password authentication");
        upstream.Write(new byte[] { 5, 2 }, 0, 2);
        var auth = ReadBytes(upstream, 2);
        var user = Encoding.UTF8.GetString(ReadBytes(upstream, auth[1]));
        var password = Encoding.UTF8.GetString(ReadBytes(upstream, ReadBytes(upstream, 1)[0]));
        Check(auth[0] == 1 && user == "probe-user" && password == "p@ss%word:colon",
            "Mihomo presents the decoded fixture credentials");
        if (result == SocksFixtureResult.AuthRejected)
        {
            upstream.Write(new byte[] { 1, 1 }, 0, 2);
            return false;
        }
        upstream.Write(new byte[] { 1, 0 }, 0, 2);

        Check(ReadBytes(upstream, 4).SequenceEqual(new byte[] { 5, 1, 0, 3 }), "SOCKS5 CONNECT carries a domain address");
        var host = Encoding.ASCII.GetString(ReadBytes(upstream, ReadBytes(upstream, 1)[0]));
        Check(host == target && ReadBytes(upstream, 2).SequenceEqual(new byte[] { 1, 187 }),
            "SOCKS5 receives the original target domain and port");

        if (result == SocksFixtureResult.ConnectTimeout) return true;
        if (result == SocksFixtureResult.ConnectRejected)
        {
            // SOCKS5 REP 4 reports host unreachable after the proxy received the domain.
            upstream.Write(new byte[] { 5, 4, 0, 1, 0, 0, 0, 0, 0, 0 }, 0, 10);
            return true;
        }
        upstream.Write(new byte[] { 5, 0, 0, 1, 127, 0, 0, 1, 0, 0 }, 0, 10);
        return true;
    }

    private static void CheckSocksPayload(Stream client, Stream upstream)
    {
        Check(ReadConnectStatus(client) == 200, "Mihomo acknowledges HTTP CONNECT");
        var marker = Encoding.ASCII.GetBytes("tunnel-fixture");
        client.Write(marker, 0, marker.Length);
        var forwarded = ReadBytes(upstream, marker.Length);
        Check(forwarded.SequenceEqual(marker), "the HTTP CONNECT tunnel forwards payload to SOCKS5");
        upstream.Write(forwarded, 0, forwarded.Length);
        Check(ReadBytes(client, marker.Length).SequenceEqual(marker), "the HTTP CONNECT tunnel returns the upstream payload");
    }

    private static void CheckConnectFailed(Stream stream, string failure)
    {
        // Mihomo can acknowledge HTTP CONNECT before opening its upstream.
        var status = ReadConnectStatus(stream);
        if (status == 200) Check(ConnectionClosed(stream), failure + " closes the acknowledged tunnel");
        else Check(status >= 400 && status <= 599, failure + " returns an HTTP error");
    }

    private static byte[] ReadBytes(Stream stream, int count)
    {
        var buffer = new byte[count];
        for (var offset = 0; offset < count; )
        {
            var read = stream.Read(buffer, offset, count - offset);
            if (read == 0) throw new EndOfStreamException("Proxy fixture received a truncated frame.");
            offset += read;
        }
        return buffer;
    }

    private static bool ConnectionClosed(Stream stream)
    {
        try { return stream.ReadByte() == -1; }
        catch (IOException error)
        {
            var socket = error.InnerException as SocketException;
            return socket != null && (socket.SocketErrorCode == SocketError.ConnectionReset ||
                socket.SocketErrorCode == SocketError.ConnectionAborted);
        }
    }

    private static int ReadConnectStatus(Stream stream)
    {
        var header = new List<byte>();
        while (header.Count < 8192)
        {
            var next = stream.ReadByte();
            if (next < 0) throw new EndOfStreamException("Proxy closed before sending a CONNECT response.");
            header.Add((byte)next);
            var end = header.Count;
            if (end >= 4 && header[end - 4] == 13 && header[end - 3] == 10 && header[end - 2] == 13 && header[end - 1] == 10)
            {
                var fields = Encoding.ASCII.GetString(header.ToArray()).Split(' ');
                int status;
                if (fields.Length >= 2 && fields[0].StartsWith("HTTP/", StringComparison.Ordinal) && Int32.TryParse(fields[1], out status)) return status;
                break;
            }
        }
        throw new IOException("Proxy returned an invalid CONNECT response.");
    }

    private static Process StartMihomo(string executable, string folder, string config)
    {
        var process = Process.Start(new ProcessStartInfo(executable,
            "-d \"" + folder + "\" -f \"" + config + "\"")
        { UseShellExecute = false, CreateNoWindow = true, WindowStyle = ProcessWindowStyle.Hidden });
        if (process == null) throw new IOException("Mihomo could not be started.");
        return process;
    }

    private static Tuple<int, string> RunMihomo(string executable, string flag, string folder, string config, int timeout)
    {
        var start = new ProcessStartInfo(executable,
            flag + " -d \"" + folder + "\" -f \"" + config + "\"")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        using (var process = Process.Start(start))
        {
            var output = process.StandardOutput.ReadToEndAsync();
            var error = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(timeout)) { process.Kill(); throw new TimeoutException("Mihomo config validation timed out."); }
            return Tuple.Create(process.ExitCode, output.GetAwaiter().GetResult() + error.GetAwaiter().GetResult());
        }
    }

    private static string RunMihomoVersion(string executable, string folder)
    {
        var start = new ProcessStartInfo(executable, "-v")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        using (var process = Process.Start(start))
        {
            var output = process.StandardOutput.ReadToEndAsync();
            var error = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(10000)) { process.Kill(); throw new TimeoutException("Mihomo version check timed out."); }
            if (process.ExitCode != 0) throw new IOException("Mihomo version command failed.");
            return output.GetAwaiter().GetResult() + error.GetAwaiter().GetResult();
        }
    }

    private static bool WaitForPort(int port, Process process, int timeout)
    {
        var deadline = DateTime.UtcNow.AddMilliseconds(timeout);
        while (DateTime.UtcNow < deadline)
        {
            if (process != null && process.HasExited) return false;
            try { using (var client = new TcpClient("127.0.0.1", port)) return true; }
            catch (SocketException) { Thread.Sleep(100); }
        }
        return false;
    }

    private static int ReserveLoopbackPort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private static string FileHash(string path)
    { using (var stream = File.OpenRead(path)) using (var sha = SHA256.Create()) return Hex(sha.ComputeHash(stream)); }

    private static string Hash(byte[] bytes)
    { using (var sha = SHA256.Create()) return Hex(sha.ComputeHash(bytes)); }

    private static string Hex(byte[] bytes)
    { return BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant(); }

    private sealed class MemoryProxyEnvironmentStore : IUserProxyEnvironmentStore
    {
        internal readonly Dictionary<string, ProxyEnvironmentValue> Values =
            new Dictionary<string, ProxyEnvironmentValue>(StringComparer.OrdinalIgnoreCase);
        internal int FailOnWrite;
        private int writes;

        public ProxyEnvironmentValue Read(string name)
        {
            ProxyEnvironmentValue value;
            return Values.TryGetValue(name, out value) ? value.Copy() : new ProxyEnvironmentValue();
        }

        public void Write(string name, ProxyEnvironmentValue value)
        {
            writes++;
            if (writes == FailOnWrite) throw new IOException("Injected environment write failure.");
            if (value.Exists) Values[name] = value.Copy();
            else Values.Remove(name);
        }

        public void Broadcast() { }
    }

    private static void TestStaticProxyConnectivity(string source)
    {
        var endpoint = ReadFixtureExit(source, 0);
        var result = StaticProxyCheck.Probe(endpoint).GetAwaiter().GetResult();
        Console.WriteLine("STATIC_PROXY_DNS=" + result.Dns);
        Console.WriteLine("STATIC_PROXY_TCP=" + result.Tcp);
        Console.WriteLine("STATIC_PROXY_AUTH=" + result.Auth);
        Console.WriteLine("STATIC_PROXY_CONNECT=" + result.Connect);
    }

    private static void TestStaticSocks5()
    {
        const string proxyHost = "proxy-fixture.invalid";
        var invalidDns = ExitEndpoint.Parse(proxyHost + ":1080");
        var badDns = StaticProxyCheck.Probe(invalidDns, resolve: host =>
        {
            Check(host == proxyHost, "only the upstream hostname is resolved locally");
            return Task.FromResult(new IPAddress[0]);
        }).GetAwaiter().GetResult();
        Check(badDns.Dns == StaticProxyCheck.Outcome.Failed && badDns.Tcp == StaticProxyCheck.Outcome.NotRun,
            "failed proxy DNS prevents TCP attempts");
        var pendingDns = new TaskCompletionSource<IPAddress[]>();
        var dnsTimeout = StaticProxyCheck.Probe(invalidDns, 300, host => pendingDns.Task).GetAwaiter().GetResult();
        pendingDns.SetResult(new IPAddress[0]);
        Check(dnsTimeout.Dns == StaticProxyCheck.Outcome.Timeout && dnsTimeout.Tcp == StaticProxyCheck.Outcome.NotRun,
            "a stalled proxy DNS lookup times out before TCP");

        using (var refused = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
        {
            refused.ExclusiveAddressUse = true;
            refused.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            var port = ((IPEndPoint)refused.LocalEndPoint).Port;
            var endpoint = ExitEndpoint.Parse("socks5://" + proxyHost + ":" + port);
            var result = StaticProxyCheck.Probe(endpoint, resolve: host => Task.FromResult(new[] { IPAddress.Loopback }))
                .GetAwaiter().GetResult();
            Check(result.Dns == StaticProxyCheck.Outcome.Passed && result.Tcp == StaticProxyCheck.Outcome.Refused &&
                result.Auth == StaticProxyCheck.Outcome.NotRun, "resolved SOCKS5 hostname with a refused TCP port is reported separately");
            var report = StaticProxyCheck.Run(ExitEndpoint.Parse("socks5://127.0.0.1:" + port), null).GetAwaiter().GetResult();
            Check(report.Contains("TCP · 连接被拒绝") && report.Contains("公网出口 · 未检测"),
                "static proxy report stops before witness requests on upstream refusal");
        }

        var accepted = ProbeStaticSocks(true, SocksFixtureResult.Success);
        Check(accepted.Dns == StaticProxyCheck.Outcome.NotRequired && accepted.Tcp == StaticProxyCheck.Outcome.Passed &&
            accepted.Auth == StaticProxyCheck.Outcome.Passed && accepted.Connect == StaticProxyCheck.Outcome.Passed,
            "SOCKS5 probe completes authenticated negotiation and domain CONNECT");
        var noAuth = ProbeStaticSocks(false, SocksFixtureResult.Success);
        Check(noAuth.Auth == StaticProxyCheck.Outcome.NotRequired && noAuth.Connect == StaticProxyCheck.Outcome.Passed,
            "SOCKS5 probe completes negotiation without credentials");
        var rejected = ProbeStaticSocks(true, SocksFixtureResult.AuthRejected);
        Check(rejected.Auth == StaticProxyCheck.Outcome.Rejected && rejected.Connect == StaticProxyCheck.Outcome.NotRun,
            "rejected SOCKS5 credentials prevent CONNECT");
        var unreachable = ProbeStaticSocks(true, SocksFixtureResult.ConnectRejected);
        Check(unreachable.Auth == StaticProxyCheck.Outcome.Passed && unreachable.Connect == StaticProxyCheck.Outcome.HostUnreachable,
            "SOCKS5 CONNECT host unreachable is distinct from provider DNS and authentication");
        var timeout = ProbeStaticSocks(true, SocksFixtureResult.ConnectTimeout);
        Check(timeout.Auth == StaticProxyCheck.Outcome.Passed && timeout.Connect == StaticProxyCheck.Outcome.Timeout,
            "unanswered SOCKS5 CONNECT gets a bounded timeout");

        var ipv6 = ExitEndpoint.Parse("socks5://[::1]:1080");
        Check(ipv6.Host == "::1" && StaticProxyCheck.CurlProxy(ipv6) == "socks5h://[::1]:1080",
            "IPv6 SOCKS5 literal remains unbracketed internally and formatted for curl");
        var yaml = new YamlStream();
        var policy = new RoutingPolicy { version = 1, domains = CommercialRouting.Hosts, cidrs = new string[0] };
        using (var config = new StringReader(CommercialRouting.Compose(Baseline, ipv6, policy, strictGroup: true)))
            yaml.Load(config);
        var proxies = (YamlSequenceNode)((YamlMappingNode)yaml.Documents[0].RootNode).Children[new YamlScalarNode("proxies")];
        var node = (YamlMappingNode)proxies.Children.Single();
        Check(Scalar(node, "server") == "::1" && Scalar(node, "udp") == "false" && Scalar(node, "username") == null,
            "IPv6 no-auth SOCKS5 config keeps the address and disables UDP");
        foreach (var malformed in new[] { "localhost:0", "localhost:65536", "socks5://user@localhost:1080",
            "socks5://:pass@localhost:1080", "socks5://@localhost:1080", "socks5://user:p%ZZ@localhost:1080",
            "socks5://user:p%00@localhost:1080", "socks5://user:p%0d%0a@localhost:1080",
            "socks5://user:" + new string('p', 256) + "@127.0.0.1:1080",
            "socks5://user:" + new string('密', 86) + "@127.0.0.1:1080" })
        {
            var valid = true;
            try { ExitEndpoint.Parse(malformed); }
            catch (FormatException) { valid = false; }
            Check(!valid, "malformed SOCKS5 port or credentials are rejected at import");
        }
        var oversized = ExitEndpoint.Parse("socks5://user:" + new string('p', 255) + "@127.0.0.1:1080");
        oversized.Password += "p";
        var invalid = StaticProxyCheck.Probe(oversized).GetAwaiter().GetResult();
        Check(invalid.Auth == StaticProxyCheck.Outcome.InvalidConfiguration && invalid.Tcp == StaticProxyCheck.Outcome.NotRun,
            "oversized SOCKS5 credentials are rejected before opening a connection");
        Console.WriteLine("STATIC_SOCKS5_STAGES=PASS");
    }

    private static StaticProxyCheck.ProbeResult ProbeStaticSocks(bool authenticated, SocksFixtureResult result)
    {
        const string target = "www.cloudflare.com";
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var endpoint = ExitEndpoint.Parse("socks5://" + (authenticated ? "probe-user:p%40ss%25word%3Acolon@" : "") + "127.0.0.1:" + port);
            var probe = StaticProxyCheck.Probe(endpoint, 2000);
            Check(listener.Server.Poll(5000000, SelectMode.SelectRead), "static proxy probe opens its loopback upstream");
            using (var peer = listener.AcceptTcpClient())
            using (var stream = peer.GetStream())
            {
                stream.ReadTimeout = stream.WriteTimeout = 5000;
                if (authenticated)
                {
                    ReplyToSocksFixture(stream, target, result);
                }
                else
                {
                    Check(ReadBytes(stream, 3).SequenceEqual(new byte[] { 5, 1, 0 }), "no-auth probe advertises only no authentication");
                    stream.Write(new byte[] { 5, 0 }, 0, 2);
                    var targetBytes = Encoding.ASCII.GetBytes(target);
                    var request = new byte[] { 5, 1, 0, 3, (byte)targetBytes.Length }.Concat(targetBytes).Concat(new byte[] { 1, 187 });
                    Check(ReadBytes(stream, 7 + targetBytes.Length).SequenceEqual(request), "no-auth probe requests the original target hostname");
                    stream.Write(new byte[] { 5, 0, 0, 1, 127, 0, 0, 1, 0, 0 }, 0, 10);
                }
                Check(probe.Wait(5000), "static SOCKS5 probe finishes within the test deadline");
                Check(ConnectionClosed(stream), "static SOCKS5 probe closes its socket");
                return probe.Result;
            }
        }
        finally { listener.Stop(); }
    }

    private static void TestCircuitBreaker()
    {
        const string expected = "203.0.113.10";
        const string dns = "{\"Status\":0,\"Answer\":[{\"type\":1,\"data\":\"192.0.2.53\"}]}";
        string exit, reason;
        Check(GuardedSession.CheckHealth("JP · " + expected, expected, dns, expected, out exit, out reason) && exit == expected,
            "healthy probes validate the pinned exit");
        Check(!GuardedSession.CheckHealth("JP · 203.0.113.11", "203.0.113.11", dns, expected, out exit, out reason),
            "same-country replacement exit trips the circuit");
        Check(!GuardedSession.CheckHealth("JP · " + expected, "203.0.113.11", dns, expected, out exit, out reason) &&
            !GuardedSession.CheckHealth("JP · " + expected, expected, null, expected, out exit, out reason),
            "independent witness disagreement or invalid DNS closes the circuit");
        var upstream = new TcpListener(IPAddress.Loopback, 0);
        upstream.Start();
        try
        {
            using (var gate = new GuardedRelay(((IPEndPoint)upstream.LocalEndpoint).Port, 2500))
            {
                AssertBlocked(gate.Port);
                Check(!upstream.Pending(), "unverified relay never connects upstream");
                Check(gate.Renew(), "first verified lease opens the relay");
                using (var user = new TcpClient("127.0.0.1", gate.Port))
                {
                    var pending = upstream.AcceptTcpClientAsync();
                    Check(pending.Wait(1500), "verified route accepts connections");
                    using (var peer = pending.Result)
                    {
                        peer.ReceiveTimeout = 1500;
                        user.ReceiveTimeout = 1500;
                        user.GetStream().WriteByte(42);
                        Check(peer.GetStream().ReadByte() == 42, "verified relay forwards data");
                        gate.Trip("exit changed");
                        Check(user.GetStream().ReadByte() == -1, "circuit breaker closes the browser connection");
                        Check(peer.GetStream().ReadByte() == -1, "circuit breaker closes the upstream connection");
                    }
                }
                AssertBlocked(gate.Port);
                Check(!gate.Renew() && !upstream.Pending(), "tripped relay cannot reopen");
            }
            using (var gate = new GuardedRelay(((IPEndPoint)upstream.LocalEndpoint).Port, 250))
            {
                Check(gate.Renew(), "health lease starts");
                Check(SpinWait.SpinUntil(() => gate.Failure != null, 1800), "watchdog trips when health results stop");
                AssertBlocked(gate.Port);
            }
        }
        finally { upstream.Stop(); }
    }

    private static void AssertBlocked(int port)
    {
        using (var client = new TcpClient("127.0.0.1", port))
        {
            client.ReceiveTimeout = 1500;
            Check(client.GetStream().ReadByte() == -1, "closed circuit declines new connections");
        }
    }

    private static void Render(string folder)
    {
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        using (var cleanup = new ClaudeCleanup())
        {
            cleanup.Show();
            Application.DoEvents();
            var deadline = DateTime.UtcNow.AddSeconds(12);
            var results = Find<ListView>(cleanup, "cleanup-results");
            while (!results.Enabled && DateTime.UtcNow < deadline) { Application.DoEvents(); Thread.Sleep(25); }
            Check(results.Enabled && results.CheckedItems.Count == 0, "cleanup preview defaults to no selection");
            if (Directory.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".claude")))
                Check(results.Items.Cast<ListViewItem>().Any(item => item.Text == "Claude Code 用户数据"), "preview finds the existing Claude Code data directory");
            Capture(cleanup, folder, "cleanup.png");
            var testFile = results.Items.Add("fixture data");
            testFile.Tag = @"C:\fixture\data";
            var firstProgram = results.Items.Add("fixture program one");
            firstProgram.Tag = ClaudeCleanup.Package.WinGet;
            var secondProgram = results.Items.Add("fixture program two");
            secondProgram.Tag = ClaudeCleanup.Package.Desktop;
            var manual = results.Items.Add("fixture manual uninstall");
            testFile.Checked = firstProgram.Checked = secondProgram.Checked = manual.Checked = true;
            Application.DoEvents();
            Check(results.CheckedItems.Count == 3 && !manual.Checked, "cleanup accepts mixed multi-selection of data and supported uninstallers");
            var applyCleanup = Find<Button>(cleanup, "apply-cleanup");
            Check(applyCleanup.Enabled && applyCleanup.Text == "处理 3 项", "batch cleanup shows the checked count");
            var selectCleanup = Find<Button>(cleanup, "select-cleanup");
            if (selectCleanup.Text == "取消全选") selectCleanup.PerformClick();
            selectCleanup.PerformClick();
            Check(results.CheckedItems.Count == results.Items.Cast<ListViewItem>().Count(item => item.Tag != null) &&
                !manual.Checked && selectCleanup.Text == "取消全选", "select all includes only supported items");
            selectCleanup.PerformClick();
            Check(results.CheckedItems.Count == 0 && !applyCleanup.Enabled, "clear selection disables batch cleanup");
            var chosen = results.Items.Cast<ListViewItem>().FirstOrDefault(item => item.Tag != null && !item.Checked);
            if (chosen != null)
            {
                var key = chosen.Tag;
                chosen.Checked = true;
                Find<Button>(cleanup, "rescan-cleanup").PerformClick();
                deadline = DateTime.UtcNow.AddSeconds(12);
                while (!results.Enabled && DateTime.UtcNow < deadline) { Application.DoEvents(); Thread.Sleep(25); }
                Check(results.CheckedItems.Count == 1 && Equals(results.CheckedItems[0].Tag, key),
                    "rescan preserves the selected item that still exists");
            }
            cleanup.Close();
        }
        foreach (var on in new[] { false, true })
        {
            var fixtureState = on ? new LocalLicense { Token = "fixture", Proxy = "http://example" } : new LocalLicense();
            if (on)
                fixtureState.ProxyEnvironment = new ClaudeProxyEnvironmentState
                {
                    MixedPort = 17897,
                    AppliedHttpProxy = ProxyEnvironmentValue.StringValue("http://127.0.0.1:17897"),
                    AppliedHttpsProxy = ProxyEnvironmentValue.StringValue("http://127.0.0.1:17897"),
                    AppliedNoProxy = ProxyEnvironmentValue.StringValue("localhost,127.0.0.1,::1")
                };
            using (var form = new SalesWindow(fixtureState))
            {
                form.Show();
                Application.DoEvents();
                Check(form.ClientSize.Height > 400, "client has room for form");
                Check(form.MinimumSize.Width >= 760, "desktop layout has a usable minimum width");
                var cardBox = Find<TextBox>(form, "card-input");
                var proxyBox = Find<TextBox>(form, "proxy-input");
                var showProxy = Find<CheckBox>(form, "show-proxy");
                var replaceProxy = Find<Button>(form, "edit-proxy");
                var restoreEnvironment = Find<Button>(form, "restore-proxy-environment");
                Check(cardBox.AccessibleName == "授权卡密" && proxyBox.AccessibleName == "静态代理地址",
                    "inputs have accessible names");
                Check(showProxy.AccessibleName == "显示静态代理地址" && !showProxy.Visible,
                    "proxy visibility control is hidden outside proxy editing");
                Check(replaceProxy.Visible == on, "saved proxy can be edited after activation");
                Check(restoreEnvironment.Visible == on && restoreEnvironment.AccessibleName == "恢复 Claude Code 代理环境变量",
                    "saved Claude Code environment can be restored from the client");
                Check(cardBox.Visible == !on, "the card field is only shown for activation");
                Check(form.Controls.Find("service-summary", true).Length == 1,
                    "global state is separated into a summary");
                var detail = Find<Label>(form, "status-detail");
                Check(!detail.AutoEllipsis,
                    "status explanations wrap instead of truncating");
                var clientId = Find<TextBox>(form, "client-id");
                var idLabel = Find<Label>(form, "client-id-label");
                Check(idLabel.Top > Find<Panel>(form, "connection-form").Bottom && clientId.Text.Length == 32,
                    "client ID stays below the connection form");
                Capture(form, folder, on ? "activated.png" : "first-run.png");
                form.Size = form.MinimumSize;
                Application.DoEvents();
                var header = Find<Panel>(form, "app-header");
                var layout = Find<TableLayoutPanel>(form, "main-layout");
                var primary = Find<Button>(form, "apply-settings");
                Check(header.Bottom <= layout.Top && primary.Visible,
                    "header does not overlap the main layout");
                Check(header.Right <= form.ClientSize.Width && primary.Right <= header.ClientSize.Width &&
                    layout.Right <= form.ClientSize.Width, "minimum width keeps the primary action inside the window");
                var results = Find<Panel>(form, "results-column");
                Check(Find<Panel>(form, "result-row-6").Bottom <= results.ClientSize.Height,
                    "minimum size keeps the DNS result visible");
                Check(results.Right <= layout.ClientSize.Width, "results remain inside the layout");
                Check(Find<Button>(form, "copy-client-id").Right <= clientId.Parent.ClientSize.Width &&
                    TextRenderer.MeasureText(clientId.Text, clientId.Font).Width < clientId.ClientSize.Width,
                    "the full client ID and copy action fit at minimum width");
                var result = Find<Panel>(form, "result-row-0").Controls.OfType<Label>().Last();
                var longestHost = Find<Panel>(form, "result-row-3").Controls.OfType<Label>().First();
                Check(TextRenderer.MeasureText(longestHost.Text, longestHost.Font).Width <= longestHost.ClientSize.Width,
                    "all domain names fit on one line");
                result.Text = "JP · 2001:db8:1234:5678:9abc:def0:1234:5678";
                detail.Text = "无法确认 Clash 已恢复，请在 Clash 中重新启用当前订阅。请检查当前混合端口是否启用后重试。";
                Check(TextFits(result), "long IPv6 exit fits at minimum width (" + result.ClientSize + ")");
                Check(TextFits(detail), "long error fits at minimum width (" + detail.ClientSize + ")");
                if (on)
                {
                    Check(restoreEnvironment.Left >= replaceProxy.Right && restoreEnvironment.Right <= restoreEnvironment.Parent.ClientSize.Width,
                        "environment restore action fits beside proxy editing at minimum width");
                    replaceProxy.PerformClick();
                    Application.DoEvents();
                    Check(proxyBox.Visible && proxyBox.Focused && !cardBox.Visible && showProxy.Visible,
                        "editing focuses the static proxy without asking for the card again");
                    Check(proxyBox.UseSystemPasswordChar, "proxy address starts masked");
                    showProxy.Checked = true;
                    Check(!proxyBox.UseSystemPasswordChar, "show address reveals the static proxy");
                    showProxy.Checked = false;
                    Check(proxyBox.UseSystemPasswordChar, "hide address masks the static proxy");
                }
                Capture(form, folder, on ? "edit-compact.png" : "first-run-compact.png");
                form.Close();
            }
        }
    }

    private static bool TextFits(Label label)
    {
        var measured = TextRenderer.MeasureText(label.Text, label.Font, label.ClientSize,
            TextFormatFlags.WordBreak | TextFormatFlags.TextBoxControl);
        return measured.Height <= label.ClientSize.Height && measured.Width <= label.ClientSize.Width;
    }

    private static void Capture(Form form, string folder, string name)
    {
        using (var image = new Bitmap(form.Width, form.Height))
        {
            form.DrawToBitmap(image, new Rectangle(Point.Empty, form.Size));
            image.Save(Path.Combine(folder, name));
        }
    }

    private static T Find<T>(Control parent, string name) where T : Control
    {
        var found = parent.Controls.Find(name, true).OfType<T>().FirstOrDefault();
        if (found == null) throw new Exception("Control not found: " + name);
        return found;
    }

    private static ExitEndpoint ReadFixtureExit(string source, int socksPort)
    {
        var yaml = new YamlStream();
        using (var reader = File.OpenText(source)) yaml.Load(reader);
        var root = (YamlMappingNode)yaml.Documents[0].RootNode;
        var proxies = ((YamlSequenceNode)root.Children["proxies"]).Children.OfType<YamlMappingNode>().ToArray();
        var endpoint = proxies.FirstOrDefault(item => Scalar(item, "name") == "Claude-JP-Fixed");
        if (endpoint == null)
        {
            var socks = proxies.Where(item => String.Equals(Scalar(item, "type"), "socks5",
                StringComparison.OrdinalIgnoreCase)).ToArray();
            if (socks.Length != 1) throw new FormatException("测试配置必须包含唯一的 SOCKS5 节点。");
            endpoint = socks[0];
        }
        var username = Scalar(endpoint, "username");
        var auth = username == null ? "" : Uri.EscapeDataString(username) + ":" +
            Uri.EscapeDataString(Scalar(endpoint, "password")) + "@";
        var proxyHost = Scalar(endpoint, "server");
        if (proxyHost.Contains(":")) proxyHost = "[" + proxyHost.Trim('[', ']') + "]";
        return ExitEndpoint.Parse((socksPort > 0 ? "socks5" : Scalar(endpoint, "type")) + "://" + auth + proxyHost + ":" +
            (socksPort > 0 ? socksPort.ToString() : Scalar(endpoint, "port")));
    }

    private static void TestGuardCore(RoutingPolicy policy, string core, string folder, string source, int socksPort)
    {
        const string witness = GuardedSession.TraceUrl;
        var endpoint = ReadFixtureExit(source, socksPort);
        int port;
        string exit;
        using (var session = GuardedSession.Start(core, folder, endpoint, policy, null))
        {
            port = session.Port;
            exit = session.Exit;
            var trace = CommercialRouting.FetchDiagnostic(witness, port);
            Check(trace != null && CommercialRouting.ReadTrace(trace) == "JP · " + exit, "guarded tunnel egress matches the validated exit");
            var page = ReadGuardedBrowser(Path.Combine(folder, "healthy-edge"), port, witness);
            if (!page.Contains("ip=" + exit))
                Console.WriteLine("Edge result: " + String.Join(", ", System.Text.RegularExpressions.Regex.Matches(page,
                    @"ERR_[A-Z_]+|<title>[^<]*|ip=[^\s<]+|process_singleton_win[^\r\n]*").Cast<System.Text.RegularExpressions.Match>()
                    .Select(match => match.Value).Distinct().Take(12)) + "; guard: " + (session.Failure ?? "healthy"));
            Check(page.Contains("ip=" + exit), "isolated Edge uses the guarded tunnel");
        }
        Check(CommercialRouting.FetchDiagnostic(witness, port) == null, "closing the session removes the usable proxy");
        var blocked = ReadGuardedBrowser(Path.Combine(folder, "blocked-edge"), port, witness);
        Check(blocked.Contains("ERR_PROXY_CONNECTION_FAILED") || blocked.Contains("ERR_SOCKS_CONNECTION_FAILED"),
            "isolated Edge does not fall back to the direct network when the proxy is closed");
        try
        {
            using (GuardedSession.Start(core, folder, endpoint, policy, "192.0.2.1")) { }
            throw new Exception("Guard opened with an unexpected exit.");
        }
        catch (IOException error) { Check(error.Message.Contains("出口不一致"), "guard rejects an unpinned exit on a live core"); }
        Console.WriteLine("Isolated Edge and Mihomo: JP · " + exit + "; direct browser fallback blocked; mismatched exit rejected.");
    }

    private static string ReadGuardedBrowser(string profile, int port, string url)
    {
        var options = new ProcessStartInfo(BrowserSettings.EdgePath(), "--headless=new --remote-debugging-port=0 " +
            GuardedSession.BrowserArguments(profile, port, "about:blank"))
        { UseShellExecute = false, CreateNoWindow = true, WindowStyle = ProcessWindowStyle.Hidden };
        using (var browser = Process.Start(options))
        using (var socket = new ClientWebSocket())
        using (var time = new CancellationTokenSource(20000))
        {
            try
            {
                var pages = BrowserProbe.ReadTargets(profile, time.Token).GetAwaiter().GetResult();
                var page = new Uri(pages.First(item => item.type == "page").webSocketDebuggerUrl);
                Check(page.IsLoopback, "browser debugger listens locally");
                socket.ConnectAsync(page, time.Token).GetAwaiter().GetResult();
                var navigation = BrowserProbe.Invoke(socket, Json, 1, "Page.navigate", new { url }, time.Token).GetAwaiter().GetResult();
                object error;
                if (navigation.TryGetValue("errorText", out error)) return error.ToString();
                for (var id = 2; id <= 30; id++)
                {
                    var state = BrowserProbe.Invoke(socket, Json, id, "Runtime.evaluate",
                        new { expression = "document.body && document.body.innerText", returnByValue = true }, time.Token).GetAwaiter().GetResult();
                    var value = state["result"] as IDictionary<string, object>;
                    object body;
                    if (value != null && value.TryGetValue("value", out body) && body is string && !String.IsNullOrWhiteSpace((string)body))
                        return (string)body;
                    Thread.Sleep(130);
                }
                throw new IOException("Isolated Edge did not return the trace page.");
            }
            finally { if (!browser.HasExited) { browser.Kill(); browser.WaitForExit(2500); } }
        }
    }

    private static void TestCore(RoutingPolicy policy, string core, string folder, string source, int socksPort)
    {
        var address = ReadFixtureExit(source, socksPort);
        Directory.CreateDirectory(folder);
        var name = "networksettings-sales-test-" + Guid.NewGuid().ToString("N");
        var baseline = Baseline + "external-controller-pipe: '\\\\.\\pipe\\" + name + "'\n";
        var path = Path.Combine(folder, "config.yaml");
        File.WriteAllText(path, baseline);
        Func<string, string, string, string> api = (method, route, body) =>
        {
            using (var pipe = new NamedPipeClientStream(".", name, PipeDirection.InOut))
            {
                pipe.Connect(500);
                var headers = method + " " + route + " HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n";
                if (body != null)
                    headers += "Content-Type: application/json\r\nContent-Length: " + Encoding.UTF8.GetByteCount(body) + "\r\n";
                var bytes = Encoding.UTF8.GetBytes(headers + "\r\n" + body);
                pipe.Write(bytes, 0, bytes.Length);
                using (var reader = new StreamReader(pipe)) return Mihomo.ResponseBody(reader.ReadToEnd());
            }
        };

        var start = new ProcessStartInfo(core, "-d \"" + folder + "\" -f \"" + path + "\"") {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true
        };
        using (var child = Process.Start(start))
        {
            child.OutputDataReceived += (sender, item) => { };
            child.ErrorDataReceived += (sender, item) => { };
            child.BeginOutputReadLine();
            child.BeginErrorReadLine();
            try
            {
                for (int i = 0; ; ++i)
                {
                    try { api("GET", "/configs", null); break; }
                    catch (TimeoutException) { if (i >= 9 || child.HasExited) throw; }
                    catch (IOException) { if (i >= 9 || child.HasExited) throw; }
                    Thread.Sleep(150);
                }
                var result = new CommercialRouting(api, CommercialRouting.Probe, CommercialRouting.FetchDiagnostic)
                    .Apply(baseline, () => baseline, address, policy).GetAwaiter().GetResult();
                Console.WriteLine("Isolated core traces matching JP: " +
                    result.Traces.Count(trace => trace.StartsWith("JP · ")) + "/" + result.Traces.Length + "; DNS response: " + result.Dns);
                for (var index = 0; index < result.Traces.Length; index++)
                    Console.WriteLine(CommercialRouting.Hosts[index] + ": " +
                        (result.Traces[index].StartsWith("JP · ") ? "JP" : result.Traces[index].Split('·')[0].Trim()));
                Check(result.CanKeepConfiguration, "isolated core live fixed Japanese exit");
                Console.WriteLine("External IPv4 agrees with fixed exit: " + result.DiagnosticIpv4Matches);
                Console.WriteLine("External IPv4 result: " + result.DiagnosticIpv4);
                Check(result.DiagnosticIpv4Matches, "live external IPv4 agrees with the fixed exit");
                Console.WriteLine("External DNS: " + result.DiagnosticDns);
                var rejected = new CommercialRouting(api, (host, port) => "US · 203.0.113.10")
                    .Apply(baseline, () => baseline, ExitEndpoint.Parse("socks5://127.0.0.1:1"), policy, address.Address)
                    .GetAwaiter().GetResult();
                Check(!rejected.CanKeepConfiguration && rejected.RestoredPrevious &&
                    CommercialRouting.Probe("claude.ai", result.MixedPort) == result.Traces[0], "failed replacement restores working exit in live core");
                Console.WriteLine("Working exit restored after a rejected replacement.");
                Check(File.ReadAllText(path) == baseline, "original configuration file preserved");
            }
            finally { if (!child.HasExited) { child.Kill(); child.WaitForExit(); } }
        }
    }

    private static string Scalar(YamlMappingNode item, string key)
    {
        YamlNode node;
        return item.Children.TryGetValue(new YamlScalarNode(key), out node) ? ((YamlScalarNode)node).Value : null;
    }

    private static void Check(bool condition, string test)
    { if (!condition) throw new Exception("Failed: " + test); }
}
