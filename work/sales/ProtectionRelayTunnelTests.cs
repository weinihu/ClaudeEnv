using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

internal static class ProtectionRelayTunnelTests
{
    internal static void Run()
    {
        var tunnel = typeof(SalesTests).Assembly.GetType("ProtectionRelayTunnel", false);
        Check(tunnel != null, "production API missing: ProtectionRelayTunnel");
        var run = tunnel.GetMethod("Run", System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic |
            System.Reflection.BindingFlags.Public, null, new[] { typeof(Stream), typeof(int), typeof(CancellationToken) }, null);
        Check(run != null && run.ReturnType == typeof(Task), "relay tunnel Run API is missing");

        VerifyConnectTunnel(run);
        VerifySequentialStreamChurn(run);
        VerifyUnavailableRelay(run);
        VerifyRelayDropsAfterConnect(run);
        VerifyProxyReadFailure(tunnel);
        VerifyProxyWriteFailure(tunnel);
        VerifyInvalidAuthority(run);
    }

    private static void VerifySequentialStreamChurn(System.Reflection.MethodInfo run)
    {
        const int streamCount = 100;
        var relay = new TcpListener(IPAddress.Loopback, 0);
        relay.Start(streamCount);
        using (var cancellation = new CancellationTokenSource())
        using (var pair = DuplexPair.Create())
        {
            var adapter = new AdapterTunnelProtocol(pair.LeftStream, pair.LeftStream, AdapterTunnelEndpoint.Adapter);
            var port = ((IPEndPoint)relay.LocalEndpoint).Port;
            var service = Task.Run(() => Invoke(run, null, pair.RightStream, port, cancellation.Token));
            for (ulong streamId = 1; streamId <= streamCount; streamId++)
            {
                adapter.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Open, streamId,
                    Encoding.UTF8.GetBytes("api.anthropic.com:443")));
                using (var upstream = relay.AcceptTcpClient())
                using (var network = upstream.GetStream())
                {
                    ReadHeader(network);
                    var response = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
                    network.Write(response, 0, response.Length);
                    var opened = adapter.ReadFrame();
                    Check(opened.Type == AdapterTunnelFrameType.Opened && opened.StreamId == streamId,
                        "a reused relay session opens each sequential stream");
                    adapter.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Close, streamId,
                        new[] { AdapterTunnelProtocol.CloseWriteFlag }));
                    Check(network.ReadByte() < 0, "a sequential adapter close half-closes its local relay");
                    upstream.Close();
                    var close = adapter.ReadFrame();
                    Check(close != null && close.Type == AdapterTunnelFrameType.Close && close.StreamId == streamId,
                        "the relay removes a stream after both directions close (got " +
                        (close == null ? "null" : close.Type + "/" + close.StreamId) + ")");
                }
            }
            cancellation.Cancel();
            Check(service.Wait(5000), "a relay with sequential stream churn shuts down promptly");
        }
        relay.Stop();
    }

    private static void VerifyConnectTunnel(System.Reflection.MethodInfo run)
    {
        var relay = new TcpListener(IPAddress.Loopback, 0);
        relay.Start();
        using (var cancellation = new CancellationTokenSource())
        using (var pair = DuplexPair.Create())
        {
            var adapter = new AdapterTunnelProtocol(pair.LeftStream, pair.LeftStream, AdapterTunnelEndpoint.Adapter);
            var port = ((IPEndPoint)relay.LocalEndpoint).Port;
            var service = Task.Run(() => Invoke(run, null, pair.RightStream, port, cancellation.Token));
            adapter.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Open, 1,
                Encoding.UTF8.GetBytes("api.anthropic.com:443")));

            using (var upstream = relay.AcceptTcpClient())
            using (var network = upstream.GetStream())
            {
                var request = ReadHeader(network);
                Check(request == "CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n",
                    "the service sends the adapter authority through the local guarded relay as HTTP CONNECT");
                var response = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
                network.Write(response, 0, response.Length);
                var opened = adapter.ReadFrame();
                Check(opened.Type == AdapterTunnelFrameType.Opened && opened.Payload[0] == 0 && opened.Payload[1] == (byte)200,
                    "the adapter stream opens after the local relay accepts CONNECT");

                adapter.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Data, 1, Encoding.ASCII.GetBytes("request-data")));
                Check(ReadExact(network, "request-data".Length) == "request-data",
                    "adapter bytes flow to the authenticated local proxy relay");
                var reply = Encoding.ASCII.GetBytes("response-data");
                network.Write(reply, 0, reply.Length);
                var responseFrame = adapter.ReadFrame();
                Check(responseFrame.Type == AdapterTunnelFrameType.Data && Encoding.ASCII.GetString(responseFrame.Payload) == "response-data",
                    "local proxy reply bytes flow back to the adapter");

                adapter.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Close, 1,
                    new[] { AdapterTunnelProtocol.CloseWriteFlag }));
                Check(network.ReadByte() < 0, "adapter close shuts down its write direction on the proxy connection");
                upstream.Close();
                var close = adapter.ReadFrame();
                Check(close.Type == AdapterTunnelFrameType.Close && close.StreamId == 1,
                    "proxy EOF closes the reverse adapter stream direction");
            }

            cancellation.Cancel();
            Check(service.Wait(5000), "relay tunnel stops when its owner cancels");
        }
        relay.Stop();
    }

    private static void VerifyUnavailableRelay(System.Reflection.MethodInfo run)
    {
        var reservation = new TcpListener(IPAddress.Loopback, 0);
        reservation.Start();
        var port = ((IPEndPoint)reservation.LocalEndpoint).Port;
        reservation.Stop();

        using (var cancellation = new CancellationTokenSource())
        using (var pair = DuplexPair.Create())
        {
            var adapter = new AdapterTunnelProtocol(pair.LeftStream, pair.LeftStream, AdapterTunnelEndpoint.Adapter);
            var service = Task.Run(() => Invoke(run, null, pair.RightStream, port, cancellation.Token));
            adapter.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Open, 1,
                Encoding.UTF8.GetBytes("api.anthropic.com:443")));
            var opened = adapter.ReadFrame();
            Check(opened.Type == AdapterTunnelFrameType.Opened && ((opened.Payload[0] << 8) | opened.Payload[1]) == 502,
                "an unavailable local SOCKS relay fails the adapter CONNECT closed with status 502");
            cancellation.Cancel();
            Check(service.Wait(5000), "an unavailable relay stream does not strand the broker loop");
        }
    }

    private static void VerifyInvalidAuthority(System.Reflection.MethodInfo run)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        try
        {
            using (var cancellation = new CancellationTokenSource())
            using (var pair = DuplexPair.Create())
            {
            var adapter = new AdapterTunnelProtocol(pair.LeftStream, pair.LeftStream, AdapterTunnelEndpoint.Adapter);
            var service = Task.Run(() => Invoke(run, null, pair.RightStream, port, cancellation.Token));
            adapter.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Open, 1,
                Encoding.UTF8.GetBytes("evil.example:444")));
            var error = adapter.ReadFrame();
            Check(error.Type == AdapterTunnelFrameType.Error,
                "the broker rejects a non-443 authority before contacting the configured relay");
            Check(!listener.Pending(), "invalid authority never connects to the local relay");
            cancellation.Cancel();
            Check(service.Wait(5000), "invalid authority rejection leaves the relay loop stoppable");
            }
        }
        finally { listener.Stop(); }
    }

    private static void VerifyProxyReadFailure(Type tunnelType)
    {
        var pair = DuplexPair.Create();
        using (var cancellation = new CancellationTokenSource())
        {
            var run = tunnelType.GetMethod("Run", System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic |
                System.Reflection.BindingFlags.Public, null, new[] {
                    typeof(Stream), typeof(int), typeof(CancellationToken),
                    typeof(Func<int, CancellationToken, Task<ProtectionRelayConnection>>)
                }, null);
            Check(run != null, "relay test connector seam is missing");
            var failingStream = new FailingRelayStream(Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n"));
            Func<int, CancellationToken, Task<ProtectionRelayConnection>> connect = (port, token) =>
                Task.FromResult(new ProtectionRelayConnection(failingStream, () => { }, failingStream));
            var adapter = new AdapterTunnelProtocol(pair.LeftStream, pair.LeftStream, AdapterTunnelEndpoint.Adapter);
            pair.Left.ReceiveTimeout = 3000;
            var service = Task.Run(() => Invoke(run, null, pair.RightStream, 50101, cancellation.Token, connect));
            adapter.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Open, 1,
                Encoding.UTF8.GetBytes("api.anthropic.com:443")));
            var opened = adapter.ReadFrame();
            Check(opened.Type == AdapterTunnelFrameType.Opened && opened.Payload[0] == 0 && opened.Payload[1] == 200,
                "the fake proxy completes CONNECT before the injected read failure");
            var error = adapter.ReadFrame();
            Check(error.Type == AdapterTunnelFrameType.Error,
                "a read exception after CONNECT closes the affected stream without a duplicate Opened");
            cancellation.Cancel();
            Check(service.Wait(5000), "a proxy read exception remains isolated to its stream");
            pair.Dispose();
        }
    }

    private static void VerifyProxyWriteFailure(Type tunnelType)
    {
        var pair = DuplexPair.Create();
        using (var cancellation = new CancellationTokenSource())
        {
            var run = tunnelType.GetMethod("Run", System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic |
                System.Reflection.BindingFlags.Public, null, new[] {
                    typeof(Stream), typeof(int), typeof(CancellationToken),
                    typeof(Func<int, CancellationToken, Task<ProtectionRelayConnection>>)
                }, null);
            Check(run != null, "relay test connector seam is missing");
            var failingStream = new FailingRelayStream(Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n"),
                failOnSecondWrite: true);
            Func<int, CancellationToken, Task<ProtectionRelayConnection>> connect = (port, token) =>
                Task.FromResult(new ProtectionRelayConnection(failingStream, () => { }, failingStream));
            var adapter = new AdapterTunnelProtocol(pair.LeftStream, pair.LeftStream, AdapterTunnelEndpoint.Adapter);
            var service = Task.Run(() => Invoke(run, null, pair.RightStream, 50101, cancellation.Token, connect));
            adapter.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Open, 1,
                Encoding.UTF8.GetBytes("api.anthropic.com:443")));
            var opened = adapter.ReadFrame();
            Check(opened.Type == AdapterTunnelFrameType.Opened && opened.Payload[1] == 200,
                "the fake proxy opens before its next write fails");
            adapter.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Data, 1, Encoding.ASCII.GetBytes("request-data")));
            AdapterTunnelFrame frame;
            do { frame = adapter.ReadFrame(); }
            while (frame != null && frame.Type == AdapterTunnelFrameType.Close);
            Check(frame != null && frame.Type == AdapterTunnelFrameType.Error,
                "a local proxy write failure closes one stream without stopping multiplexed relay service");
            cancellation.Cancel();
            Check(service.Wait(5000), "a proxy write failure does not strand service cleanup");
            pair.Dispose();
        }
    }

    private static void VerifyRelayDropsAfterConnect(System.Reflection.MethodInfo run)
    {
        var relay = new TcpListener(IPAddress.Loopback, 0);
        relay.Start();
        var port = ((IPEndPoint)relay.LocalEndpoint).Port;
        using (var cancellation = new CancellationTokenSource())
        using (var pair = DuplexPair.Create())
        {
            var adapter = new AdapterTunnelProtocol(pair.LeftStream, pair.LeftStream, AdapterTunnelEndpoint.Adapter);
            var service = Task.Run(() => Invoke(run, null, pair.RightStream, port, cancellation.Token));
            adapter.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Open, 1,
                Encoding.UTF8.GetBytes("api.anthropic.com:443")));

            var upstream = relay.AcceptTcpClient();
            var network = upstream.GetStream();
            Check(ReadHeader(network).StartsWith("CONNECT api.anthropic.com:443", StringComparison.Ordinal),
                "the relay drop fixture receives the expected CONNECT request");
            var response = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
            network.Write(response, 0, response.Length);
            upstream.Client.LingerState = new LingerOption(true, 0);
            upstream.Close();

            var opened = adapter.ReadFrame();
            Check(opened.Type == AdapterTunnelFrameType.Opened && opened.Payload[0] == 0 && opened.Payload[1] == 200,
                "the adapter observes CONNECT success before the proxy resets the stream");
            var close = adapter.ReadFrame();
            Check(close != null && close.Type == AdapterTunnelFrameType.Close,
                "a proxy reset after CONNECT closes the tunnel direction without a second Opened frame");
            cancellation.Cancel();
            Check(service.Wait(5000), "a post-CONNECT proxy reset does not fail the adapter broker channel");
        }
        relay.Stop();
    }

    private static string ReadHeader(Stream stream)
    {
        var result = new StringBuilder();
        while (result.Length < 4096)
        {
            var value = stream.ReadByte();
            if (value < 0) throw new EndOfStreamException("The local relay closed before the CONNECT request completed.");
            result.Append((char)value);
            if (result.Length >= 4 && result.ToString(result.Length - 4, 4) == "\r\n\r\n") return result.ToString();
        }
        throw new InvalidDataException("The local CONNECT request exceeded its bound.");
    }

    private static string ReadExact(Stream stream, int length)
    {
        var bytes = new byte[length];
        var offset = 0;
        while (offset < bytes.Length)
        {
            var read = stream.Read(bytes, offset, bytes.Length - offset);
            if (read == 0) break;
            offset += read;
        }
        return Encoding.ASCII.GetString(bytes, 0, offset);
    }

    private static object Invoke(System.Reflection.MethodInfo method, object target, params object[] arguments)
    {
        try { return method.Invoke(target, arguments); }
        catch (System.Reflection.TargetInvocationException error) { throw error.InnerException; }
    }

    private sealed class DuplexPair : IDisposable
    {
        internal Socket Left { get; private set; }
        internal Socket Right { get; private set; }
        internal NetworkStream LeftStream { get; private set; }
        internal NetworkStream RightStream { get; private set; }

        private DuplexPair(Socket left, Socket right)
        {
            Left = left;
            Right = right;
            LeftStream = new NetworkStream(left, false);
            RightStream = new NetworkStream(right, false);
        }

        internal static DuplexPair Create()
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var left = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            left.Connect(IPAddress.Loopback, port);
            var right = listener.AcceptSocket();
            listener.Stop();
            return new DuplexPair(left, right);
        }

        public void Dispose() { LeftStream.Dispose(); RightStream.Dispose(); Left.Dispose(); Right.Dispose(); }
    }

    private sealed class FailingRelayStream : Stream
    {
        private readonly byte[] response;
        private readonly bool failOnSecondWrite;
        private int offset;
        private int writes;
        private bool disposed;

        internal FailingRelayStream(byte[] response, bool failOnSecondWrite = false)
        {
            this.response = response;
            this.failOnSecondWrite = failOnSecondWrite;
        }
        public override bool CanRead { get { return !disposed; } }
        public override bool CanSeek { get { return false; } }
        public override bool CanWrite { get { return !disposed; } }
        public override long Length { get { throw new NotSupportedException(); } }
        public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
        public override void Flush() { }
        public override int Read(byte[] buffer, int start, int count)
        {
            if (disposed) throw new ObjectDisposedException("FailingRelayStream");
            if (offset >= response.Length)
            {
                if (failOnSecondWrite) return 0;
                throw new IOException("Injected proxy tunnel read failure.");
            }
            var copied = Math.Min(count, response.Length - offset);
            Buffer.BlockCopy(response, offset, buffer, start, copied);
            offset += copied;
            return copied;
        }
        public override void Write(byte[] buffer, int start, int count)
        {
            if (disposed) throw new ObjectDisposedException("FailingRelayStream");
            if (failOnSecondWrite && ++writes > 1) throw new IOException("Injected proxy tunnel write failure.");
        }
        public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
        public override void SetLength(long value) { throw new NotSupportedException(); }
        protected override void Dispose(bool disposing) { disposed = true; base.Dispose(disposing); }
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
