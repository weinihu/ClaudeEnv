using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

internal static class ClaudeEnvAdapterExecutable
{
    private sealed class AdapterStream : IDisposable
    {
        internal readonly Stream Client;
        internal readonly TaskCompletionSource<int> Opened = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly ulong Id;
        internal AdapterStream(ulong id, Stream client) { Id = id; Client = client; }
        public void Dispose() { try { Client.Dispose(); } catch (IOException) { } }
    }

    private sealed class DuplexStream : Stream
    {
        private readonly Stream read;
        private readonly Stream write;
        internal DuplexStream(Stream read, Stream write) { this.read = read; this.write = write; }
        public override bool CanRead { get { return read.CanRead; } }
        public override bool CanSeek { get { return false; } }
        public override bool CanWrite { get { return write.CanWrite; } }
        public override long Length { get { throw new NotSupportedException(); } }
        public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
        public override void Flush() { write.Flush(); }
        public override int Read(byte[] buffer, int offset, int count) { return read.Read(buffer, offset, count); }
        public override void Write(byte[] buffer, int offset, int count) { write.Write(buffer, offset, count); }
        public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
        public override void SetLength(long value) { throw new NotSupportedException(); }
        protected override void Dispose(bool disposing)
        {
            if (disposing) { try { read.Dispose(); } catch (IOException) { } try { write.Dispose(); } catch (IOException) { } }
            base.Dispose(disposing);
        }
    }

    private static int Main(string[] args)
    {
        try
        {
            var values = ParseArguments(args);
            var port = Int32.Parse(values["port"], System.Globalization.CultureInfo.InvariantCulture);
            var readHandle = ParseHandle(values["read"]);
            var writeHandle = ParseHandle(values["write"]);
            using (var read = new FileStream(new SafeFileHandle(readHandle, true), FileAccess.Read, 65536, true))
            using (var write = new FileStream(new SafeFileHandle(writeHandle, true), FileAccess.Write, 65536, true))
            using (var channel = new DuplexStream(read, write))
            using (var stop = new CancellationTokenSource())
            {
                var runtime = new AdapterRuntime(channel, port, stop);
                runtime.Run().GetAwaiter().GetResult();
            }
            return 0;
        }
        catch (Exception error)
        {
            try { Console.Error.WriteLine("ClaudeEnv adapter stopped: " + error.GetType().Name); } catch { }
            return 1;
        }
    }

    private sealed class AdapterRuntime
    {
        private readonly DuplexStream channel;
        private readonly int port;
        private readonly CancellationTokenSource stop;
        private readonly AdapterTunnelProtocol protocol;
        private readonly ConcurrentDictionary<ulong, AdapterStream> streams = new ConcurrentDictionary<ulong, AdapterStream>();
        private long nextStream;

        internal AdapterRuntime(DuplexStream channel, int port, CancellationTokenSource stop)
        {
            this.channel = channel;
            this.port = port;
            this.stop = stop;
            protocol = new AdapterTunnelProtocol(channel, channel, AdapterTunnelEndpoint.Adapter);
        }

        internal async Task Run()
        {
            var reader = Task.Run((Func<Task>)ReadFrames);
            try { await ProtectedHttpConnectAdapter.Run(port, OpenTunnel, stop.Token).ConfigureAwait(false); }
            finally
            {
                stop.Cancel();
                try { channel.Dispose(); } catch (IOException) { }
                foreach (var stream in streams.Values) stream.Dispose();
                try { reader.GetAwaiter().GetResult(); } catch { }
            }
        }

        private async Task OpenTunnel(ProtectedConnectRequest request, Stream client, CancellationToken cancellation)
        {
            var id = checked((ulong)Interlocked.Increment(ref nextStream));
            var stream = new AdapterStream(id, client);
            if (!streams.TryAdd(id, stream)) throw new IOException("The adapter stream identifier collided.");
            try
            {
                protocol.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Open, id,
                    Encoding.UTF8.GetBytes(request.Authority)));

                var opened = await Task.WhenAny(stream.Opened.Task, Task.Delay(Timeout.Infinite, cancellation)).ConfigureAwait(false);
                if (opened != stream.Opened.Task) throw new OperationCanceledException(cancellation);
                var status = await stream.Opened.Task.ConfigureAwait(false);
                var response = status >= 200 && status < 300
                    ? "HTTP/1.1 200 Connection Established\r\n\r\n"
                    : "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
                var bytes = Encoding.ASCII.GetBytes(response);
                await client.WriteAsync(bytes, 0, bytes.Length, cancellation).ConfigureAwait(false);
                if (status < 200 || status >= 300) return;
                if (request.InitialTunnelData.Length > 0)
                    protocol.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Data, id, request.InitialTunnelData));

                var buffer = new byte[AdapterTunnelProtocol.MaximumDataLength];
                while (!cancellation.IsCancellationRequested)
                {
                    var count = await client.ReadAsync(buffer, 0, buffer.Length, cancellation).ConfigureAwait(false);
                    if (count == 0) break;
                    var payload = new byte[count];
                    Buffer.BlockCopy(buffer, 0, payload, 0, count);
                    protocol.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Data, id, payload));
                }
                if (!cancellation.IsCancellationRequested)
                    protocol.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Close, id, new[] { AdapterTunnelProtocol.CloseWriteFlag }));
            }
            catch (OperationCanceledException) { if (!cancellation.IsCancellationRequested) throw; }
            catch (IOException)
            {
                TrySendError(id);
            }
            catch (SocketException)
            {
                TrySendError(id);
            }
            finally
            {
                AdapterStream ignored;
                streams.TryRemove(id, out ignored);
                stream.Dispose();
            }
        }

        private async Task ReadFrames()
        {
            try
            {
                while (!stop.IsCancellationRequested)
                {
                    var frame = protocol.ReadFrame();
                    if (frame == null) break;
                    AdapterStream stream;
                    if (!streams.TryGetValue(frame.StreamId, out stream)) throw new InvalidDataException("The adapter frame references an unknown stream.");
                    if (frame.Type == AdapterTunnelFrameType.Opened)
                    {
                        var payload = frame.Payload;
                        stream.Opened.TrySetResult((payload[0] << 8) | payload[1]);
                    }
                    else if (frame.Type == AdapterTunnelFrameType.Data)
                    {
                        var payload = frame.Payload;
                        await stream.Client.WriteAsync(payload, 0, payload.Length, stop.Token).ConfigureAwait(false);
                    }
                    else if (frame.Type == AdapterTunnelFrameType.Close || frame.Type == AdapterTunnelFrameType.Error)
                    {
                        stream.Opened.TrySetResult(frame.Type == AdapterTunnelFrameType.Error ? 502 : 200);
                        stream.Dispose();
                    }
                }
            }
            catch (OperationCanceledException) { if (!stop.IsCancellationRequested) throw; }
            finally
            {
                stop.Cancel();
                foreach (var stream in streams.Values) stream.Opened.TrySetCanceled();
            }
        }

        private void TrySendError(ulong id)
        {
            try { protocol.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Error, id, Encoding.UTF8.GetBytes("The adapter stream failed."))); }
            catch { }
        }
    }

    private static Dictionary<string, string> ParseArguments(string[] args)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < (args == null ? 0 : args.Length); i++)
        {
            if (args[i] == null || !args[i].StartsWith("--", StringComparison.Ordinal) || i + 1 >= args.Length)
                throw new InvalidDataException("The adapter arguments are invalid.");
            var key = args[i].Substring(2);
            if (key != "port" && key != "read" && key != "write" || result.ContainsKey(key))
                throw new InvalidDataException("The adapter arguments are invalid.");
            result.Add(key, args[++i]);
        }
        foreach (var key in new[] { "port", "read", "write" }) if (!result.ContainsKey(key)) throw new InvalidDataException("The adapter arguments are incomplete.");
        return result;
    }

    private static IntPtr ParseHandle(string value)
    {
        long parsed;
        if (!Int64.TryParse(value, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out parsed) || parsed == 0 || parsed == -1)
            throw new InvalidDataException("The adapter handle is invalid.");
        return new IntPtr(parsed);
    }
}
