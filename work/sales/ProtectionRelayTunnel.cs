using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

internal static class ProtectionRelayTunnel
{
    private const int MaximumProxyHeaderBytes = 16384;
    private const int ConnectTimeoutMilliseconds = 5000;
    private static readonly byte[] HeaderTerminator = { 13, 10, 13, 10 };

    private sealed class StreamContext : IDisposable
    {
        private readonly object sync = new object();
        internal readonly ulong Id;
        internal ProtectionRelayConnection Connection;
        internal Stream Network;
        internal bool AdapterWriteClosed;
        internal bool ProxyWriteClosed;

        internal StreamContext(ulong id) { Id = id; }

        internal bool SetConnected(ProtectionRelayConnection connection)
        {
            lock (sync)
            {
                if (AdapterWriteClosed) return false;
                Connection = connection;
                Network = connection.Stream;
                return true;
            }
        }

        internal void WriteToProxy(byte[] bytes)
        {
            Stream network;
            lock (sync)
            {
                if (AdapterWriteClosed || Network == null) throw new IOException("The local proxy stream is unavailable.");
                network = Network;
            }
            network.Write(bytes, 0, bytes.Length);
            network.Flush();
        }

        internal bool CloseAdapterWrite()
        {
            ProtectionRelayConnection connection;
            lock (sync)
            {
                if (AdapterWriteClosed) return false;
                AdapterWriteClosed = true;
                connection = Connection;
            }
            if (connection != null)
            {
                try { connection.ShutdownSend(); }
                catch (SocketException) { }
                catch (ObjectDisposedException) { }
            }
            return ShouldDispose;
        }

        internal bool CloseProxyWrite()
        {
            lock (sync)
            {
                ProxyWriteClosed = true;
                return AdapterWriteClosed;
            }
        }

        internal bool ShouldDispose
        {
            get { lock (sync) return AdapterWriteClosed && ProxyWriteClosed; }
        }

        public void Dispose()
        {
            lock (sync)
            {
                if (Connection != null) Connection.Dispose();
                Connection = null;
                Network = null;
            }
        }
    }

    internal static Task Run(Stream adapterBrokerChannel, int relayPort, CancellationToken stop)
    {
        return Run(adapterBrokerChannel, relayPort, stop, ConnectRelay);
    }

    internal static Task Run(Stream adapterBrokerChannel, int relayPort, CancellationToken stop,
        Func<int, CancellationToken, Task<ProtectionRelayConnection>> connectRelay)
    {
        if (adapterBrokerChannel == null) throw new ArgumentNullException("adapterBrokerChannel");
        if (!adapterBrokerChannel.CanRead || !adapterBrokerChannel.CanWrite)
            throw new ArgumentException("The adapter broker channel must be readable and writable.", "adapterBrokerChannel");
        if (relayPort < 1 || relayPort > UInt16.MaxValue)
            throw new ArgumentOutOfRangeException("relayPort");
        if (connectRelay == null) throw new ArgumentNullException("connectRelay");

        return Task.Factory.StartNew(() => RunSynchronously(adapterBrokerChannel, relayPort, stop, connectRelay),
            CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
    }

    private static void RunSynchronously(Stream adapterBrokerChannel, int relayPort, CancellationToken stop,
        Func<int, CancellationToken, Task<ProtectionRelayConnection>> connectRelay)
    {

        var protocol = new AdapterTunnelProtocol(adapterBrokerChannel, adapterBrokerChannel, AdapterTunnelEndpoint.Broker);
        var streams = new ConcurrentDictionary<ulong, StreamContext>();
        var workers = new ConcurrentDictionary<int, TaskCompletionSource<object>>();
        Exception workerFailure = null;
        var nextWorkerId = 0;
        var stopChannel = new CancellationTokenSource();
        using (stop.Register(() =>
        {
            stopChannel.Cancel();
            try { adapterBrokerChannel.Dispose(); }
            catch (IOException) { }
            foreach (var context in streams.Values) context.Dispose();
        }))
        {
            try
            {
                while (!stop.IsCancellationRequested && !stopChannel.IsCancellationRequested)
                {
                    AdapterTunnelFrame frame;
                    try { frame = protocol.ReadFrame(); }
                    catch (Exception error)
                    {
                        if (stop.IsCancellationRequested || stopChannel.IsCancellationRequested) break;
                        throw new IOException("The adapter broker tunnel failed.", error);
                    }
                    if (frame == null) break;

                    if (frame.Type == AdapterTunnelFrameType.Open)
                    {
                        var context = new StreamContext(frame.StreamId);
                        if (!streams.TryAdd(frame.StreamId, context))
                            throw new InvalidDataException("The adapter opened a duplicate relay stream.");
                        var workerId = Interlocked.Increment(ref nextWorkerId);
                        var worker = new TaskCompletionSource<object>(TaskCreationOptions.RunContinuationsAsynchronously);
                        if (!workers.TryAdd(workerId, worker))
                            throw new InvalidOperationException("The relay worker identifier collided.");
                        Task.Run(() =>
                        {
                            try
                            {
                                OpenRelayStream(context, frame.Payload, protocol, streams, relayPort, connectRelay,
                                    stopChannel.Token, error => Interlocked.CompareExchange(ref workerFailure, error, null));
                                worker.TrySetResult(null);
                            }
                            catch (Exception error)
                            {
                                Interlocked.CompareExchange(ref workerFailure, error, null);
                                stopChannel.Cancel();
                                foreach (var active in streams.Values) active.Dispose();
                                try { adapterBrokerChannel.Dispose(); }
                                catch (IOException) { }
                            }
                            finally
                            {
                                worker.TrySetResult(null);
                                TaskCompletionSource<object> ignored;
                                workers.TryRemove(workerId, out ignored);
                            }
                        });
                        continue;
                    }

                    StreamContext existing;
                    if (!streams.TryGetValue(frame.StreamId, out existing))
                        throw new InvalidDataException("The adapter frame has no matching local relay stream.");
                    if (frame.Type == AdapterTunnelFrameType.Data)
                    {
                        try { existing.WriteToProxy(frame.Payload); }
                        catch (IOException)
                        {
                            FailStream(existing, protocol, streams);
                        }
                        catch (SocketException)
                        {
                            FailStream(existing, protocol, streams);
                        }
                        catch (ObjectDisposedException)
                        {
                            FailStream(existing, protocol, streams);
                        }
                    }
                    else if (frame.Type == AdapterTunnelFrameType.Close)
                    {
                        if (existing.CloseAdapterWrite())
                        {
                            existing.Dispose();
                            StreamContext removed;
                            streams.TryRemove(frame.StreamId, out removed);
                        }
                    }
                    else if (frame.Type == AdapterTunnelFrameType.Error)
                    {
                        existing.Dispose();
                        StreamContext removed;
                        streams.TryRemove(frame.StreamId, out removed);
                    }
                    if (workerFailure != null) throw new IOException("The local proxy stream failed.", workerFailure);
                }
            }
            finally
            {
                stopChannel.Cancel();
                try { adapterBrokerChannel.Dispose(); }
                catch (IOException) { }
                foreach (var context in streams.Values) context.Dispose();
                var pending = workers.Values.Select(worker => worker.Task).ToArray();
                if (pending.Length > 0)
                {
                    try { Task.WaitAll(pending); }
                    catch (AggregateException error) { if (workerFailure == null) workerFailure = error.Flatten(); }
                }
                foreach (var context in streams.Values) context.Dispose();
                streams.Clear();
                stopChannel.Dispose();
            }
        }
        if (workerFailure != null && !stop.IsCancellationRequested)
            throw new IOException("A local proxy stream failed.", workerFailure);
    }

    private static void OpenRelayStream(StreamContext context, byte[] authorityBytes, AdapterTunnelProtocol protocol,
        ConcurrentDictionary<ulong, StreamContext> streams, int relayPort,
        Func<int, CancellationToken, Task<ProtectionRelayConnection>> connectRelay, CancellationToken stop,
        Action<Exception> recordFailure)
    {
        ProtectionRelayConnection connection = null;
        var openResponseSent = false;
        try
        {
            var authority = new UTF8Encoding(false, true).GetString(authorityBytes);
            if (!IsAllowedAuthority(authority))
            {
                protocol.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Error, context.Id,
                    Encoding.UTF8.GetBytes("The requested authority is invalid.")));
                RemoveStream(context, streams);
                return;
            }

            connection = connectRelay(relayPort, stop).GetAwaiter().GetResult();
            if (connection == null) throw new IOException("The local proxy relay connection was not created.");
            if (stop.IsCancellationRequested || !context.SetConnected(connection))
            {
                connection.Dispose();
                connection = null;
                RemoveStream(context, streams);
                return;
            }
            connection = null;

            var network = context.Network;
            ProxyResponse response;
            try
            {
                if (network.CanTimeout)
                {
                    network.ReadTimeout = ConnectTimeoutMilliseconds;
                    network.WriteTimeout = ConnectTimeoutMilliseconds;
                }
                var request = Encoding.ASCII.GetBytes("CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority + "\r\n\r\n");
                network.Write(request, 0, request.Length);
                network.Flush();
                response = ReadProxyResponse(network, stop);
            }
            finally
            {
                if (network.CanTimeout)
                {
                    network.ReadTimeout = Timeout.Infinite;
                    network.WriteTimeout = Timeout.Infinite;
                }
            }
            protocol.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Opened, context.Id,
                new[] { (byte)(response.StatusCode >> 8), (byte)response.StatusCode }));
            openResponseSent = true;
            if (response.StatusCode < 200 || response.StatusCode >= 300)
            {
                context.Dispose();
                context.CloseProxyWrite();
                if (context.ShouldDispose) RemoveStream(context, streams);
                return;
            }

            if (response.ExtraBytes.Length > 0)
                protocol.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Data, context.Id, response.ExtraBytes));
            PumpProxyToAdapter(context, protocol, streams, stop);
        }
        catch (Exception error)
        {
            if (connection != null) connection.Dispose();
            if (stop.IsCancellationRequested) { RemoveStream(context, streams); return; }
            try
            {
                if (openResponseSent)
                {
                    protocol.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Error, context.Id,
                        Encoding.UTF8.GetBytes("The local proxy tunnel failed.")));
                    context.Dispose();
                    RemoveStream(context, streams);
                }
                else
                {
                    protocol.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Opened, context.Id,
                        new byte[] { 0x01, 0xf6 }));
                    context.Dispose();
                    if (context.CloseProxyWrite()) RemoveStream(context, streams);
                }
            }
            catch (Exception sendFailure)
            {
                recordFailure(new AggregateException(error, sendFailure));
                throw;
            }
        }
    }

    private static void PumpProxyToAdapter(StreamContext context, AdapterTunnelProtocol protocol,
        ConcurrentDictionary<ulong, StreamContext> streams, CancellationToken stop)
    {
        var network = context.Network;
        var buffer = new byte[AdapterTunnelProtocol.MaximumDataLength];
        Exception readFailure = null;
        try
        {
            while (!stop.IsCancellationRequested)
            {
                var count = network.Read(buffer, 0, buffer.Length);
                if (count == 0) break;
                var payload = new byte[count];
                Buffer.BlockCopy(buffer, 0, payload, 0, count);
                protocol.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Data, context.Id, payload));
            }
        }
        catch (IOException error)
        {
            if (!stop.IsCancellationRequested && !IsRemoteDisconnect(error)) readFailure = error;
        }
        catch (SocketException error)
        {
            if (!stop.IsCancellationRequested && !IsRemoteDisconnect(error)) readFailure = error;
        }
        finally
        {
            if (readFailure == null)
            {
                if (!stop.IsCancellationRequested)
                    protocol.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Close, context.Id,
                        new[] { AdapterTunnelProtocol.CloseWriteFlag }));
                if (context.CloseProxyWrite())
                {
                    context.Dispose();
                    RemoveStream(context, streams);
                }
            }
            else context.Dispose();
        }
        if (readFailure != null) throw readFailure;
    }

    private static bool IsRemoteDisconnect(Exception error)
    {
        while (error != null)
        {
            if (error is SocketException || error is EndOfStreamException) return true;
            error = error.InnerException;
        }
        return false;
    }

    private static void RemoveStream(StreamContext context, ConcurrentDictionary<ulong, StreamContext> streams)
    {
        context.Dispose();
        StreamContext removed;
        streams.TryRemove(context.Id, out removed);
    }

    private static void FailStream(StreamContext context, AdapterTunnelProtocol protocol,
        ConcurrentDictionary<ulong, StreamContext> streams)
    {
        protocol.WriteFrame(new AdapterTunnelFrame(AdapterTunnelFrameType.Error, context.Id,
            Encoding.UTF8.GetBytes("The local proxy stream failed.")));
        RemoveStream(context, streams);
    }

    private sealed class ProxyResponse
    {
        internal int StatusCode;
        internal byte[] ExtraBytes;
    }

    private static async Task<ProtectionRelayConnection> ConnectRelay(int relayPort, CancellationToken stop)
    {
        var client = new TcpClient(AddressFamily.InterNetwork);
        try
        {
            var connect = client.ConnectAsync("127.0.0.1", relayPort);
            var completed = await Task.WhenAny(connect, Task.Delay(ConnectTimeoutMilliseconds, stop)).ConfigureAwait(false);
            if (completed != connect)
            {
                client.Close();
                stop.ThrowIfCancellationRequested();
                throw new SocketException((int)SocketError.TimedOut);
            }
            await connect.ConfigureAwait(false);
            return new ProtectionRelayConnection(client.GetStream(),
                () => client.Client.Shutdown(SocketShutdown.Send), client);
        }
        catch
        {
            client.Close();
            throw;
        }
    }

    private static ProxyResponse ReadProxyResponse(Stream stream, CancellationToken stop)
    {
        var received = new List<byte>();
        var matched = 0;
        while (received.Count < MaximumProxyHeaderBytes)
        {
            stop.ThrowIfCancellationRequested();
            var value = stream.ReadByte();
            if (value < 0) throw new EndOfStreamException("The local proxy closed during the CONNECT handshake.");
            var current = (byte)value;
            received.Add(current);
            matched = current == HeaderTerminator[matched] ? matched + 1 : current == HeaderTerminator[0] ? 1 : 0;
            if (matched != HeaderTerminator.Length) continue;

            var header = Encoding.ASCII.GetString(received.ToArray());
            var firstLineEnd = header.IndexOf("\r\n", StringComparison.Ordinal);
            if (firstLineEnd <= 0) throw new InvalidDataException("The local proxy returned a malformed HTTP response.");
            var fields = header.Substring(0, firstLineEnd).Split(' ');
            if (fields.Length < 2 || (fields[0] != "HTTP/1.0" && fields[0] != "HTTP/1.1") ||
                fields[1].Length != 3 || fields[1][0] < '1' || fields[1][0] > '5' ||
                !Char.IsDigit(fields[1][1]) || !Char.IsDigit(fields[1][2]))
                throw new InvalidDataException("The local proxy returned a malformed HTTP status line.");
            var status = Int32.Parse(fields[1], CultureInfo.InvariantCulture);
            if (status >= 100 && status < 200)
            {
                received.Clear();
                matched = 0;
                continue;
            }
            return new ProxyResponse { StatusCode = status, ExtraBytes = new byte[0] };
        }
        throw new InvalidDataException("The local proxy HTTP response header exceeded its bound.");
    }

    private static bool IsAllowedAuthority(string authority)
    {
        if (String.IsNullOrEmpty(authority) || authority.Length > AdapterTunnelProtocol.MaximumAuthorityLength ||
            authority.IndexOfAny(new[] { '\r', '\n', '\0', ' ', '\t', '@', '/', '\\', '?' , '#' }) >= 0)
            return false;
        try
        {
            var request = Encoding.ASCII.GetBytes("CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority + "\r\n\r\n");
            var parsed = ProtectedHttpConnectAdapter.ParseConnectRequest(request);
            return String.Equals(parsed.Authority, authority, StringComparison.Ordinal);
        }
        catch (Exception error)
        {
            if (error is ProtectedConnectRequestException || error is ArgumentException || error is DecoderFallbackException)
                return false;
            throw;
        }
    }
}

internal sealed class ProtectionRelayConnection : IDisposable
{
    private readonly IDisposable owner;
    private readonly Action shutdownSend;
    private bool disposed;

    internal Stream Stream { get; private set; }

    internal ProtectionRelayConnection(Stream stream, Action shutdownSend, IDisposable owner)
    {
        if (stream == null) throw new ArgumentNullException("stream");
        if (!stream.CanRead || !stream.CanWrite) throw new ArgumentException("A proxy relay stream must be readable and writable.", "stream");
        if (shutdownSend == null) throw new ArgumentNullException("shutdownSend");
        if (owner == null) throw new ArgumentNullException("owner");
        Stream = stream;
        this.shutdownSend = shutdownSend;
        this.owner = owner;
    }

    internal void ShutdownSend()
    {
        if (!disposed) shutdownSend();
    }

    public void Dispose()
    {
        if (disposed) return;
        disposed = true;
        Stream = null;
        owner.Dispose();
    }
}
