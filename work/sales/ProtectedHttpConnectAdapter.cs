using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

internal sealed class ProtectedConnectRequest
{
    private readonly byte[] initialTunnelData;

    internal string Authority { get; private set; }
    internal byte[] InitialTunnelData { get { return (byte[])initialTunnelData.Clone(); } }

    internal ProtectedConnectRequest(string authority, byte[] initialTunnelData)
    {
        Authority = authority;
        this.initialTunnelData = initialTunnelData;
    }
}

internal sealed class ProtectedConnectRequestException : IOException
{
    internal int StatusCode { get; private set; }

    internal ProtectedConnectRequestException(int statusCode, string message) : base(message)
    {
        StatusCode = statusCode;
    }
}

internal static class ProtectedHttpConnectAdapter
{
    internal const int MaximumHeaderBytes = 16384;
    internal const int MaximumHeaders = 64;
    internal const int MaximumConcurrentConnections = 64;
    private const int RequiredPort = 443;
    private const int RequestReadBufferLength = 4096;
    private static readonly byte[] HeaderTerminator = { 13, 10, 13, 10 };

    internal static TcpListener BindLoopback(int port)
    {
        if (port < 0 || port > UInt16.MaxValue)
            throw new ArgumentOutOfRangeException("port");

        var listener = new TcpListener(IPAddress.Loopback, port);
        listener.ExclusiveAddressUse = true;
        listener.Start(64);
        return listener;
    }

    internal static async Task Run(int listenPort,
        Func<ProtectedConnectRequest, Stream, CancellationToken, Task> openTunnel,
        CancellationToken stop)
    {
        if (openTunnel == null) throw new ArgumentNullException("openTunnel");

        var listener = BindLoopback(listenPort);
        var activeClients = new ConcurrentDictionary<TcpClient, byte>();
        var activeTasks = new ConcurrentDictionary<int, Task>();
        var connectionSlots = new SemaphoreSlim(MaximumConcurrentConnections, MaximumConcurrentConnections);
        var handlerFailure = new TaskCompletionSource<Exception>(TaskCreationOptions.RunContinuationsAsynchronously);
        var nextTaskId = 0;

        using (stop.Register(() =>
        {
            try { listener.Stop(); }
            catch (SocketException) { }
            foreach (var client in activeClients.Keys) client.Close();
        }))
        {
            Exception runFailure = null;
            try
            {
                while (!stop.IsCancellationRequested)
                {
                    TcpClient client;
                    try { client = await listener.AcceptTcpClientAsync().ConfigureAwait(false); }
                    catch (ObjectDisposedException)
                    {
                        if (!stop.IsCancellationRequested && !handlerFailure.Task.IsCompleted) throw;
                        break;
                    }
                    catch (SocketException)
                    {
                        if (!stop.IsCancellationRequested && !handlerFailure.Task.IsCompleted) throw;
                        break;
                    }

                    activeClients.TryAdd(client, 0);
                    if (!connectionSlots.Wait(0))
                    {
                        try { await WriteBusyResponse(client.GetStream(), stop).ConfigureAwait(false); }
                        finally
                        {
                            byte removedClient;
                            activeClients.TryRemove(client, out removedClient);
                            client.Dispose();
                        }
                        continue;
                    }

                    var taskId = Interlocked.Increment(ref nextTaskId);
                    var clientTask = HandleClient(client, openTunnel, stop, activeClients, connectionSlots);
                    activeTasks[taskId] = ObserveClient(clientTask, taskId, activeTasks, handlerFailure, listener);
                }
                if (handlerFailure.Task.IsCompleted)
                    throw new IOException("A protected HTTP CONNECT handler failed.", handlerFailure.Task.Result);
            }
            catch (Exception error)
            {
                runFailure = error;
            }

            listener.Stop();
            foreach (var client in activeClients.Keys) client.Close();
            var pending = new List<Task>(activeTasks.Values).ToArray();
            if (pending.Length > 0)
            {
                try { await Task.WhenAll(pending).ConfigureAwait(false); }
                catch (Exception error) { if (runFailure == null) runFailure = error; }
            }
            connectionSlots.Dispose();
            if (runFailure != null) throw runFailure;
        }
    }

    internal static async Task WriteBusyResponse(Stream stream, CancellationToken stop)
    {
        if (stream == null) throw new ArgumentNullException("stream");
        var busyResponse = ResponseBytes(503, "Service Unavailable", allowConnect: false);
        try { await stream.WriteAsync(busyResponse, 0, busyResponse.Length, stop).ConfigureAwait(false); }
        catch (IOException) { }
        catch (SocketException) { }
        catch (OperationCanceledException)
        {
            if (!stop.IsCancellationRequested) throw;
        }
        catch (ObjectDisposedException)
        {
            if (!stop.IsCancellationRequested) throw;
        }
    }

    private static async Task HandleClient(TcpClient client,
        Func<ProtectedConnectRequest, Stream, CancellationToken, Task> openTunnel,
        CancellationToken stop,
        ConcurrentDictionary<TcpClient, byte> activeClients,
        SemaphoreSlim connectionSlots)
    {
        try
        {
            using (client)
            {
                var stream = client.GetStream();
                byte[] requestBytes = null;
                ProtectedConnectRequestException requestError = null;
                try
                {
                    requestBytes = await ReadRequestBytes(stream, stop).ConfigureAwait(false);
                }
                catch (ProtectedConnectRequestException error)
                {
                    requestError = error;
                }
                catch (IOException)
                {
                    return;
                }
                catch (SocketException)
                {
                    return;
                }
                catch (ObjectDisposedException)
                {
                    return;
                }

                ProtectedConnectRequest request = null;
                if (requestError == null)
                {
                    try { request = ParseConnectRequest(requestBytes); }
                    catch (ProtectedConnectRequestException error) { requestError = error; }
                }

                if (requestError != null)
                {
                    var response = ResponseBytes(requestError.StatusCode, ReasonPhrase(requestError.StatusCode), requestError.StatusCode == 405);
                    try { await stream.WriteAsync(response, 0, response.Length, stop).ConfigureAwait(false); }
                    catch (IOException) { }
                    catch (SocketException) { }
                    catch (ObjectDisposedException) { }
                    return;
                }

                await openTunnel(request, stream, stop).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            if (!stop.IsCancellationRequested) throw;
        }
        catch (ObjectDisposedException)
        {
            if (!stop.IsCancellationRequested) throw;
        }
        finally
        {
            byte removedClient;
            activeClients.TryRemove(client, out removedClient);
            connectionSlots.Release();
        }
    }

    private static async Task ObserveClient(Task clientTask, int taskId,
        ConcurrentDictionary<int, Task> activeTasks,
        TaskCompletionSource<Exception> handlerFailure,
        TcpListener listener)
    {
        await Task.Yield();
        try { await clientTask.ConfigureAwait(false); }
        catch (Exception error)
        {
            handlerFailure.TrySetResult(error);
            listener.Stop();
        }
        finally
        {
            Task removed;
            activeTasks.TryRemove(taskId, out removed);
        }
    }

    private static async Task<byte[]> ReadRequestBytes(Stream stream, CancellationToken stop)
    {
        using (var received = new MemoryStream())
        {
            var buffer = new byte[RequestReadBufferLength];
            while (true)
            {
                var read = await stream.ReadAsync(buffer, 0, buffer.Length, stop).ConfigureAwait(false);
                if (read == 0) throw new ProtectedConnectRequestException(400, "The CONNECT request ended before its headers were complete.");
                received.Write(buffer, 0, read);

                var requestBytes = received.ToArray();
                if (FindHeaderEnd(requestBytes) >= 0) return requestBytes;
                if (received.Length >= MaximumHeaderBytes)
                    throw new ProtectedConnectRequestException(431, "The CONNECT request headers exceed the size limit.");
            }
        }
    }

    private static byte[] ResponseBytes(int statusCode, string reason, bool allowConnect)
    {
        var response = "HTTP/1.1 " + statusCode + " " + reason + "\r\n" +
            (allowConnect ? "Allow: CONNECT\r\n" : "") +
            "Connection: close\r\nContent-Length: 0\r\n\r\n";
        return Encoding.ASCII.GetBytes(response);
    }

    private static string ReasonPhrase(int statusCode)
    {
        switch (statusCode)
        {
            case 400: return "Bad Request";
            case 405: return "Method Not Allowed";
            case 431: return "Request Header Fields Too Large";
            default: return "Bad Request";
        }
    }

    internal static ProtectedConnectRequest ParseConnectRequest(byte[] requestBytes)
    {
        if (requestBytes == null) throw new ArgumentNullException("requestBytes");

        var headerEnd = FindHeaderEnd(requestBytes);
        if (headerEnd < 0)
        {
            if (requestBytes.Length > MaximumHeaderBytes)
                throw new ProtectedConnectRequestException(431, "The CONNECT request headers exceed the size limit.");
            throw new ProtectedConnectRequestException(400, "The CONNECT request header is incomplete.");
        }
        if (headerEnd + HeaderTerminator.Length > MaximumHeaderBytes)
            throw new ProtectedConnectRequestException(431, "The CONNECT request headers exceed the size limit.");

        for (var i = 0; i < headerEnd; i++)
            if (requestBytes[i] > 0x7e || (requestBytes[i] < 0x20 && requestBytes[i] != 0x09 && requestBytes[i] != 0x0d && requestBytes[i] != 0x0a))
                throw new ProtectedConnectRequestException(400, "The CONNECT request headers contain an invalid byte.");

        var headerText = Encoding.ASCII.GetString(requestBytes, 0, headerEnd);
        var lines = headerText.Split(new[] { "\r\n" }, StringSplitOptions.None);
        if (lines.Length == 0 || String.IsNullOrEmpty(lines[0]))
            throw new ProtectedConnectRequestException(400, "The CONNECT request line is missing.");

        var requestLine = lines[0].Split(' ');
        if (requestLine.Length != 3 || requestLine[0].Length == 0 || requestLine[1].Length == 0 || requestLine[2].Length == 0)
            throw new ProtectedConnectRequestException(400, "The CONNECT request line is malformed.");
        if (!String.Equals(requestLine[0], "CONNECT", StringComparison.Ordinal))
            throw new ProtectedConnectRequestException(405, "Only HTTP CONNECT is supported.");
        if (requestLine[2] != "HTTP/1.1" && requestLine[2] != "HTTP/1.0")
            throw new ProtectedConnectRequestException(400, "The CONNECT request uses an unsupported HTTP version.");

        ValidateAuthority(requestLine[1]);
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var headerCount = 0;
        for (var i = 1; i < lines.Length; i++)
        {
            var line = lines[i];
            if (line.Length == 0) continue;
            if (line[0] == ' ' || line[0] == '\t')
                throw new ProtectedConnectRequestException(400, "Folded CONNECT headers are not supported.");
            var colon = line.IndexOf(':');
            if (colon <= 0) throw new ProtectedConnectRequestException(400, "A CONNECT header is malformed.");
            var name = line.Substring(0, colon);
            if (!IsHeaderName(name)) throw new ProtectedConnectRequestException(400, "A CONNECT header name is invalid.");
            var value = line.Substring(colon + 1).Trim(' ', '\t');
            for (var characterIndex = 0; characterIndex < value.Length; characterIndex++)
            {
                var character = value[characterIndex];
                if (character < 0x20 && character != '\t')
                    throw new ProtectedConnectRequestException(400, "A CONNECT header value contains a control character.");
            }
            headerCount++;
            if (headerCount > MaximumHeaders)
                throw new ProtectedConnectRequestException(431, "The CONNECT request contains too many headers.");
            if (headers.ContainsKey(name))
                throw new ProtectedConnectRequestException(400, "Duplicate CONNECT headers are not supported.");
            headers.Add(name, value);
        }

        string hostHeader;
        var hasHost = headers.TryGetValue("Host", out hostHeader);
        if (requestLine[2] == "HTTP/1.1" && !hasHost)
            throw new ProtectedConnectRequestException(400, "HTTP/1.1 CONNECT requires a Host header.");
        if (hasHost && !String.Equals(hostHeader, requestLine[1], StringComparison.OrdinalIgnoreCase))
            throw new ProtectedConnectRequestException(400, "The CONNECT Host header does not match its authority.");
        if (headers.ContainsKey("Proxy-Authorization"))
            throw new ProtectedConnectRequestException(400, "Proxy credentials are not accepted by the protected adapter.");
        if (headers.ContainsKey("Content-Length") || headers.ContainsKey("Transfer-Encoding"))
            throw new ProtectedConnectRequestException(400, "CONNECT request bodies are not supported.");

        var initialDataOffset = headerEnd + HeaderTerminator.Length;
        var initialData = new byte[requestBytes.Length - initialDataOffset];
        if (initialData.Length > 0)
            Buffer.BlockCopy(requestBytes, initialDataOffset, initialData, 0, initialData.Length);
        return new ProtectedConnectRequest(requestLine[1], initialData);
    }

    private static int FindHeaderEnd(byte[] requestBytes)
    {
        for (var start = 0; start <= requestBytes.Length - HeaderTerminator.Length; start++)
        {
            var matches = true;
            for (var i = 0; i < HeaderTerminator.Length; i++)
                if (requestBytes[start + i] != HeaderTerminator[i]) { matches = false; break; }
            if (matches) return start;
        }
        return -1;
    }

    private static void ValidateAuthority(string authority)
    {
        if (String.IsNullOrWhiteSpace(authority) || authority.Length > 4096 ||
            authority.IndexOfAny(new[] { '@', '/', '\\', '?', '#' }) >= 0)
            throw new ProtectedConnectRequestException(400, "The CONNECT authority is invalid.");

        string host;
        string portText;
        if (authority[0] == '[')
        {
            var closingBracket = authority.IndexOf(']');
            if (closingBracket <= 1 || closingBracket + 1 >= authority.Length || authority[closingBracket + 1] != ':' ||
                authority.IndexOf('[', 1) >= 0 || authority.IndexOf(']', closingBracket + 1) >= 0)
                throw new ProtectedConnectRequestException(400, "The CONNECT IPv6 authority is malformed.");
            host = authority.Substring(1, closingBracket - 1);
            portText = authority.Substring(closingBracket + 2);
            IPAddress address;
            if (host.IndexOf('%') >= 0 || !IPAddress.TryParse(host, out address) || address.AddressFamily != AddressFamily.InterNetworkV6)
                throw new ProtectedConnectRequestException(400, "The CONNECT IPv6 host is invalid.");
        }
        else
        {
            var colon = authority.LastIndexOf(':');
            if (colon <= 0 || colon != authority.IndexOf(':'))
                throw new ProtectedConnectRequestException(400, "The CONNECT authority must include one host and port.");
            host = authority.Substring(0, colon);
            portText = authority.Substring(colon + 1);
            if (host.Length == 0 || Uri.CheckHostName(host) == UriHostNameType.Unknown)
                throw new ProtectedConnectRequestException(400, "The CONNECT host is invalid.");
        }

        int port;
        if (!Int32.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out port) || port != RequiredPort)
            throw new ProtectedConnectRequestException(400, "Only HTTPS CONNECT on port 443 is supported.");
    }

    private static bool IsHeaderName(string name)
    {
        foreach (var character in name)
        {
            if ((character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
                (character >= '0' && character <= '9') || "!#$%&'*+-.^_`|~".IndexOf(character) >= 0)
                continue;
            return false;
        }
        return true;
    }
}
