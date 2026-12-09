using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

internal sealed class SecureDnsProxy : IDisposable
{
    private readonly TcpListener listener = new TcpListener(IPAddress.Loopback, 0);
    private readonly ConcurrentDictionary<TcpClient, byte> clients = new ConcurrentDictionary<TcpClient, byte>();
    private readonly ConcurrentDictionary<string, Lazy<Task<Resolution>>> cache =
        new ConcurrentDictionary<string, Lazy<Task<Resolution>>>(StringComparer.OrdinalIgnoreCase);
    private readonly SemaphoreSlim lookupSlots = new SemaphoreSlim(8);
    private readonly Func<string, IPAddress[]> resolveForTest;
    private readonly int upstreamPort;
    private volatile bool disposed;
    private readonly string resolverHost, queryPath, addressV4, addressV6;
    private string preferredResolver;
    private long probeTunnels;

    public int Port { get { return ((IPEndPoint)listener.LocalEndpoint).Port; } }

    public SecureDnsProxy(int upstreamPort, Func<string, IPAddress[]> resolveForTest, int dns = 0)
    {
        this.upstreamPort = upstreamPort;
        this.resolveForTest = resolveForTest;
        resolverHost = dns == 1 ? "dns.google" : "cloudflare-dns.com";
        queryPath = dns == 1 ? "/resolve" : "/dns-query";
        addressV4 = dns == 1 ? "8.8.8.8" : "1.1.1.1";
        addressV6 = dns == 1 ? "[2001:4860:4860::8888]" : "[2606:4700:4700::1111]";
        preferredResolver = addressV4;
        listener.Start();
        var accept = Accept();
    }

    private async Task Accept()
    {
        while (!disposed)
        {
            TcpClient client;
            try { client = await listener.AcceptTcpClientAsync().ConfigureAwait(false); }
            catch (SocketException) { return; }
            catch (ObjectDisposedException) { return; }
            if (disposed || clients.Count >= 256) { client.Close(); continue; }
            clients.TryAdd(client, 0);
            var tunnel = Handle(client);
        }
    }

    private async Task Handle(TcpClient client)
    {
        try
        {
            if (disposed) return;
            var input = client.GetStream();
            var hello = await Read(input, 2).ConfigureAwait(false);
            if (hello[0] != 5) return;
            var methods = await Read(input, hello[1]).ConfigureAwait(false);
            if (!methods.Contains((byte)0)) { await Write(input, new byte[] { 5, 255 }).ConfigureAwait(false); return; }
            await Write(input, new byte[] { 5, 0 }).ConfigureAwait(false);
            var header = await Read(input, 4).ConfigureAwait(false);
            if (header[0] != 5 || header[1] != 1) { await Reply(input, 7).ConfigureAwait(false); return; }
            if (header[3] != 1 && header[3] != 3 && header[3] != 4) { await Reply(input, 8).ConfigureAwait(false); return; }
            var target = await ReadAddress(input, header[3]).ConfigureAwait(false);
            var port = await Read(input, 2).ConfigureAwait(false);
            TcpClient upstream = null;
            try
            {
                IPAddress literal;
                var addresses = IPAddress.TryParse(target, out literal) ? new[] { literal } : await Resolve(target).ConfigureAwait(false);
                upstream = await ConnectAddress(addresses, port).ConfigureAwait(false);
                if (String.Equals(target.TrimEnd('.'), "api.country.is", StringComparison.OrdinalIgnoreCase) && port[0] * 256 + port[1] == 443)
                    Interlocked.Increment(ref probeTunnels);
            }
            catch (IOException) { }
            if (upstream == null) { await Reply(input, 4).ConfigureAwait(false); return; }
            using (upstream)
            {
                await Reply(input, 0).ConfigureAwait(false);
                var output = upstream.GetStream();
                var upload = input.CopyToAsync(output, 16384);
                var download = output.CopyToAsync(input, 16384);
                var finished = await Task.WhenAny(upload, download).ConfigureAwait(false);
                await finished.ConfigureAwait(false);
                if (finished == upload)
                {
                    upstream.Client.Shutdown(SocketShutdown.Send);
                    await download.ConfigureAwait(false);
                }
            }
        }
        catch (IOException) { }
        catch (SocketException) { }
        catch (ObjectDisposedException) { }
        finally
        {
            byte removed;
            clients.TryRemove(client, out removed);
            client.Close();
        }
    }

    private async Task<TcpClient> ConnectAddress(IPAddress[] addresses, byte[] port)
    {
        var known = addresses.GroupBy(address => address.AddressFamily).ToArray();
        var ordered = known.SelectMany(family => family.Take(1)).Concat(known.SelectMany(family => family.Skip(1).Take(1)));
        foreach (var address in ordered)
        {
            if (disposed) throw new IOException("代理已断开。");
            var client = new TcpClient();
            try
            {
                await Bounded(client.ConnectAsync(IPAddress.Loopback, upstreamPort)).ConfigureAwait(false);
                var stream = client.GetStream();
                await Write(stream, new byte[] { 5, 1, 0 }).ConfigureAwait(false);
                var hello = await Read(stream, 2).ConfigureAwait(false);
                if (hello[0] != 5 || hello[1] != 0) throw new IOException();
                var bytes = address.GetAddressBytes();
                var request = new byte[] { 5, 1, 0, bytes.Length == 4 ? (byte)1 : (byte)4 };
                await Write(stream, request.Concat(bytes).Concat(port).ToArray()).ConfigureAwait(false);
                var reply = await Read(stream, 4).ConfigureAwait(false);
                if (reply[0] != 5 || reply[1] != 0) throw new IOException();
                await ReadAddress(stream, reply[3]).ConfigureAwait(false);
                await Read(stream, 2).ConfigureAwait(false);
                return client;
            }
            catch (IOException) { client.Close(); }
            catch (SocketException) { client.Close(); }
        }
        throw new IOException("代理链无法连接目标 IP。");
    }

    private async Task<IPAddress[]> Resolve(string name)
    {
        if (Uri.CheckHostName(name) != UriHostNameType.Dns || name.Length > 253 || name.IndexOf('.') < 0)
            throw new IOException("无效的网页域名。");
        name = name.TrimEnd('.');
        if (cache.Count >= 512) cache.Clear();
        while (!disposed)
        {
            var pending = cache.GetOrAdd(name, key => new Lazy<Task<Resolution>>(() => Lookup(key)));
            try
            {
                var response = await pending.Value.ConfigureAwait(false);
                if (DateTime.UtcNow < response.Expires) return response.Addresses;
            }
            catch
            {
                Remove(name, pending);
                throw;
            }
            Remove(name, pending);
        }
        throw new IOException("代理已断开。");
    }

    private void Remove(string name, Lazy<Task<Resolution>> pending)
    {
        ((System.Collections.Generic.ICollection<System.Collections.Generic.KeyValuePair<string, Lazy<Task<Resolution>>>>)cache)
            .Remove(new System.Collections.Generic.KeyValuePair<string, Lazy<Task<Resolution>>>(name, pending));
    }

    private async Task<Resolution> Lookup(string name)
    {
        if (!await lookupSlots.WaitAsync(8000).ConfigureAwait(false)) throw new IOException("DNS 请求繁忙。");
        try
        {
            if (disposed) throw new IOException("代理已断开。");
            if (resolveForTest != null) return new Resolution(resolveForTest(name), 30);
            var resolver = preferredResolver;
            var answers = await QueryAddresses(name, resolver).ConfigureAwait(false);
            if (answers == null)
            {
                resolver = resolver == addressV4 ? addressV6 : addressV4;
                answers = await QueryAddresses(name, resolver).ConfigureAwait(false);
            }
            if (answers == null) throw new IOException("加密 DNS 无法通过代理链连接。浏览器请求已停止，未回退到系统 DNS。");
            preferredResolver = resolver;
            var valid = answers.Where(answer => answer != null).ToArray();
            var addresses = valid.SelectMany(answer => answer.Addresses).Distinct().ToArray();
            return new Resolution(addresses, valid.Length > 0 ? valid.Min(answer => answer.Ttl) : 5);
        }
        finally { lookupSlots.Release(); }
    }

    private async Task<Resolution[]> QueryAddresses(string name, string resolver)
    {
        var results = await Task.WhenAll(Query(name, 1, resolver), Query(name, 28, resolver)).ConfigureAwait(false);
        return results.All(result => result == null) ? null : results;
    }

    private async Task<Resolution> Query(string name, int type, string resolver)
    {
        var curl = Path.Combine(Environment.SystemDirectory, "curl.exe");
        var command = new ProcessStartInfo(curl,
            "-q --silent --fail --connect-timeout 4 --max-time 6 --noproxy \"\" --proxy socks5h://127.0.0.1:" + upstreamPort +
            " --connect-to " + resolverHost + ":443:" + resolver + ":443 -H \"accept: application/dns-json\" " +
            "\"https://" + resolverHost + queryPath + "?name=" + Uri.EscapeDataString(name) + "&type=" + type + "\"")
        { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true };
        try
        {
            using (var process = Process.Start(command))
            {
                var output = process.StandardOutput.ReadToEndAsync();
                if (!await Task.Run(() => process.WaitForExit(7000)).ConfigureAwait(false)) { process.Kill(); return null; }
                if (process.ExitCode != 0) return null;
                var result = new JavaScriptSerializer().Deserialize<DnsAnswer>(await output.ConfigureAwait(false));
                if (result == null || (result.Status != 0 && result.Status != 3)) return null;
                var matching = (result.Answer ?? new Record[0]).Where(record => record.type == type).ToArray();
                var addresses = matching.Select(record =>
                {
                    IPAddress address;
                    return IPAddress.TryParse(record.data, out address) ? address : null;
                }).Where(address => address != null).ToArray();
                return new Resolution(addresses, matching.Length == 0 ? 15 : matching.Min(record => record.TTL));
            }
        }
        catch (System.ComponentModel.Win32Exception) { return null; }
        catch (ArgumentException) { return null; }
        catch (InvalidOperationException) { return null; }
    }

    public async Task Verify()
    {
        if ((await Resolve("example.org").ConfigureAwait(false)).Length == 0)
            throw new IOException("加密 DNS 未能解析测试域名。请检查代理链和第二跳代理认证。");
    }

    public long ProbeTunnels { get { return Interlocked.Read(ref probeTunnels); } }

    public void ResetProbeCache()
    {
        Lazy<Task<Resolution>> discarded;
        cache.TryRemove("api.country.is", out discarded);
    }

    public async Task<string> StunAddress()
    {
        var addresses = await Resolve("stun.cloudflare.com").ConfigureAwait(false);
        var ipv4 = addresses.FirstOrDefault(address => address.AddressFamily == AddressFamily.InterNetwork);
        return ipv4 == null ? null : ipv4.ToString();
    }

    private static async Task<string> ReadAddress(Stream stream, byte kind)
    {
        if (kind == 3)
        {
            var size = (await Read(stream, 1).ConfigureAwait(false))[0];
            return Encoding.ASCII.GetString(await Read(stream, size).ConfigureAwait(false));
        }
        if (kind != 1 && kind != 4) throw new IOException("SOCKS5 地址类型无效。");
        return new IPAddress(await Read(stream, kind == 1 ? 4 : 16).ConfigureAwait(false)).ToString();
    }

    private static async Task<byte[]> Read(Stream stream, int size)
    {
        var buffer = new byte[size];
        for (int offset = 0; offset < size;)
        {
            var count = await Bounded(stream.ReadAsync(buffer, offset, size - offset)).ConfigureAwait(false);
            if (count == 0) throw new EndOfStreamException();
            offset += count;
        }
        return buffer;
    }

    private static Task Reply(Stream stream, byte status) { return Write(stream, new byte[] { 5, status, 0, 1, 0, 0, 0, 0, 0, 0 }); }
    private static Task Write(Stream stream, byte[] bytes) { return Bounded(stream.WriteAsync(bytes, 0, bytes.Length)); }

    private static async Task Bounded(Task task)
    {
        using (var stop = new CancellationTokenSource())
        {
            if (await Task.WhenAny(task, Task.Delay(12000, stop.Token)).ConfigureAwait(false) != task) throw new IOException("代理握手超时。");
            stop.Cancel();
            await task.ConfigureAwait(false);
        }
    }

    private static async Task<T> Bounded<T>(Task<T> task) { await Bounded((Task)task).ConfigureAwait(false); return await task.ConfigureAwait(false); }

    public void Dispose()
    {
        disposed = true;
        listener.Stop();
        foreach (var client in clients.Keys) client.Close();
    }

    public sealed class DnsAnswer { public int Status { get; set; } public Record[] Answer { get; set; } }
    public sealed class Record { public int type { get; set; } public int TTL { get; set; } public string data { get; set; } }

    private sealed class Resolution
    {
        public readonly IPAddress[] Addresses;
        public readonly int Ttl;
        public readonly DateTime Expires;

        public Resolution(IPAddress[] addresses, int ttl)
        {
            Addresses = addresses;
            Ttl = Math.Max(1, Math.Min(ttl, 120));
            Expires = DateTime.UtcNow.AddSeconds(Ttl);
        }
    }
}
