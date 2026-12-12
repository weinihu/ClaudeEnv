using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.WebSockets;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

internal sealed class BrowserProbe
{
    public sealed class Result
    {
        public ProxyChain.ExitResult network { get; set; }
        public Ice rtc { get; set; }
        public string language { get; set; }
        public string zone { get; set; }
        public string intlLocale { get; set; }
        public string renderedFont { get; set; }
        public ProxyChain.ExitResult[] latencies { get; set; }
    }

    public sealed class Ice
    {
        public bool complete { get; set; }
        public int udp { get; set; }
        public int publicUdp { get; set; }
        public int total { get; set; }
    }

    internal static bool IsSafeForProtectedBrowser(Ice ice)
    {
        return ice != null && ice.complete && ice.publicUdp == 0;
    }

    public sealed class Target
    {
        public string type { get; set; }
        public string webSocketDebuggerUrl { get; set; }
    }

    public sealed class PlatformFonts
    {
        public PlatformFont[] fonts { get; set; }
    }

    public sealed class PlatformFont
    {
        public string familyName { get; set; }
        public int glyphCount { get; set; }
    }

    public static async Task<Result> Run(string edge, int port, string language, string font, bool restrictWebRtc, string stun,
        bool latencyOnly = false, bool fullLatency = false, string configuredProfile = null)
    {
        var temporary = configuredProfile == null;
        var profile = configuredProfile ?? Path.Combine(Path.GetTempPath(), "NetworkSettings-Probe-" + Guid.NewGuid().ToString("N"));
        try
        {
            if (temporary) BrowserSettings.Configure(profile, language, font, restrictWebRtc);
            var stalePort = Path.Combine(profile, "DevToolsActivePort");
            File.Delete(stalePort);
            var flags = "--headless=new --disable-gpu --remote-debugging-port=0 " +
                BrowserSettings.Arguments(profile, port, "about:blank", restrictWebRtc, language);
            using (var browser = Process.Start(new ProcessStartInfo(edge, flags) { UseShellExecute = false, CreateNoWindow = true }))
            using (var time = new CancellationTokenSource(TimeSpan.FromSeconds(32)))
            using (var socket = new ClientWebSocket())
            {
                try
                {
                    var targets = await ReadTargets(profile, time.Token).ConfigureAwait(false);
                    var page = targets.FirstOrDefault(target => target.type == "page");
                    Uri url;
                    if (page == null || !Uri.TryCreate(page.webSocketDebuggerUrl, UriKind.Absolute, out url) || !url.IsLoopback)
                        throw new IOException("隔离 Edge 没有提供检测页。");
                    await socket.ConnectAsync(url, time.Token).ConfigureAwait(false);
                    var json = new JavaScriptSerializer();
                    string script;
                    using (var reader = new StreamReader(Assembly.GetExecutingAssembly().GetManifestResourceStream("BrowserProbe.js")))
                        script = reader.ReadToEnd();
                    var response = await Invoke(socket, json, 1, "Runtime.evaluate", new {
                        expression = "const stun = " + json.Serialize(stun) + "; const latencyOnly = " +
                            json.Serialize(latencyOnly) + "; const fullLatency = " + json.Serialize(fullLatency) + ";\n" + script,
                        awaitPromise = true, returnByValue = true
                    }, time.Token).ConfigureAwait(false);
                    var value = Get(Get(response, "result") as IDictionary<string, object>, "value");
                    if (value == null || Get(response, "exceptionDetails") != null) throw new IOException("Edge 未返回检测结果。");
                    var result = json.ConvertToType<Result>(value);
                    if (fullLatency)
                    {
                        try { result.renderedFont = await DetectFont(socket, json, time.Token).ConfigureAwait(false); }
                        catch (IOException) { }
                        catch (OperationCanceledException) { }
                        catch (WebSocketException) { }
                    }
                    return result;
                }
                finally
                {
                    if (socket.State == WebSocketState.Open)
                    {
                        using (var close = new CancellationTokenSource(1200))
                        {
                            try { Send(socket, "{\"id\":2,\"method\":\"Browser.close\"}", close.Token).GetAwaiter().GetResult(); }
                            catch (WebSocketException) { }
                            catch (OperationCanceledException) { }
                        }
                    }
                    if (browser != null && !browser.HasExited && !browser.WaitForExit(1500))
                    {
                        try { browser.Kill(); browser.WaitForExit(1800); }
                        catch (InvalidOperationException) { }
                    }
                }
            }
        }
        finally
        {
            try { if (temporary && Directory.Exists(profile)) Directory.Delete(profile, true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    private static async Task<string> DetectFont(ClientWebSocket socket, JavaScriptSerializer json, CancellationToken token)
    {
        await Invoke(socket, json, 2, "Runtime.evaluate", new {
            expression = "const fontSample = document.createElement('span'); fontSample.id = 'network-font'; fontSample.textContent = 'Browser 123'; document.body.append(fontSample);"
        }, token).ConfigureAwait(false);
        await Invoke(socket, json, 3, "DOM.enable", null, token).ConfigureAwait(false);
        await Invoke(socket, json, 4, "CSS.enable", null, token).ConfigureAwait(false);
        var document = await Invoke(socket, json, 5, "DOM.getDocument", null, token).ConfigureAwait(false);
        var root = Get(document, "root") as IDictionary<string, object>;
        var node = await Invoke(socket, json, 6, "DOM.querySelector",
            new { nodeId = Get(root, "nodeId"), selector = "#network-font" }, token).ConfigureAwait(false);
        var used = await Invoke(socket, json, 7, "CSS.getPlatformFontsForNode", new { nodeId = Get(node, "nodeId") }, token).ConfigureAwait(false);
        var fonts = json.ConvertToType<PlatformFonts>(used).fonts;
        return (fonts ?? new PlatformFont[0]).OrderByDescending(font => font.glyphCount).Select(font => font.familyName).FirstOrDefault();
    }

    internal static async Task<IDictionary<string, object>> Invoke(ClientWebSocket socket, JavaScriptSerializer json, int id,
        string method, object parameters, CancellationToken token)
    {
        var command = new Dictionary<string, object> { { "id", id }, { "method", method } };
        if (parameters != null) command["params"] = parameters;
        await Send(socket, json.Serialize(command), token).ConfigureAwait(false);
        while (!token.IsCancellationRequested)
        {
            var message = json.DeserializeObject(await Receive(socket, token).ConfigureAwait(false)) as IDictionary<string, object>;
            if (!Object.Equals(Get(message, "id"), id)) continue;
            var result = Get(message, "result") as IDictionary<string, object>;
            if (result == null) throw new IOException("Edge 未能完成浏览器检查。");
            return result;
        }
        throw new IOException("Edge 检测超时。");
    }

    internal static async Task<Target[]> ReadTargets(string profile, CancellationToken token)
    {
        var path = Path.Combine(profile, "DevToolsActivePort");
        using (var client = new WebClient { Proxy = null, Encoding = Encoding.UTF8 })
        using (token.Register(client.CancelAsync))
        {
            while (!token.IsCancellationRequested)
            {
                if (File.Exists(path))
                {
                    int port;
                    if (Int32.TryParse(File.ReadLines(path).FirstOrDefault(), out port))
                    {
                        try
                        {
                            var data = await client.DownloadStringTaskAsync("http://127.0.0.1:" + port + "/json/list").ConfigureAwait(false);
                            var targets = new JavaScriptSerializer().Deserialize<Target[]>(data);
                            if (targets.Any(target => target.type == "page")) return targets;
                        }
                        catch (WebException) { }
                    }
                }
                await Task.Delay(180, token).ConfigureAwait(false);
            }
            throw new IOException("隔离 Edge 检测超时。");
        }
    }

    private static object Get(IDictionary<string, object> map, string name)
    {
        object value;
        return map != null && map.TryGetValue(name, out value) ? value : null;
    }

    private static Task Send(ClientWebSocket socket, string json, CancellationToken token)
    {
        return socket.SendAsync(new ArraySegment<byte>(Encoding.UTF8.GetBytes(json)), WebSocketMessageType.Text, true, token);
    }

    private static async Task<string> Receive(ClientWebSocket socket, CancellationToken token)
    {
        var buffer = new byte[4096];
        using (var message = new MemoryStream())
        {
            WebSocketReceiveResult part;
            do
            {
                part = await socket.ReceiveAsync(new ArraySegment<byte>(buffer), token).ConfigureAwait(false);
                if (part.MessageType != WebSocketMessageType.Text || message.Length + part.Count > 131072)
                    throw new IOException("隔离 Edge 返回了无效数据。");
                message.Write(buffer, 0, part.Count);
            } while (!part.EndOfMessage);
            return Encoding.UTF8.GetString(message.ToArray());
        }
    }
}
