using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

internal sealed class Mihomo
{
    private const string Global = "/proxies/GLOBAL";
    private const string Configs = "/configs";
    private static readonly Regex JapanLabel = new Regex(
        "日本|东京|東京|大阪|🇯🇵|\\bJapan\\b|(?<![A-Za-z0-9])JP(?![A-Za-z])", RegexOptions.IgnoreCase);
    private static readonly Regex VergePipe = new Regex(
        @"^verge-mihomo-[a-z-]+-(?<id>[0-9a-f]{64})$", RegexOptions.IgnoreCase);
    private readonly Func<string, string, string, string> send;
    private readonly JavaScriptSerializer json = new JavaScriptSerializer();

    internal Mihomo() : this(SendLocal) { }

    internal Mihomo(Func<string, string, string, string> send)
    {
        this.send = send;
    }

    internal Snapshot Read()
    {
        var config = json.DeserializeObject(send("GET", Configs, null)) as IDictionary<string, object>;
        var group = json.DeserializeObject(send("GET", Global, null)) as IDictionary<string, object>;
        var tun = Get(config, "tun") as IDictionary<string, object>;
        var nodes = Get(group, "all") as object[] ?? new object[0];
        return new Snapshot
        {
            Mode = Get(config, "mode") as string,
            Selected = Get(group, "now") as string,
            Tun = Equals(Get(tun, "enable"), true),
            Japans = nodes.OfType<string>().Where(IsJapan).Distinct(StringComparer.Ordinal).ToArray(),
        };
    }

    internal Snapshot Apply(string node)
    {
        var before = Read();
        if (!before.Japans.Contains(node, StringComparer.Ordinal) ||
            String.IsNullOrEmpty(before.Mode) || String.IsNullOrEmpty(before.Selected))
            throw new IOException("Clash 配置已变更。请刷新节点列表后重试。");

        bool changeNode = !String.Equals(before.Selected, node, StringComparison.Ordinal);
        bool changeMode = !String.Equals(before.Mode, "global", StringComparison.OrdinalIgnoreCase);
        bool nodeAttempted = false, modeAttempted = false;
        try
        {
            if (changeNode)
            {
                nodeAttempted = true;
                SetNode(node);
            }
            if (changeMode)
            {
                modeAttempted = true;
                SetMode("global");
            }
            var applied = Read();
            if (!String.Equals(applied.Mode, "global", StringComparison.OrdinalIgnoreCase) ||
                !String.Equals(applied.Selected, node, StringComparison.Ordinal))
                throw new IOException("Clash 返回的模式或节点与请求不符。");
            return applied;
        }
        catch (Exception error)
        {
            try
            {
                if (modeAttempted) SetMode(before.Mode);
                if (nodeAttempted) SetNode(before.Selected);
                var restored = Read();
                if (restored.Mode != before.Mode || restored.Selected != before.Selected)
                    throw new IOException("恢复结果不符。");
            }
            catch (Exception)
            {
                throw new IOException("切换失败，恢复状态未能确认。请在 Clash 中检查当前模式和节点。", error);
            }
            throw;
        }
    }

    internal static bool IsJapan(string name) { return JapanLabel.IsMatch(name); }

    private static object Get(IDictionary<string, object> source, string key)
    {
        object value;
        return source != null && source.TryGetValue(key, out value) ? value : null;
    }

    private void SetNode(string node)
    {
        send("PUT", Global, json.Serialize(new { name = node }));
    }

    private void SetMode(string mode)
    {
        send("PATCH", Configs, json.Serialize(new { mode = mode }));
    }

    private static string FindPipe()
    {
        const string prefix = @"\\.\pipe\";
        var live = Directory.GetFiles(prefix).Select(path => path.Substring(prefix.Length))
            .Where(name => VergePipe.IsMatch(name)).ToArray();
        if (live.Length == 1) return live[0];
        if (live.Length == 0) throw new IOException("未找到运行中的 Clash Verge Rev。");

        var config = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "io.github.clash-verge-rev.clash-verge-rev", "clash-verge.yaml");
        if (File.Exists(config))
        {
            var expected = File.ReadLines(config)
                .FirstOrDefault(line => line.StartsWith("external-controller-pipe:", StringComparison.Ordinal));
            if (expected != null)
            {
                var value = expected.Substring("external-controller-pipe:".Length).Trim().Trim('\'', '"');
                if (value.StartsWith(prefix, StringComparison.Ordinal))
                {
                    var name = value.Substring(prefix.Length);
                    if (live.Contains(name, StringComparer.OrdinalIgnoreCase)) return name;
                    var match = VergePipe.Match(name);
                    if (match.Success)
                    {
                        var matching = live.Where(item => item.EndsWith(match.Groups["id"].Value,
                            StringComparison.OrdinalIgnoreCase)).ToArray();
                        if (matching.Length == 1) return matching[0];
                    }
                }
            }
        }
        throw new IOException("检测到多个 Clash Verge Rev 实例。仅保留需要控制的实例后刷新。");
    }

    internal static string SendLocal(string method, string path, string body)
    {
        using (var pipe = new NamedPipeClientStream(".", FindPipe(), PipeDirection.InOut, PipeOptions.Asynchronous))
        {
            pipe.Connect(1800);
            var request = method + " " + path + " HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n";
            if (body != null)
                request += "Content-Type: application/json\r\nContent-Length: " + Encoding.UTF8.GetByteCount(body) + "\r\n";
            var bytes = Encoding.UTF8.GetBytes(request + "\r\n" + body);
            Await(pipe.WriteAsync(bytes, 0, bytes.Length));
            using (var reader = new StreamReader(pipe, Encoding.UTF8))
            {
                var read = reader.ReadToEndAsync();
                Await(read);
                return ResponseBody(read.GetAwaiter().GetResult());
            }
        }
    }

    private static void Await(Task task)
    {
        if (Task.WhenAny(task, Task.Delay(4000)).GetAwaiter().GetResult() != task)
            throw new IOException("Clash 本地接口响应超时。");
        task.GetAwaiter().GetResult();
    }

    internal static string ResponseBody(string response)
    {
        var split = response.IndexOf("\r\n\r\n", StringComparison.Ordinal);
        var status = Regex.Match(response, @"\AHTTP/1\.[01] (?<code>[0-9]{3})\b");
        if (split < 0 || !status.Success) throw new IOException("Clash 本地接口返回了无法识别的响应。");
        var code = status.Groups["code"].Value;
        if (code[0] != '2') throw new IOException("Clash 本地接口返回 HTTP " + code + "。");
        return response.Substring(split + 4);
    }

    internal sealed class Snapshot
    {
        public string Mode;
        public string Selected;
        public string[] Japans;
        public bool Tun;
    }
}
