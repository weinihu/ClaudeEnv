using System;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

internal sealed class AdminRuntime : IDisposable
{
    private const string NodeHash = "B3094D0B49F9AD602262A9921551737BB97637C05DD357A06AE98188D7290AA3";
    internal static readonly string DataFolder = Path.Combine(Environment.GetFolderPath(
        Environment.SpecialFolder.LocalApplicationData), "NetworkSettings-LicenseServer");
    private readonly Process child;
    private readonly JavaScriptSerializer json = new JavaScriptSerializer { MaxJsonLength = Int32.MaxValue };

    internal AdminRuntime(string database, string runtimeFolder)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(database));
        Directory.CreateDirectory(runtimeFolder);
        var executable = Path.Combine(runtimeFolder, "node.exe");
        if (!ValidNode(executable))
        {
            var temporary = Path.Combine(runtimeFolder, Guid.NewGuid().ToString("N") + ".tmp");
            try
            {
                using (var asset = Resource("node.exe.gz"))
                using (var gzip = new GZipStream(asset, CompressionMode.Decompress))
                using (var target = File.Create(temporary)) gzip.CopyTo(target);
                if (!ValidNode(temporary)) throw new IOException("内置 Node.js 校验失败。");
                if (File.Exists(executable)) File.Replace(temporary, executable, null);
                else File.Move(temporary, executable);
            }
            finally { if (File.Exists(temporary)) File.Delete(temporary); }
        }
        foreach (var name in new[] { "admin-worker.mjs", "license.mjs", "policy.json", "node-license.txt" })
        {
            using (var asset = Resource(name))
            using (var target = File.Create(Path.Combine(runtimeFolder, name))) asset.CopyTo(target);
        }
        var start = new ProcessStartInfo(executable)
        {
            Arguments = "\"admin-worker.mjs\" \"" + database + "\"",
            WorkingDirectory = runtimeFolder,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };
        start.EnvironmentVariables.Remove("NODE_OPTIONS");
        child = Process.Start(start);
        child.BeginErrorReadLine();
    }

    internal async Task<Reply> Send(object command)
    {
        if (child.HasExited) throw new IOException("管理进程已停止，请重新打开管理端。");
        var bytes = Encoding.UTF8.GetBytes(json.Serialize(command) + "\n");
        var input = child.StandardInput.BaseStream;
        await input.WriteAsync(bytes, 0, bytes.Length).ConfigureAwait(false);
        await input.FlushAsync().ConfigureAwait(false);
        var read = child.StandardOutput.ReadLineAsync();
        if (await Task.WhenAny(read, Task.Delay(12000)).ConfigureAwait(false) != read)
        {
            if (!child.HasExited) child.Kill();
            throw new IOException("管理进程响应超时，请重新打开管理端。");
        }
        var line = await read.ConfigureAwait(false);
        var reply = line == null ? null : json.Deserialize<Reply>(line);
        if (reply == null) throw new IOException("无法打开授权数据库，请检查文件权限或改用其他数据库。");
        if (!reply.ok)
        {
            if (reply.code == "EADDRINUSE") throw new IOException("端口已占用，请更换端口后重试。");
            if (reply.code == "EACCES") throw new IOException("当前端口无法监听，请更换端口后重试。");
            if (reply.code == "DUPLICATE_CARD") throw new IOException("这张卡密已存在或已停用，请换一个新卡密。");
            if (reply.code == "CARD_FORMAT") throw new IOException("请输入 16 位卡密或旧版 NS- 卡密。");
            if (Environment.GetEnvironmentVariable("CLAUDEENV_ADMIN_DIAGNOSTICS") == "1" &&
                !String.IsNullOrWhiteSpace(reply.message))
                throw new IOException("操作失败，请检查数据库状态后重试。工作进程诊断：" + reply.message);
            throw new IOException("操作失败，请检查数据库状态后重试。");
        }
        return reply;
    }

    public void Dispose()
    {
        try
        {
            child.StandardInput.Close();
            if (!child.WaitForExit(2500))
            {
                child.Kill();
                child.WaitForExit();
            }
        }
        finally { child.Dispose(); }
    }

    private static bool ValidNode(string path)
    {
        if (!File.Exists(path)) return false;
        using (var input = File.OpenRead(path))
        using (var sha = SHA256.Create())
            return BitConverter.ToString(sha.ComputeHash(input)).Replace("-", "") == NodeHash;
    }

    internal static Stream Resource(string name)
    {
        return Assembly.GetExecutingAssembly().GetManifestResourceStream(name);
    }

    internal sealed class Reply
    {
        public bool ok { get; set; }
        public string code { get; set; }
        public string message { get; set; }
        public string card { get; set; }
        public string id { get; set; }
        public int port { get; set; }
        public bool changed { get; set; }
        public Card[] cards { get; set; }
    }

    internal sealed class Card
    {
        public string id { get; set; }
        public string secret { get; set; }
        public string reference { get; set; }
        public string clientId { get; set; }
        public long? activated { get; set; }
        public ProxyRecord[] proxies { get; set; }
        public string Value { get; set; }
        public long created { get; set; }
        public int bound { get; set; }
        public long? revoked { get; set; }
    }

    internal sealed class ProxyRecord
    {
        public string endpoint { get; set; }
        public long seen { get; set; }
    }
}
