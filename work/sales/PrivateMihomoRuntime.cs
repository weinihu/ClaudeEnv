using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;

internal sealed class PrivateMihomoRuntime : IDisposable
{
    private const string Resource = "private-mihomo.zip";
    private const string FolderPrefix = "NetworkSettings-Claude-Private-";
    private const string ArchiveHash = "cd6738d4648cc1a5f48049a1343b697ab510889d648f045c5c780fc1ab443a79";
    private const string ExecutableHash = "5a0231811a80b27477ebdee15684b41946d01afbd2114534e9a4b256125ca147";
    private readonly string folder;
    private readonly string secret = Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N");
    private readonly int controllerPort;
    private FileStream lease;
    private ManagedProcessJob job;

    internal static bool Available { get { return Assembly.GetExecutingAssembly().GetManifestResourceInfo(Resource) != null; } }
    internal int Port { get; private set; }
    internal bool IsRunning { get { return job != null && !job.Process.HasExited; } }
    internal Process Core { get { return job.Process; } }

    private PrivateMihomoRuntime(string folder, int port, int controllerPort)
    {
        this.folder = folder;
        Port = port;
        this.controllerPort = controllerPort;
    }

    internal static PrivateMihomoRuntime Start(ExitEndpoint endpoint, RoutingPolicy policy)
    {
        return Start(endpoint, policy, ManagedProcessJob.Start, 5000);
    }

    internal static PrivateMihomoRuntime Start(ExitEndpoint endpoint, RoutingPolicy policy,
        Func<ProcessStartInfo, ManagedProcessJob> launch, int timeoutMs)
    {
        var stopwatch = new Stopwatch();
        var proxy = ReservePort();
        TcpListener controller = null;
        PrivateMihomoRuntime runtime = null;
        try
        {
            controller = ReservePort();
            runtime = new PrivateMihomoRuntime(CreatePrivateDirectory(), PortOf(proxy), PortOf(controller));
            runtime.lease = new FileStream(Path.Combine(runtime.folder, ".owner"), FileMode.CreateNew,
                FileAccess.ReadWrite, FileShare.None);
            var executable = Path.Combine(runtime.folder, "mihomo.exe");
            ExtractVerifiedCore(executable);
            var config = Path.Combine(runtime.folder, "private-config.yaml");
            var baseline = "mixed-port: " + runtime.Port.ToString(CultureInfo.InvariantCulture) + "\n" +
                "bind-address: 127.0.0.1\nallow-lan: false\nipv6: false\nlog-level: silent\n" +
                "external-controller: 127.0.0.1:" + runtime.controllerPort.ToString(CultureInfo.InvariantCulture) + "\n" +
                "secret: '" + runtime.secret + "'\n" +
                "profile: {store-selected: false, store-fake-ip: false}\n" +
                "dns:\n  enable: true\n  nameserver: ['https://8.8.8.8/dns-query#" + CommercialRouting.Group + "']\n" +
                "rules: [\"MATCH," + CommercialRouting.Group + "\"]\n";
            File.WriteAllText(config, CommercialRouting.Compose(baseline, endpoint, policy, strictGroup: true), new UTF8Encoding(false));
            var start = new ProcessStartInfo(executable, "-d \"" + runtime.folder + "\" -f \"" + config + "\"")
            { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = runtime.folder };
            proxy.Stop();
            controller.Stop();
            stopwatch.Start();
            runtime.job = launch(start);
            while (stopwatch.ElapsedMilliseconds < timeoutMs)
            {
                if (!runtime.IsRunning) throw new IOException("专用代理提前退出。");
                if (OwnsBothListeners(runtime.job.Process.Id, runtime.Port, runtime.controllerPort))
                {
                    var version = runtime.Send("GET", "/version", null);
                    if (version.IndexOf("v1.19.34", StringComparison.Ordinal) < 0)
                        throw new IOException("专用代理版本校验失败。");
                    File.Delete(config);
                    return runtime;
                }
                Thread.Sleep(50);
            }
            throw new IOException("专用代理启动超时，未取得本机监听端口。");
        }
        catch (Win32Exception error)
        {
            if (runtime != null) runtime.Dispose();
            throw new IOException("Windows 无法启动专用代理。错误代码 " + error.NativeErrorCode + "。", error);
        }
        catch
        {
            if (runtime != null) runtime.Dispose();
            throw;
        }
        finally
        {
            proxy.Stop();
            if (controller != null) controller.Stop();
        }
    }

    internal string Send(string method, string path, string payload)
    {
        if (method != "GET" || payload != null || String.IsNullOrEmpty(path) || path[0] != '/' || path.StartsWith("//"))
            throw new ArgumentException("Private controller operations are read-only.");
        if (!IsRunning || !OwnsBothListeners(job.Process.Id, Port, controllerPort))
            throw new IOException("专用代理已停止或本机端口不可用。");
        var request = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + controllerPort + path);
        request.Proxy = null;
        request.AllowAutoRedirect = false;
        request.Timeout = request.ReadWriteTimeout = 4000;
        request.Headers[HttpRequestHeader.Authorization] = "Bearer " + secret;
        try
        {
            using (var response = (HttpWebResponse)request.GetResponse())
            using (var reader = new StreamReader(response.GetResponseStream()))
                return reader.ReadToEnd();
        }
        catch (WebException error)
        {
            using (var response = error.Response as HttpWebResponse)
            {
                if (response != null)
                    throw new IOException("Clash 本地接口返回 HTTP " + (int)response.StatusCode + "。");
            }
            throw new IOException("专用代理的本机控制接口未响应。");
        }
    }

    private static string CreatePrivateDirectory()
    {
        var folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            FolderPrefix + Guid.NewGuid().ToString("N"));
        var access = new DirectorySecurity();
        access.SetAccessRuleProtection(true, false);
        using (var identity = WindowsIdentity.GetCurrent())
            access.AddAccessRule(new FileSystemAccessRule(identity.User, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        Directory.CreateDirectory(folder, access);
        return folder;
    }

    private static void ExtractVerifiedCore(string executable)
    {
        using (var resource = Assembly.GetExecutingAssembly().GetManifestResourceStream(Resource))
        using (var zipBytes = new MemoryStream())
        using (var sha = SHA256.Create())
        {
            if (resource == null) throw new IOException("预览版缺少专用代理组件。");
            resource.CopyTo(zipBytes);
            zipBytes.Position = 0;
            if (!MatchesHash(sha.ComputeHash(zipBytes), ArchiveHash)) throw new IOException("专用代理安装包校验失败。");
            zipBytes.Position = 0;
            using (var archive = new ZipArchive(zipBytes, ZipArchiveMode.Read))
            {
                var entry = archive.GetEntry("mihomo-windows-amd64-compatible.exe");
                if (entry == null) throw new IOException("专用代理安装包内容无效。");
                using (var input = entry.Open())
                using (var output = new FileStream(executable, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
                {
                    input.CopyTo(output);
                    output.Position = 0;
                    if (!MatchesHash(sha.ComputeHash(output), ExecutableHash)) throw new IOException("专用代理程序校验失败。");
                }
            }
        }
    }

    private static bool MatchesHash(byte[] hash, string expected)
    {
        return String.Equals(BitConverter.ToString(hash).Replace("-", ""), expected, StringComparison.OrdinalIgnoreCase);
    }

    private static TcpListener ReservePort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0) { ExclusiveAddressUse = true };
        listener.Start();
        return listener;
    }

    private static int PortOf(TcpListener listener) { return ((IPEndPoint)listener.LocalEndpoint).Port; }

    private static bool OwnsBothListeners(int pid, int mixed, int controller)
    {
        const int insufficientBuffer = 122, ipv4 = 2, ownerPidListener = 3, rowSize = 24;
        var size = 0;
        if (GetExtendedTcpTable(IntPtr.Zero, ref size, false, ipv4, ownerPidListener, 0) != insufficientBuffer) return false;
        var table = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedTcpTable(table, ref size, false, ipv4, ownerPidListener, 0) != 0) return false;
            var count = Marshal.ReadInt32(table);
            var foundMixed = false;
            var foundController = false;
            for (var index = 0; index < count; index++)
            {
                var row = 4 + index * rowSize;
                if (Marshal.ReadInt32(table, row + 20) != pid) continue;
                var port = (ushort)IPAddress.NetworkToHostOrder((short)Marshal.ReadInt32(table, row + 8));
                if (port != mixed && port != controller) continue;
                if (Marshal.ReadInt32(table, row + 4) != BitConverter.ToInt32(IPAddress.Loopback.GetAddressBytes(), 0)) return false;
                foundMixed |= port == mixed;
                foundController |= port == controller;
            }
            return foundMixed && foundController;
        }
        finally { Marshal.FreeHGlobal(table); }
    }

    [DllImport("iphlpapi.dll")]
    private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool sort, int addressFamily, int tableClass, uint reserved);

    public void Dispose()
    {
        if (job != null)
        {
            var process = job.Process;
            try
            {
                if (!process.HasExited) { process.Kill(); process.WaitForExit(1500); }
            }
            catch (InvalidOperationException) { }
            catch (Win32Exception) { }
            finally { job.Dispose(); job = null; }
        }
        if (lease != null) { lease.Dispose(); lease = null; }
        TryDeleteDirectory(folder);
    }

    internal static void CleanupStaleDirectories()
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        try
        {
            foreach (var path in Directory.EnumerateDirectories(local, FolderPrefix + "*"))
            {
                var name = Path.GetFileName(path);
                Guid id;
                if (!name.StartsWith(FolderPrefix, StringComparison.Ordinal) ||
                    !Guid.TryParseExact(name.Substring(FolderPrefix.Length), "N", out id)) continue;
                var directory = new DirectoryInfo(path);
                if ((directory.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                try
                {
                    using (new FileStream(Path.Combine(path, ".owner"), FileMode.Open,
                        FileAccess.ReadWrite, FileShare.None))
                    {
                        if (!TryDeleteFiles(path)) continue;
                    }
                    File.Delete(Path.Combine(path, ".owner"));
                    Directory.Delete(path);
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private static void TryDeleteDirectory(string path)
    {
        try
        {
            if (!Directory.Exists(path) || (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) return;
            if (!TryDeleteFiles(path)) return;
            File.Delete(Path.Combine(path, ".owner"));
            Directory.Delete(path);
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private static bool TryDeleteFiles(string path)
    {
        var cleaned = true;
        foreach (var name in new[] { "private-config.yaml", "config.yaml", "cache.db", "mihomo.exe" })
        {
            try { File.Delete(Path.Combine(path, name)); }
            catch (IOException) { cleaned = false; }
            catch (UnauthorizedAccessException) { cleaned = false; }
        }
        return cleaned;
    }
}
