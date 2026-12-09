using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;

internal static class AppContainerProof
{
    private const int ProcThreadAttributeSecurityCapabilities = 0x00020009;
    private const uint ExtendedStartupInfoPresent = 0x00080000;
    private const uint CreateUnicodeEnvironment = 0x00000400;
    private const int TokenAppContainerSid = 31;

    private static int Main(string[] args)
    {
        try
        {
            if (args.Length > 0 && args[0] == "--inside")
            {
                RunInside(args);
                return 0;
            }

            if (args.Length > 0 && args[0] == "--child")
            {
                WriteIdentityReport(args[1], "child");
                return 0;
            }

            return RunHost(args);
        }
        catch (Exception exception)
        {
            Console.Error.WriteLine(exception.GetType().Name + ": " + exception.Message);
            return 2;
        }
    }

    private static int RunHost(string[] args)
    {
        if (args.Length < 2 || args[0] != "--run")
        {
            Console.WriteLine("Usage: AppContainerProof.exe --run <project-root> [claude.exe]");
            return 2;
        }

        var customerProject = Path.GetFullPath(args[1]);
        var sourceClaudePath = args.Length > 2 ? Path.GetFullPath(args[2]) : "";
        var profileName = "ClaudeEnvProof-" + Guid.NewGuid().ToString("N");
        var testRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonDocuments), profileName);
        var executablePath = Path.Combine(testRoot, "AppContainerProof.exe");
        var projectRoot = Path.Combine(testRoot, "project");
        var claudePath = String.IsNullOrWhiteSpace(sourceClaudePath)
            ? "" : Path.Combine(testRoot, "ClaudeCode.exe");
        IntPtr appContainerSid = IntPtr.Zero;
        var tcpListener = new TcpListener(IPAddress.Loopback, 0);
        var udpListener = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);

        try
        {
            CreateAppContainerProfile(profileName, out appContainerSid);
            Directory.CreateDirectory(testRoot);
            GrantTestFolderAccess(testRoot, appContainerSid);
            File.Copy(Assembly.GetExecutingAssembly().Location, executablePath, true);
            Directory.CreateDirectory(projectRoot);
            File.WriteAllText(Path.Combine(projectRoot, ".gitignore"), "proof\n", Encoding.UTF8);
            if (!String.IsNullOrWhiteSpace(sourceClaudePath))
            {
                File.Copy(sourceClaudePath, claudePath, true);
                if (!String.Equals(FileHash(sourceClaudePath), FileHash(claudePath), StringComparison.OrdinalIgnoreCase))
                    throw new IOException("The temporary Claude Code copy does not match the installed executable.");
            }

            tcpListener.Start();
            var tcpPort = ((IPEndPoint)tcpListener.LocalEndpoint).Port;
            udpListener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            var udpPort = ((IPEndPoint)udpListener.LocalEndPoint).Port;

            var sidText = GetSidString(appContainerSid);
            Console.WriteLine("Profile SID: " + sidText);
            Console.WriteLine("Test directory: " + testRoot);
            Console.WriteLine("Starting restricted process...");

            var arguments = "--inside " + Quote(testRoot) + " " + Quote(customerProject) + " " +
                Quote(projectRoot) + " " + Quote(claudePath) + " " + tcpPort + " " + udpPort;
            var exitCode = StartInAppContainer(executablePath, arguments, testRoot, appContainerSid, 30000);

            PrintReport(Path.Combine(testRoot, "parent.txt"));
            PrintReport(Path.Combine(testRoot, "child.txt"));
            Console.WriteLine("Restricted process exit code: " + exitCode);
            return 0;
        }
        finally
        {
            tcpListener.Stop();
            udpListener.Close();
            try
            {
                if (appContainerSid != IntPtr.Zero)
                {
                    LocalFree(appContainerSid);
                    var deleteResult = DeleteAppContainerProfile(profileName);
                    if (deleteResult < 0) Marshal.ThrowExceptionForHR(deleteResult);
                }
            }
            finally
            {
                if (Directory.Exists(testRoot)) Directory.Delete(testRoot, true);
                if (Directory.Exists(testRoot)) throw new IOException("The temporary AppContainer test directory remains after cleanup.");
            }
        }
    }

    private static void RunInside(string[] args)
    {
        var testRoot = args[1];
        var customerProject = args[2];
        var projectRoot = args[3];
        var claudePath = args[4];
        var tcpPort = Int32.Parse(args[5]);
        var udpPort = Int32.Parse(args[6]);
        var lines = new List<string>();

        lines.Add("AppContainer SID=" + GetCurrentAppContainerSid());
        lines.Add("Customer project file access=" + TryRead(Path.Combine(customerProject, ".gitignore")));
        lines.Add("Granted project read/write=" + TryProjectReadWrite(projectRoot));
        lines.Add("Claude profile directory access=" + TryListDirectory(Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".claude")));
        lines.Add("Loopback TCP relay=" + TryTcpConnect("127.0.0.1", tcpPort));
        lines.Add("Loopback UDP relay=" + TryUdpSend(udpPort));
        lines.Add("Direct IPv4 TCP=" + TryTcpConnect("1.1.1.1", 443));
        lines.Add("Direct IPv6 TCP=" + TryTcpConnect("2606:4700:4700::1111", 443));
        lines.Add("Direct UDP DNS=" + TryUdpDnsQuery("1.1.1.1", "example.com"));
        lines.Add("System DNS lookup=" + TryDnsLookup("example.com"));
        lines.Add("Claude Code version=" + TryClaudeVersion(claudePath));

        File.WriteAllLines(Path.Combine(testRoot, "parent.txt"), lines.ToArray(), Encoding.UTF8);

        var self = Assembly.GetExecutingAssembly().Location;
        var start = new ProcessStartInfo(self, "--child " + Quote(testRoot));
        start.WorkingDirectory = testRoot;
        start.UseShellExecute = false;
        try
        {
            using (var child = Process.Start(start))
            {
                if (child == null || !child.WaitForExit(12000))
                {
                    if (child != null) child.Kill();
                    File.WriteAllText(Path.Combine(testRoot, "child-start.txt"), "child timed out");
                }
                else
                {
                    File.WriteAllText(Path.Combine(testRoot, "child-start.txt"), "child exit=" + child.ExitCode);
                }
            }
        }
        catch (Exception exception)
        {
            File.WriteAllText(Path.Combine(testRoot, "child-start.txt"),
                "child launch=" + exception.GetType().Name + ": " + exception.Message);
        }
    }

    private static void WriteIdentityReport(string testRoot, string name)
    {
        var lines = new[] { "AppContainer SID=" + GetCurrentAppContainerSid() };
        File.WriteAllLines(Path.Combine(testRoot, name + ".txt"), lines, Encoding.UTF8);
    }

    private static string TryRead(string path)
    {
        try { File.ReadAllText(path); return "readable"; }
        catch (Exception exception) { return exception.GetType().Name; }
    }

    private static string TryListDirectory(string path)
    {
        try { Directory.GetFileSystemEntries(path); return "listable"; }
        catch (Exception exception) { return exception.GetType().Name; }
    }

    private static string TryProjectReadWrite(string path)
    {
        try
        {
            var marker = Path.Combine(path, ".appcontainer-proof");
            var original = File.ReadAllText(Path.Combine(path, ".gitignore"));
            File.WriteAllText(marker, original, Encoding.UTF8);
            File.Delete(marker);
            return "passed";
        }
        catch (Exception exception) { return exception.GetType().Name; }
    }

    private static string FileHash(string path)
    {
        using (var input = File.OpenRead(path))
        using (var sha = System.Security.Cryptography.SHA256.Create())
            return BitConverter.ToString(sha.ComputeHash(input)).Replace("-", "");
    }

    private static string TryTcpConnect(string host, int port)
    {
        var family = host.IndexOf(':') >= 0 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork;
        using (var client = new TcpClient(family))
        {
            IAsyncResult result = null;
            try
            {
                result = client.BeginConnect(host, port, null, null);
                if (!result.AsyncWaitHandle.WaitOne(2500)) return "timeout";
                client.EndConnect(result);
                return "connected";
            }
            catch (Exception exception) { return exception.GetType().Name; }
            finally { if (result != null) result.AsyncWaitHandle.Close(); }
        }
    }

    private static string TryUdpSend(int port)
    {
        try
        {
            using (var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                return "sent-" + socket.SendTo(new byte[] { 0x01 }, new IPEndPoint(IPAddress.Loopback, port));
        }
        catch (Exception exception) { return exception.GetType().Name; }
    }

    private static string TryDnsLookup(string host)
    {
        try { return "resolved-" + Dns.GetHostAddresses(host).Length; }
        catch (Exception exception) { return exception.GetType().Name; }
    }

    private static string TryUdpDnsQuery(string resolver, string host)
    {
        var labels = host.Split('.');
        var query = new List<byte> { 0x5A, 0x31, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
        foreach (var label in labels)
        {
            var bytes = Encoding.ASCII.GetBytes(label);
            query.Add((byte)bytes.Length);
            query.AddRange(bytes);
        }
        query.AddRange(new byte[] { 0x00, 0x00, 0x01, 0x00, 0x01 });
        try
        {
            using (var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
            {
                socket.ReceiveTimeout = 1500;
                socket.SendTimeout = 1500;
                socket.Connect(IPAddress.Parse(resolver), 53);
                socket.Send(query.ToArray());
                var response = new byte[512];
                var count = socket.Receive(response);
                return count >= 12 && response[0] == 0x5A && response[1] == 0x31
                    ? "received-response" : "received-unexpected-response";
            }
        }
        catch (Exception exception) { return exception.GetType().Name; }
    }

    private static string TryClaudeVersion(string claudePath)
    {
        if (String.IsNullOrWhiteSpace(claudePath)) return "Claude CLI not found on host";
        try
        {
            var start = new ProcessStartInfo(claudePath, "--version");
            start.UseShellExecute = false;
            start.RedirectStandardOutput = true;
            start.RedirectStandardError = true;
            start.CreateNoWindow = true;
            using (var process = Process.Start(start))
            {
                if (process == null) return "process creation failed";
                if (!process.WaitForExit(10000)) { process.Kill(); return "timeout"; }
                var output = (process.StandardOutput.ReadToEnd() + " " + process.StandardError.ReadToEnd()).Trim();
                return "exit-" + process.ExitCode + " " + (output.Length > 160 ? output.Substring(0, 160) : output);
            }
        }
        catch (Exception exception) { return exception.GetType().Name + ": " + exception.Message; }
    }

    private static int StartInAppContainer(string executablePath, string arguments, string workingDirectory,
        IntPtr appContainerSid, int timeoutMilliseconds)
    {
        IntPtr attributeList = IntPtr.Zero;
        IntPtr attributeValue = IntPtr.Zero;
        IntPtr commandLine = IntPtr.Zero;
        var startup = new StartupInfoEx();
        startup.StartupInfo.Cb = Marshal.SizeOf(typeof(StartupInfoEx));
        var process = new ProcessInformation();
        try
        {
            var attributeSize = IntPtr.Zero;
            InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref attributeSize);
            attributeList = Marshal.AllocHGlobal(attributeSize);
            if (!InitializeProcThreadAttributeList(attributeList, 1, 0, ref attributeSize))
                throw new InvalidOperationException("InitializeProcThreadAttributeList failed. Error " + Marshal.GetLastWin32Error());

            var capabilities = new SecurityCapabilities();
            capabilities.AppContainerSid = appContainerSid;
            attributeValue = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(SecurityCapabilities)));
            Marshal.StructureToPtr(capabilities, attributeValue, false);
            if (!UpdateProcThreadAttribute(attributeList, 0, (IntPtr)ProcThreadAttributeSecurityCapabilities,
                attributeValue, (IntPtr)Marshal.SizeOf(typeof(SecurityCapabilities)), IntPtr.Zero, IntPtr.Zero))
                throw new InvalidOperationException("UpdateProcThreadAttribute failed. Error " + Marshal.GetLastWin32Error());

            startup.AttributeList = attributeList;
            commandLine = Marshal.StringToHGlobalUni(Quote(executablePath) + " " + arguments);
            var created = CreateProcessW(executablePath, commandLine, IntPtr.Zero, IntPtr.Zero, false,
                ExtendedStartupInfoPresent | CreateUnicodeEnvironment, IntPtr.Zero, workingDirectory,
                ref startup, out process);
            if (!created) throw new InvalidOperationException("CreateProcessW failed. Error " + Marshal.GetLastWin32Error());

            var wait = WaitForSingleObject(process.Process, (uint)timeoutMilliseconds);
            if (wait == 0x00000102)
            {
                TerminateProcess(process.Process, 124);
                WaitForSingleObject(process.Process, 5000);
                return 124;
            }
            uint exitCode;
            if (!GetExitCodeProcess(process.Process, out exitCode)) return 125;
            return unchecked((int)exitCode);
        }
        finally
        {
            if (process.Thread != IntPtr.Zero) CloseHandle(process.Thread);
            if (process.Process != IntPtr.Zero) CloseHandle(process.Process);
            if (attributeList != IntPtr.Zero)
            {
                DeleteProcThreadAttributeList(attributeList);
                Marshal.FreeHGlobal(attributeList);
            }
            if (attributeValue != IntPtr.Zero) Marshal.FreeHGlobal(attributeValue);
            if (commandLine != IntPtr.Zero) Marshal.FreeHGlobal(commandLine);
        }
    }

    private static void CreateAppContainerProfile(string name, out IntPtr sid)
    {
        var result = CreateAppContainerProfile(name, "Temporary ClaudeEnv proof", "Temporary test profile", IntPtr.Zero, 0, out sid);
        if (result < 0) Marshal.ThrowExceptionForHR(result);
    }

    private static void GrantTestFolderAccess(string path, IntPtr sid)
    {
        var identity = new SecurityIdentifier(GetSidString(sid));
        var security = Directory.GetAccessControl(path);
        security.AddAccessRule(new FileSystemAccessRule(identity,
            FileSystemRights.Modify | FileSystemRights.ReadAndExecute,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None, AccessControlType.Allow));
        Directory.SetAccessControl(path, security);
    }

    private static string GetCurrentAppContainerSid()
    {
        IntPtr token;
        if (!OpenProcessToken(GetCurrentProcess(), 0x0008, out token))
            throw new InvalidOperationException("OpenProcessToken failed. Error " + Marshal.GetLastWin32Error());
        try
        {
            uint length;
            GetTokenInformation(token, TokenAppContainerSid, IntPtr.Zero, 0, out length);
            var buffer = Marshal.AllocHGlobal((int)length);
            try
            {
                if (!GetTokenInformation(token, TokenAppContainerSid, buffer, length, out length))
                    throw new InvalidOperationException("GetTokenInformation failed. Error " + Marshal.GetLastWin32Error());
                var info = (AppContainerInformation)Marshal.PtrToStructure(buffer, typeof(AppContainerInformation));
                return GetSidString(info.TokenAppContainer);
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        finally { CloseHandle(token); }
    }

    private static string GetSidString(IntPtr sid)
    {
        IntPtr text;
        if (!ConvertSidToStringSidW(sid, out text))
            throw new InvalidOperationException("ConvertSidToStringSidW failed. Error " + Marshal.GetLastWin32Error());
        try { return Marshal.PtrToStringUni(text); }
        finally { LocalFree(text); }
    }

    private static void PrintReport(string path)
    {
        if (!File.Exists(path))
        {
            Console.WriteLine(Path.GetFileName(path) + ": unavailable");
            var startPath = Path.Combine(Path.GetDirectoryName(path), "child-start.txt");
            if (File.Exists(startPath)) Console.WriteLine(File.ReadAllText(startPath));
            return;
        }
        Console.WriteLine(Path.GetFileName(path) + ":");
        foreach (var line in File.ReadAllLines(path)) Console.WriteLine("  " + line);
    }

    private static string Quote(string value)
    {
        var text = value ?? "";
        var result = new StringBuilder("\"");
        var slashCount = 0;
        foreach (var character in text)
        {
            if (character == '\\')
            {
                slashCount++;
                continue;
            }
            if (character == '"')
            {
                result.Append('\\', slashCount * 2 + 1);
                result.Append('"');
                slashCount = 0;
                continue;
            }
            result.Append('\\', slashCount);
            slashCount = 0;
            result.Append(character);
        }
        result.Append('\\', slashCount * 2);
        result.Append('"');
        return result.ToString();
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfo
    {
        public int Cb;
        public string Reserved;
        public string Desktop;
        public string Title;
        public int X;
        public int Y;
        public int XSize;
        public int YSize;
        public int XCountChars;
        public int YCountChars;
        public int FillAttribute;
        public int Flags;
        public short ShowWindow;
        public short Reserved2;
        public IntPtr Reserved2Pointer;
        public IntPtr StandardInput;
        public IntPtr StandardOutput;
        public IntPtr StandardError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfoEx
    {
        public StartupInfo StartupInfo;
        public IntPtr AttributeList;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        public IntPtr Process;
        public IntPtr Thread;
        public uint ProcessId;
        public uint ThreadId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityCapabilities
    {
        public IntPtr AppContainerSid;
        public IntPtr Capabilities;
        public uint CapabilityCount;
        public uint Reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct AppContainerInformation
    {
        public IntPtr TokenAppContainer;
    }

    [DllImport("userenv.dll", CharSet = CharSet.Unicode, PreserveSig = true)]
    private static extern int CreateAppContainerProfile(string appContainerName, string displayName, string description,
        IntPtr capabilities, uint capabilityCount, out IntPtr appContainerSid);

    [DllImport("userenv.dll", CharSet = CharSet.Unicode, PreserveSig = true)]
    private static extern int DeleteAppContainerProfile(string appContainerName);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool InitializeProcThreadAttributeList(IntPtr attributeList, int attributeCount,
        int flags, ref IntPtr size);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool UpdateProcThreadAttribute(IntPtr attributeList, uint flags, IntPtr attribute,
        IntPtr value, IntPtr size, IntPtr previousValue, IntPtr returnSize);

    [DllImport("kernel32.dll")]
    private static extern void DeleteProcThreadAttributeList(IntPtr attributeList);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcessW(string applicationName, IntPtr commandLine,
        IntPtr processAttributes, IntPtr threadAttributes, bool inheritHandles, uint creationFlags,
        IntPtr environment, string currentDirectory, ref StartupInfoEx startupInfo,
        out ProcessInformation processInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetExitCodeProcess(IntPtr process, out uint exitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateProcess(IntPtr process, uint exitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint desiredAccess, out IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(IntPtr token, int tokenInformationClass, IntPtr tokenInformation,
        uint tokenInformationLength, out uint returnLength);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ConvertSidToStringSidW(IntPtr sid, out IntPtr stringSid);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);
}
