using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;

internal enum ProtectionAppContainerChildKind
{
    Adapter,
    Claude
}

internal sealed class ProtectionAppContainerChildRequest
{
    private readonly IntPtr[] inheritedHandles;

    private ProtectionAppContainerChildRequest(ProtectionAppContainerChildKind kind, string executablePath,
        string workingDirectory, string appContainerSid, IntPtr jobHandle, IntPtr[] inheritedHandles,
        string arguments)
    {
        Kind = kind;
        ExecutablePath = executablePath;
        WorkingDirectory = workingDirectory;
        AppContainerSid = appContainerSid;
        JobHandle = jobHandle;
        Arguments = arguments ?? String.Empty;
        this.inheritedHandles = (IntPtr[])inheritedHandles.Clone();
    }

    public ProtectionAppContainerChildKind Kind { get; private set; }
    public string ExecutablePath { get; private set; }
    public string WorkingDirectory { get; private set; }
    public string AppContainerSid { get; private set; }
    public IntPtr JobHandle { get; private set; }
    public string Arguments { get; private set; }
    public IntPtr[] InheritedHandles { get { return (IntPtr[])inheritedHandles.Clone(); } }

    internal static ProtectionAppContainerChildRequest Create(ProtectionAppContainerChildKind kind,
        string executablePath, string workingDirectory, string appContainerSid, IntPtr jobHandle,
        IntPtr[] inheritedHandles)
    {
        return Create(kind, executablePath, workingDirectory, appContainerSid, jobHandle,
            inheritedHandles, null);
    }

    internal static ProtectionAppContainerChildRequest Create(ProtectionAppContainerChildKind kind,
        string executablePath, string workingDirectory, string appContainerSid, IntPtr jobHandle,
        IntPtr[] inheritedHandles, string arguments)
    {
        if (kind != ProtectionAppContainerChildKind.Adapter && kind != ProtectionAppContainerChildKind.Claude)
            throw new ArgumentOutOfRangeException("kind");
        if (String.IsNullOrWhiteSpace(executablePath) || !Path.IsPathRooted(executablePath) ||
            executablePath.IndexOfAny(new[] { '\0', '"', '<', '>', '|', '*', '?' }) >= 0)
            throw new ArgumentException("The protected child executable path is invalid.", "executablePath");
        var expectedName = kind == ProtectionAppContainerChildKind.Adapter ? "ClaudeEnvAdapter.exe" : "claude.exe";
        if (!String.Equals(Path.GetFileName(executablePath), expectedName, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("The protected child executable has an unexpected name.", "executablePath");
        if (String.IsNullOrWhiteSpace(workingDirectory) || !Path.IsPathRooted(workingDirectory) ||
            workingDirectory.IndexOfAny(new[] { '\0', '"', '<', '>', '|', '*', '?' }) >= 0)
            throw new ArgumentException("The protected child working directory is invalid.", "workingDirectory");
        if (jobHandle == IntPtr.Zero || jobHandle == new IntPtr(-1))
            throw new ArgumentException("A retained kill-on-close Job Object handle is required.", "jobHandle");
        var expectedHandles = kind == ProtectionAppContainerChildKind.Adapter ? 2 : 0;
        if (inheritedHandles == null || inheritedHandles.Length != expectedHandles)
            throw new ArgumentException("The protected child inherited-handle list has an invalid shape.", "inheritedHandles");
        foreach (var handle in inheritedHandles)
            if (handle == IntPtr.Zero || handle == new IntPtr(-1))
                throw new ArgumentException("The protected child inherited-handle list contains an invalid handle.", "inheritedHandles");

        if (arguments != null && (arguments.Length > 32768 || arguments.IndexOf('\0') >= 0))
            throw new ArgumentException("The protected child command-line arguments are invalid.", "arguments");
        if (arguments != null)
            foreach (var character in arguments)
                if (Char.IsControl(character) && character != ' ' && character != '\t')
                    throw new ArgumentException("The protected child command-line arguments are invalid.", "arguments");

        SecurityIdentifier sid;
        try { sid = new SecurityIdentifier(appContainerSid); }
        catch (ArgumentException) { throw new ArgumentException("A canonical AppContainer SID is required.", "appContainerSid"); }
        if (!sid.Value.StartsWith("S-1-15-2-", StringComparison.Ordinal) ||
            !String.Equals(sid.Value, appContainerSid, StringComparison.Ordinal))
            throw new ArgumentException("A canonical AppContainer SID is required.", "appContainerSid");

        return new ProtectionAppContainerChildRequest(kind, Path.GetFullPath(executablePath),
            Path.GetFullPath(workingDirectory), sid.Value, jobHandle, inheritedHandles, arguments);
    }
}

internal interface IProtectionAppContainerChildLauncher
{
    IProtectionBrokerProcess Launch(ProtectionAppContainerChildRequest request);
}

internal sealed class ProtectionAppContainerNativeProcessInfo
{
    internal ProtectionAppContainerNativeProcessInfo(IntPtr processHandle, IntPtr threadHandle, int processId)
    {
        ProcessHandle = processHandle;
        ThreadHandle = threadHandle;
        ProcessId = processId;
    }

    internal IntPtr ProcessHandle { get; private set; }
    internal IntPtr ThreadHandle { get; private set; }
    internal int ProcessId { get; private set; }
}

internal sealed class ProtectionAppContainerNativeLaunchSpec
{
    internal ProtectionAppContainerNativeLaunchSpec(ProtectionAppContainerChildRequest request,
        ProtectionAppContainerAttributePlan plan, uint creationFlags, bool inheritHandles)
    {
        Request = request;
        AttributeList = plan.AttributeList;
        InheritedHandleCount = plan.InheritedHandleCount;
        CreationFlags = creationFlags;
        InheritHandles = inheritHandles;
        ClaudeInheritsHandles = request.Kind == ProtectionAppContainerChildKind.Claude && inheritHandles;
        CreateSuspended = plan.CreateSuspended;
        HasExtendedStartupInfo = true;
    }

    internal ProtectionAppContainerChildRequest Request { get; private set; }
    internal IntPtr AttributeList { get; private set; }
    internal int InheritedHandleCount { get; private set; }
    internal uint CreationFlags { get; private set; }
    internal bool InheritHandles { get; private set; }
    internal bool ClaudeInheritsHandles { get; private set; }
    internal bool CreateSuspended { get; private set; }
    internal bool HasExtendedStartupInfo { get; private set; }
}

internal interface IProtectionAppContainerProcessApi
{
    ProtectionAppContainerNativeProcessInfo CreateProcess(ProtectionAppContainerNativeLaunchSpec spec);
    void AssignProcessToJob(IntPtr job, IntPtr process);
    uint ResumeThread(IntPtr thread);
    bool GetExitCodeProcess(IntPtr process, out uint exitCode);
    void TerminateProcess(IntPtr process, uint exitCode);
    uint WaitForSingleObject(IntPtr process, uint milliseconds);
    void CloseHandle(IntPtr handle);
}

internal sealed class WindowsProtectionAppContainerChildLauncher : IProtectionAppContainerChildLauncher
{
    private const uint CreateSuspended = 0x00000004;
    private const uint CreateUnicodeEnvironment = 0x00000400;
    private const uint ExtendedStartupInfoPresent = 0x00080000;
    private readonly IProtectionAppContainerProcessApi api;

    internal WindowsProtectionAppContainerChildLauncher()
        : this(new WindowsProtectionAppContainerProcessApi()) { }

    internal WindowsProtectionAppContainerChildLauncher(IProtectionAppContainerProcessApi api)
    {
        if (api == null) throw new ArgumentNullException("api");
        this.api = api;
    }

    public IProtectionBrokerProcess Launch(ProtectionAppContainerChildRequest request)
    {
        if (request == null) throw new ArgumentNullException("request");
        using (var plan = ProtectionAppContainerAttributePlan.Create(request))
        {
            var inheritHandles = request.Kind == ProtectionAppContainerChildKind.Adapter;
            var flags = CreateSuspended | CreateUnicodeEnvironment | ExtendedStartupInfoPresent;
            var spec = new ProtectionAppContainerNativeLaunchSpec(request, plan, flags, inheritHandles);
            var native = api.CreateProcess(spec);
            if (native == null || native.ProcessHandle == IntPtr.Zero || native.ThreadHandle == IntPtr.Zero || native.ProcessId <= 0)
                throw new InvalidOperationException("The AppContainer child launcher returned invalid process handles.");

            var child = new ProtectionAppContainerChildProcess(api, native);
            try
            {
                api.AssignProcessToJob(request.JobHandle, native.ProcessHandle);
                return child;
            }
            catch
            {
                try { child.StopAndWait(); }
                catch { }
                throw;
            }
        }
    }
}

internal sealed class ProtectionAppContainerChildProcess : IProtectionBrokerProcess
{
    private const uint StillActive = 259;
    private const uint TerminationCode = 125;
    private const uint WaitTimeoutMilliseconds = 5000;
    private readonly object sync = new object();
    private readonly IProtectionAppContainerProcessApi api;
    private IntPtr process;
    private IntPtr thread;
    private int resumed;
    private bool stopInProgress;
    private bool stopped;

    internal ProtectionAppContainerChildProcess(IProtectionAppContainerProcessApi api,
        ProtectionAppContainerNativeProcessInfo native)
    {
        this.api = api;
        process = native.ProcessHandle;
        thread = native.ThreadHandle;
        ProcessId = native.ProcessId;
    }

    public int ProcessId { get; private set; }

    public bool HasExited
    {
        get
        {
            lock (sync)
            {
                if (stopped) return true;
                var current = process;
                if (current == IntPtr.Zero) return true;
                uint exitCode;
                return !api.GetExitCodeProcess(current, out exitCode) || exitCode != StillActive;
            }
        }
    }

    public void Resume()
    {
        lock (sync)
        {
            if (stopped) throw new ObjectDisposedException("ProtectionAppContainerChildProcess");
            if (Interlocked.CompareExchange(ref resumed, 1, 0) != 0)
                throw new InvalidOperationException("The AppContainer child process was already resumed.");
        }
        try
        {
            if (api.ResumeThread(thread) == UInt32.MaxValue)
                throw new InvalidOperationException("The AppContainer child process could not be resumed.");
        }
        catch
        {
            try { StopAndWait(); }
            catch { }
            throw;
        }
    }

    public void StopAndWait()
    {
        IntPtr current;
        lock (sync)
        {
            while (stopInProgress) Monitor.Wait(sync);
            if (stopped) return;
            stopInProgress = true;
            current = process;
        }
        try
        {
            if (current != IntPtr.Zero && !HasExited)
                api.TerminateProcess(current, TerminationCode);
            if (current != IntPtr.Zero && api.WaitForSingleObject(current, WaitTimeoutMilliseconds) != 0)
                throw new InvalidOperationException("The AppContainer child process did not exit before cleanup timed out.");

            CloseHandles();
            lock (sync) stopped = true;
        }
        finally
        {
            lock (sync)
            {
                stopInProgress = false;
                Monitor.PulseAll(sync);
            }
        }
    }

    public void Dispose() { StopAndWait(); }

    private void CloseHandles()
    {
        IntPtr currentThread;
        IntPtr currentProcess;
        lock (sync)
        {
            currentThread = thread;
            currentProcess = process;
            thread = IntPtr.Zero;
            process = IntPtr.Zero;
        }
        if (currentThread != IntPtr.Zero) api.CloseHandle(currentThread);
        if (currentProcess != IntPtr.Zero) api.CloseHandle(currentProcess);
    }
}

internal sealed class WindowsProtectionAppContainerProcessApi : IProtectionAppContainerProcessApi
{
    public ProtectionAppContainerNativeProcessInfo CreateProcess(ProtectionAppContainerNativeLaunchSpec spec)
    {
        if (spec == null) throw new ArgumentNullException("spec");
        var commandLine = new StringBuilder("\"" + spec.Request.ExecutablePath + "\"");
        if (!String.IsNullOrEmpty(spec.Request.Arguments))
            commandLine.Append(' ').Append(spec.Request.Arguments);
        var startup = new StartupInfoEx { Info = new StartupInfo {
            Size = Marshal.SizeOf(typeof(StartupInfoEx)), AttributeList = spec.AttributeList } };
        ProcessInformation process;
        if (!CreateProcessW(spec.Request.ExecutablePath, commandLine, IntPtr.Zero, IntPtr.Zero,
            spec.InheritHandles, spec.CreationFlags, IntPtr.Zero, spec.Request.WorkingDirectory,
            ref startup, out process))
            throw LastError("CreateProcessW");
        return new ProtectionAppContainerNativeProcessInfo(process.ProcessHandle, process.ThreadHandle, process.ProcessId);
    }

    public void AssignProcessToJob(IntPtr job, IntPtr process)
    {
        if (!AssignProcessToJobObject(job, process)) throw LastError("AssignProcessToJobObject");
    }

    public uint ResumeThread(IntPtr thread) { return NativeResumeThread(thread); }

    public bool GetExitCodeProcess(IntPtr process, out uint exitCode)
    {
        return NativeGetExitCodeProcess(process, out exitCode);
    }

    public void TerminateProcess(IntPtr process, uint exitCode)
    {
        if (!NativeTerminateProcess(process, exitCode)) throw LastError("TerminateProcess");
    }

    public uint WaitForSingleObject(IntPtr process, uint milliseconds)
    {
        return NativeWaitForSingleObject(process, milliseconds);
    }

    public void CloseHandle(IntPtr handle) { NativeCloseHandle(handle); }

    private static Win32Exception LastError(string operation)
    {
        var code = Marshal.GetLastWin32Error();
        return new Win32Exception(code, operation + " failed.");
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfo
    {
        internal int Size;
        internal IntPtr Reserved, Desktop, Title;
        internal uint X, Y, XSize, YSize, XCountChars, YCountChars, FillAttribute, Flags;
        internal short ShowWindow, ReservedSize;
        internal IntPtr ReservedData, StandardInput, StandardOutput, StandardError;
        internal IntPtr AttributeList;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfoEx
    {
        internal StartupInfo Info;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        internal IntPtr ProcessHandle, ThreadHandle;
        internal int ProcessId, ThreadId;
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateProcessW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateProcessW(string applicationName, StringBuilder commandLine,
        IntPtr processAttributes, IntPtr threadAttributes, bool inheritHandles, uint creationFlags,
        IntPtr environment, string currentDirectory, ref StartupInfoEx startupInfo,
        out ProcessInformation processInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);

    [DllImport("kernel32.dll", EntryPoint = "ResumeThread", SetLastError = true)]
    private static extern uint NativeResumeThread(IntPtr thread);
    [DllImport("kernel32.dll", EntryPoint = "GetExitCodeProcess", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool NativeGetExitCodeProcess(IntPtr process, out uint exitCode);
    [DllImport("kernel32.dll", EntryPoint = "TerminateProcess", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool NativeTerminateProcess(IntPtr process, uint exitCode);
    [DllImport("kernel32.dll", EntryPoint = "WaitForSingleObject", SetLastError = true)]
    private static extern uint NativeWaitForSingleObject(IntPtr process, uint milliseconds);
    [DllImport("kernel32.dll", EntryPoint = "CloseHandle", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool NativeCloseHandle(IntPtr handle);
}

internal sealed class UnsupportedProtectionAppContainerChildLauncher : IProtectionAppContainerChildLauncher
{
    public IProtectionBrokerProcess Launch(ProtectionAppContainerChildRequest request)
    {
        throw new UnauthorizedAccessException("The protected AppContainer child launcher is unavailable until the signed broker is installed.");
    }
}

internal sealed class ProtectionAppContainerAttributePlan : IDisposable
{
    private const int ErrorInsufficientBuffer = 122;
    private const int ProcThreadAttributeSecurityCapabilities = 0x00020009;
    private const int ProcThreadAttributeHandleList = 0x00020002;
    private readonly ProtectionAppContainerChildRequest request;
    private IntPtr attributeList;
    private IntPtr securityCapabilities;
    private IntPtr sid;
    private IntPtr handleList;
    private bool attributeListInitialized;
    private int disposed;

    private ProtectionAppContainerAttributePlan(ProtectionAppContainerChildRequest request)
    {
        this.request = request;
        AttributeCount = request.Kind == ProtectionAppContainerChildKind.Adapter ? 2 : 1;
        InheritedHandleCount = request.InheritedHandles.Length;
        CapabilityCount = 0;
        AppContainerSid = request.AppContainerSid;
        CreateSuspended = true;
        Build();
    }

    public int AttributeCount { get; private set; }
    public int InheritedHandleCount { get; private set; }
    public int CapabilityCount { get; private set; }
    public string AppContainerSid { get; private set; }
    public bool CreateSuspended { get; private set; }
    internal IntPtr AttributeList { get { return attributeList; } }

    internal static ProtectionAppContainerAttributePlan Create(ProtectionAppContainerChildRequest request)
    {
        if (request == null) throw new ArgumentNullException("request");
        return new ProtectionAppContainerAttributePlan(request);
    }

    private void Build()
    {
        try
        {
            var size = IntPtr.Zero;
            if (InitializeProcThreadAttributeList(IntPtr.Zero, AttributeCount, 0, ref size) ||
                Marshal.GetLastWin32Error() != ErrorInsufficientBuffer)
                throw LastError("InitializeProcThreadAttributeList");
            attributeList = Marshal.AllocHGlobal(size);
            if (!InitializeProcThreadAttributeList(attributeList, AttributeCount, 0, ref size))
                throw LastError("InitializeProcThreadAttributeList");
            attributeListInitialized = true;

            var sidObject = new SecurityIdentifier(request.AppContainerSid);
            var sidBytes = new byte[sidObject.BinaryLength];
            sidObject.GetBinaryForm(sidBytes, 0);
            sid = Marshal.AllocHGlobal(sidBytes.Length);
            Marshal.Copy(sidBytes, 0, sid, sidBytes.Length);
            var capabilities = new SecurityCapabilities
            {
                AppContainerSid = sid,
                Capabilities = IntPtr.Zero,
                CapabilityCount = 0,
                Reserved = 0
            };
            securityCapabilities = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(SecurityCapabilities)));
            Marshal.StructureToPtr(capabilities, securityCapabilities, false);
            if (!UpdateProcThreadAttribute(attributeList, 0, new IntPtr(ProcThreadAttributeSecurityCapabilities),
                securityCapabilities, new IntPtr(Marshal.SizeOf(typeof(SecurityCapabilities))), IntPtr.Zero, IntPtr.Zero))
                throw LastError("UpdateProcThreadAttribute(SecurityCapabilities)");

            if (request.Kind == ProtectionAppContainerChildKind.Adapter)
            {
                var handles = request.InheritedHandles;
                handleList = Marshal.AllocHGlobal(IntPtr.Size * handles.Length);
                for (var index = 0; index < handles.Length; index++)
                    Marshal.WriteIntPtr(handleList, index * IntPtr.Size, handles[index]);
                if (!UpdateProcThreadAttribute(attributeList, 0, new IntPtr(ProcThreadAttributeHandleList),
                    handleList, new IntPtr(IntPtr.Size * handles.Length), IntPtr.Zero, IntPtr.Zero))
                    throw LastError("UpdateProcThreadAttribute(HandleList)");
            }
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0) return;
        if (attributeList != IntPtr.Zero)
        {
            if (attributeListInitialized) DeleteProcThreadAttributeList(attributeList);
            Marshal.FreeHGlobal(attributeList);
            attributeList = IntPtr.Zero;
            attributeListInitialized = false;
        }
        if (handleList != IntPtr.Zero) { Marshal.FreeHGlobal(handleList); handleList = IntPtr.Zero; }
        if (securityCapabilities != IntPtr.Zero) { Marshal.FreeHGlobal(securityCapabilities); securityCapabilities = IntPtr.Zero; }
        if (sid != IntPtr.Zero) { Marshal.FreeHGlobal(sid); sid = IntPtr.Zero; }
    }

    private static Win32Exception LastError(string operation)
    {
        var code = Marshal.GetLastWin32Error();
        return new Win32Exception(code, operation + " failed.");
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityCapabilities
    {
        internal IntPtr AppContainerSid;
        internal IntPtr Capabilities;
        internal uint CapabilityCount;
        internal uint Reserved;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool InitializeProcThreadAttributeList(IntPtr attributeList, int attributeCount,
        uint flags, ref IntPtr size);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool UpdateProcThreadAttribute(IntPtr attributeList, uint flags, IntPtr attribute,
        IntPtr value, IntPtr size, IntPtr previousValue, IntPtr returnSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern void DeleteProcThreadAttributeList(IntPtr attributeList);
}
