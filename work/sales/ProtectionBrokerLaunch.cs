using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;

internal interface IProtectionBrokerProcess : IDisposable
{
    int ProcessId { get; }
    bool HasExited { get; }
    void Resume();
    void StopAndWait();
}

internal interface IProtectionBrokerProcessLauncher
{
    IProtectionBrokerProcess Launch(ProtectionBrokerLaunchRequest request);
}

internal interface IProtectionBrokerUserTokenProvider
{
    IntPtr Query(int sessionId);
}

internal sealed class ProtectionBrokerLaunchRequest
{
    private readonly IntPtr[] adapterInheritedHandles;
    private readonly IntPtr[] claudeInheritedHandles;

    private ProtectionBrokerLaunchRequest(string brokerExecutablePath, string workingDirectory,
        string appContainerSid, int adapterPort, int relayPort, int userSessionId, IntPtr userToken,
        IntPtr[] adapterInheritedHandles, IntPtr[] claudeInheritedHandles, string arguments)
    {
        BrokerExecutablePath = brokerExecutablePath;
        WorkingDirectory = workingDirectory;
        AppContainerSid = appContainerSid;
        AdapterPort = adapterPort;
        RelayPort = relayPort;
        UserSessionId = userSessionId;
        UserToken = userToken;
        Arguments = arguments ?? String.Empty;
        this.adapterInheritedHandles = (IntPtr[])adapterInheritedHandles.Clone();
        this.claudeInheritedHandles = (IntPtr[])claudeInheritedHandles.Clone();
    }

    public string BrokerExecutablePath { get; private set; }
    public string WorkingDirectory { get; private set; }
    public string AppContainerSid { get; private set; }
    public int AdapterPort { get; private set; }
    public int RelayPort { get; private set; }
    public int UserSessionId { get; private set; }
    public IntPtr UserToken { get; private set; }
    public string Arguments { get; private set; }
    public IntPtr[] AdapterInheritedHandles { get { return (IntPtr[])adapterInheritedHandles.Clone(); } }
    public IntPtr[] ClaudeInheritedHandles { get { return (IntPtr[])claudeInheritedHandles.Clone(); } }

    internal static ProtectionBrokerLaunchRequest Create(string brokerExecutablePath, string workingDirectory,
        string appContainerSid, int adapterPort, int relayPort, int userSessionId, IntPtr userToken,
        IntPtr[] adapterInheritedHandles, IntPtr[] claudeInheritedHandles)
    {
        return Create(brokerExecutablePath, workingDirectory, appContainerSid, adapterPort, relayPort,
            userSessionId, userToken, adapterInheritedHandles, claudeInheritedHandles, null);
    }

    internal static ProtectionBrokerLaunchRequest Create(string brokerExecutablePath, string workingDirectory,
        string appContainerSid, int adapterPort, int relayPort, int userSessionId, IntPtr userToken,
        IntPtr[] adapterInheritedHandles, IntPtr[] claudeInheritedHandles, string arguments)
    {
        if (String.IsNullOrWhiteSpace(brokerExecutablePath) || !Path.IsPathRooted(brokerExecutablePath))
            throw new ArgumentException("The signed broker executable path must be absolute.", "brokerExecutablePath");
        if (brokerExecutablePath.IndexOfAny(new[] { '\0', '"', '<', '>', '|', '*', '?' }) >= 0)
            throw new ArgumentException("The broker executable path contains invalid characters.", "brokerExecutablePath");
        if (String.IsNullOrWhiteSpace(workingDirectory) || !Path.IsPathRooted(workingDirectory) ||
            workingDirectory.IndexOfAny(new[] { '\0', '"', '<', '>', '|', '*', '?' }) >= 0)
            throw new ArgumentException("The broker working directory must be absolute and safe.", "workingDirectory");
        if (adapterPort < 1 || adapterPort > UInt16.MaxValue)
            throw new ArgumentOutOfRangeException("adapterPort");
        if (relayPort < 1 || relayPort > UInt16.MaxValue)
            throw new ArgumentOutOfRangeException("relayPort");
        if (userSessionId < 1) throw new ArgumentOutOfRangeException("userSessionId");
        if (userToken == IntPtr.Zero) throw new ArgumentException("A verified interactive user token is required.", "userToken");

        ValidateAppContainerSid(appContainerSid);
        ValidateHandles(adapterInheritedHandles, 2, "adapterInheritedHandles");
        ValidateHandles(claudeInheritedHandles, 0, "claudeInheritedHandles");
        if (arguments != null && (arguments.Length > 32768 || arguments.IndexOf('\0') >= 0))
            throw new ArgumentException("The broker command-line arguments are invalid.", "arguments");
        if (arguments != null)
            foreach (var character in arguments)
                if (Char.IsControl(character) && character != ' ' && character != '\t')
                    throw new ArgumentException("The broker command-line arguments are invalid.", "arguments");
        return new ProtectionBrokerLaunchRequest(Path.GetFullPath(brokerExecutablePath),
            Path.GetFullPath(workingDirectory), new SecurityIdentifier(appContainerSid).Value,
            adapterPort, relayPort, userSessionId, userToken, adapterInheritedHandles, claudeInheritedHandles,
            arguments);
    }

    internal static ProtectionBrokerLaunchRequest CreateForBroker(string brokerExecutablePath, string workingDirectory,
        string appContainerSid, int adapterPort, int relayPort, int userSessionId, IntPtr userToken,
        string arguments)
    {
        if (String.IsNullOrWhiteSpace(brokerExecutablePath) || !Path.IsPathRooted(brokerExecutablePath) ||
            brokerExecutablePath.IndexOfAny(new[] { '\0', '"', '<', '>', '|', '*', '?' }) >= 0)
            throw new ArgumentException("The signed broker executable path must be absolute.", "brokerExecutablePath");
        if (String.IsNullOrWhiteSpace(workingDirectory) || !Path.IsPathRooted(workingDirectory) ||
            workingDirectory.IndexOfAny(new[] { '\0', '"', '<', '>', '|', '*', '?' }) >= 0)
            throw new ArgumentException("The broker working directory must be absolute and safe.", "workingDirectory");
        if (adapterPort < 1 || adapterPort > UInt16.MaxValue) throw new ArgumentOutOfRangeException("adapterPort");
        if (relayPort < 1 || relayPort > UInt16.MaxValue) throw new ArgumentOutOfRangeException("relayPort");
        if (userSessionId < 1) throw new ArgumentOutOfRangeException("userSessionId");
        if (userToken == IntPtr.Zero) throw new ArgumentException("A verified interactive user token is required.", "userToken");
        ValidateAppContainerSid(appContainerSid);
        if (arguments != null && (arguments.Length > 32768 || arguments.IndexOf('\0') >= 0))
            throw new ArgumentException("The broker command-line arguments are invalid.", "arguments");
        return new ProtectionBrokerLaunchRequest(Path.GetFullPath(brokerExecutablePath),
            Path.GetFullPath(workingDirectory), new SecurityIdentifier(appContainerSid).Value,
            adapterPort, relayPort, userSessionId, userToken, new IntPtr[0], new IntPtr[0], arguments);
    }

    private static void ValidateAppContainerSid(string sidText)
    {
        if (String.IsNullOrWhiteSpace(sidText) || sidText.IndexOf('\0') >= 0 ||
            !sidText.StartsWith("S-1-15-2-", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("A canonical AppContainer SID is required.", "appContainerSid");
        try
        {
            var sid = new SecurityIdentifier(sidText);
            if (!String.Equals(sid.Value, sidText, StringComparison.Ordinal))
                throw new ArgumentException("A canonical AppContainer SID is required.", "appContainerSid");
        }
        catch (ArgumentException) { throw new ArgumentException("A canonical AppContainer SID is required.", "appContainerSid"); }
    }

    private static void ValidateHandles(IntPtr[] handles, int expected, string parameter)
    {
        if (handles == null || handles.Length != expected)
            throw new ArgumentException("The protected child handle list has an invalid shape.", parameter);
        foreach (var handle in handles)
            if (handle == IntPtr.Zero || handle == new IntPtr(-1))
                throw new ArgumentException("The protected child handle list contains an invalid handle.", parameter);
    }
}

internal sealed class ProtectionBrokerSession : IProtectionBrokerSession
{
    private readonly object sync = new object();
    private readonly IProtectionBrokerProcess process;
    private readonly ProtectionBrokerLaunchRequest request;
    private string appContainerSid;
    private int adapterProcessId;
    private int claudeProcessId;
    private string[] policyIds = new string[0];
    private bool prepared;
    private bool preparing;
    private bool preparationFailed;
    private bool resumed;
    private bool stopped;
    private bool disposeInProgress;
    private bool dynamicClosed;
    private bool persistentRemoved;
    private bool stopInProgress;
    private int disposed;

    private ProtectionBrokerSession(ProtectionBrokerLaunchRequest request, IProtectionBrokerProcess process)
    {
        this.request = request;
        this.process = process;
    }

    internal static ProtectionBrokerSession Create(ProtectionBrokerLaunchRequest request,
        IProtectionBrokerProcessLauncher launcher)
    {
        if (request == null) throw new ArgumentNullException("request");
        if (launcher == null) throw new ArgumentNullException("launcher");
        var process = launcher.Launch(request);
        if (process == null) throw new InvalidOperationException("The protected broker process was not created.");
        try { return new ProtectionBrokerSession(request, process); }
        catch { process.Dispose(); throw; }
    }

    public string AppContainerSid { get { lock (sync) return appContainerSid; } }
    public int AdapterProcessId { get { lock (sync) return adapterProcessId; } }
    public int ClaudeProcessId { get { lock (sync) return claudeProcessId; } }
    public int AdapterPort { get { return request.AdapterPort; } }
    public string[] PolicyIds { get { lock (sync) return (string[])policyIds.Clone(); } }
    public bool HasExited { get { return process.HasExited; } }
    public int ProcessId { get { return process.ProcessId; } }

    internal void AttachPrepared(string preparedAppContainerSid, int preparedAdapterProcessId,
        int preparedClaudeProcessId, int preparedAdapterPort, string[] preparedPolicyIds)
    {
        Exception validationFailure = null;
        lock (sync)
        {
            if (prepared || preparing || preparationFailed || stopped || disposed != 0)
                throw new InvalidOperationException("The protected broker session is already prepared or stopping.");
            preparing = true;
            try
            {
                if (preparedAdapterProcessId <= 0 || preparedClaudeProcessId <= 0)
                    throw new InvalidDataException("The protected broker returned invalid child process IDs.");
                if (preparedAdapterPort != request.AdapterPort)
                    throw new InvalidDataException("The protected broker returned an unexpected adapter port.");
                if (String.IsNullOrWhiteSpace(preparedAppContainerSid) ||
                    !String.Equals(preparedAppContainerSid, request.AppContainerSid, StringComparison.Ordinal))
                    throw new UnauthorizedAccessException("The protected broker returned an unexpected AppContainer SID.");
                var sid = new SecurityIdentifier(preparedAppContainerSid);
                if (!sid.Value.StartsWith("S-1-15-2-", StringComparison.Ordinal) || preparedPolicyIds == null || preparedPolicyIds.Length == 0)
                    throw new InvalidDataException("The protected broker returned invalid preparation metadata.");
                var policies = new List<string>();
                foreach (var policyId in preparedPolicyIds)
                {
                    Guid parsed;
                    if (!Guid.TryParseExact(policyId, "D", out parsed) || !String.Equals(policyId, parsed.ToString("D"), StringComparison.Ordinal))
                        throw new InvalidDataException("The protected broker returned an invalid WFP policy identifier.");
                    if (policies.Contains(policyId)) throw new InvalidDataException("The protected broker returned duplicate WFP policy identifiers.");
                    policies.Add(policyId);
                }
                appContainerSid = sid.Value;
                adapterProcessId = preparedAdapterProcessId;
                claudeProcessId = preparedClaudeProcessId;
                policyIds = policies.ToArray();
                prepared = true;
            }
            catch (Exception failure)
            {
                validationFailure = failure;
                preparationFailed = true;
            }
            finally
            {
                preparing = false;
                Monitor.PulseAll(sync);
            }
        }
        if (validationFailure != null)
        {
            try
            {
                Dispose();
            }
            catch (Exception rollbackFailure) { throw new AggregateException("Protected broker preparation and rollback failed.", validationFailure, rollbackFailure); }
            throw validationFailure;
        }
    }

    public void Resume()
    {
        lock (sync)
        {
            if (!prepared || resumed || stopped) throw new InvalidOperationException("The protected broker is not ready to resume.");
            resumed = true;
        }
        try { process.Resume(); }
        catch
        {
            try { StopAndWait(); }
            catch { }
            throw;
        }
    }

    public void StopAndWait()
    {
        lock (sync)
        {
            while (stopInProgress)
                Monitor.Wait(sync);
            if (stopped) return;
            stopInProgress = true;
        }
        try
        {
            process.StopAndWait();
            lock (sync) { stopped = true; }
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

    public void CloseDynamicPermit()
    {
        lock (sync) { if (dynamicClosed) return; dynamicClosed = true; }
    }

    public void RemovePersistentState()
    {
        lock (sync) { if (persistentRemoved) return; persistentRemoved = true; }
    }

    public void Dispose()
    {
        lock (sync)
        {
            while (disposeInProgress)
                Monitor.Wait(sync);
            if (disposed != 0) return;
            disposeInProgress = true;
        }
        try
        {
            StopAndWait();
            process.Dispose();
            lock (sync) { disposed = 1; }
        }
        finally
        {
            lock (sync)
            {
                disposeInProgress = false;
                Monitor.PulseAll(sync);
            }
        }
    }
}

internal sealed class UnsupportedProtectionBrokerUserTokenProvider : IProtectionBrokerUserTokenProvider
{
    public IntPtr Query(int sessionId)
    {
        throw new UnauthorizedAccessException("The LocalSystem service could not obtain the interactive user token.");
    }
}

internal sealed class WindowsProtectionBrokerUserTokenProvider : IProtectionBrokerUserTokenProvider
{
    public IntPtr Query(int sessionId)
    {
        IntPtr token;
        if (sessionId < 1 || !WTSQueryUserToken(sessionId, out token))
            throw new UnauthorizedAccessException("The LocalSystem service could not obtain the interactive user token.");
        return token;
    }

    [DllImport("wtsapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WTSQueryUserToken(int sessionId, out IntPtr token);
}

internal sealed class WindowsProtectionBrokerProcessLauncher : IProtectionBrokerProcessLauncher
{
    private readonly IProtectionBrokerUserTokenProvider tokenProvider;

    internal WindowsProtectionBrokerProcessLauncher(IProtectionBrokerUserTokenProvider tokenProvider)
    {
        if (tokenProvider == null) throw new ArgumentNullException("tokenProvider");
        this.tokenProvider = tokenProvider;
    }

    public IProtectionBrokerProcess Launch(ProtectionBrokerLaunchRequest request)
    {
        if (request == null) throw new ArgumentNullException("request");
        if (!File.Exists(request.BrokerExecutablePath))
            throw new FileNotFoundException("The signed ClaudeEnv broker executable is unavailable.", request.BrokerExecutablePath);
        if (!String.Equals(Path.GetFileName(request.BrokerExecutablePath), "ClaudeEnvBroker.exe", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("The protected broker executable has an unexpected name.");

        var token = tokenProvider.Query(request.UserSessionId);
        try { return WindowsProtectionBrokerProcess.Start(request, token); }
        finally { if (token != IntPtr.Zero) CloseHandle(token); }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);
}

internal sealed class WindowsProtectionBrokerProcess : IProtectionBrokerProcess
{
    private const uint CreateSuspended = 0x00000004;
    private const uint CreateUnicodeEnvironment = 0x00000400;
    private const uint JobObjectExtendedLimitInformation = 9;
    private const uint JobObjectLimitKillOnJobClose = 0x00002000;
    private const uint StillActive = 259;
    private IntPtr job;
    private IntPtr process;
    private IntPtr thread;
    private int resumed;
    private int stopped;

    private WindowsProtectionBrokerProcess(IntPtr job, IntPtr process, IntPtr thread, int processId)
    {
        this.job = job;
        this.process = process;
        this.thread = thread;
        ProcessId = processId;
    }

    public int ProcessId { get; private set; }
    public bool HasExited
    {
        get
        {
            uint exitCode;
            return process == IntPtr.Zero || !GetExitCodeProcess(process, out exitCode) || exitCode != StillActive;
        }
    }

    internal static WindowsProtectionBrokerProcess Start(ProtectionBrokerLaunchRequest request, IntPtr userToken)
    {
        if (request == null) throw new ArgumentNullException("request");
        var job = CreateJob();
        var commandLine = new StringBuilder("\"" + request.BrokerExecutablePath + "\"");
        if (!String.IsNullOrEmpty(request.Arguments)) commandLine.Append(' ').Append(request.Arguments);
        var startup = new StartupInfo { Size = Marshal.SizeOf(typeof(StartupInfo)) };
        ProcessInformation processInfo;
        try
        {
            if (!CreateProcessAsUser(userToken, request.BrokerExecutablePath, commandLine,
                IntPtr.Zero, IntPtr.Zero, false, CreateSuspended | CreateUnicodeEnvironment,
                IntPtr.Zero, request.WorkingDirectory, ref startup, out processInfo))
                throw LastError("CreateProcessAsUserW");
            try
            {
                if (!AssignProcessToJobObject(job, processInfo.ProcessHandle))
                    throw LastError("AssignProcessToJobObject");
                return new WindowsProtectionBrokerProcess(job, processInfo.ProcessHandle,
                    processInfo.ThreadHandle, processInfo.ProcessId);
            }
            catch
            {
                TerminateProcess(processInfo.ProcessHandle, 125);
                CloseHandle(processInfo.ThreadHandle);
                CloseHandle(processInfo.ProcessHandle);
                throw;
            }
        }
        catch
        {
            CloseHandle(job);
            throw;
        }
    }

    public void Resume()
    {
        if (Interlocked.CompareExchange(ref resumed, 1, 0) != 0)
            throw new InvalidOperationException("The protected broker process was already resumed.");
        if (ResumeThread(thread) == UInt32.MaxValue) throw LastError("ResumeThread");
    }

    public void StopAndWait()
    {
        if (Interlocked.Exchange(ref stopped, 1) != 0) return;
        if (process != IntPtr.Zero && !HasExited) TerminateProcess(process, 125);
        if (process != IntPtr.Zero) WaitForSingleObject(process, 5000);
        CloseHandles();
    }

    public void Dispose() { StopAndWait(); }

    private void CloseHandles()
    {
        var currentThread = Interlocked.Exchange(ref thread, IntPtr.Zero);
        var currentProcess = Interlocked.Exchange(ref process, IntPtr.Zero);
        var currentJob = Interlocked.Exchange(ref job, IntPtr.Zero);
        if (currentThread != IntPtr.Zero) CloseHandle(currentThread);
        if (currentProcess != IntPtr.Zero) CloseHandle(currentProcess);
        if (currentJob != IntPtr.Zero) CloseHandle(currentJob);
    }

    private static IntPtr CreateJob()
    {
        var job = CreateJobObject(IntPtr.Zero, null);
        if (job == IntPtr.Zero) throw LastError("CreateJobObjectW");
        var limits = new ExtendedLimitInformation();
        limits.Basic.LimitFlags = JobObjectLimitKillOnJobClose;
        var buffer = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(ExtendedLimitInformation)));
        try
        {
            Marshal.StructureToPtr(limits, buffer, false);
            if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, buffer,
                (uint)Marshal.SizeOf(typeof(ExtendedLimitInformation)))) throw LastError("SetInformationJobObject");
            return job;
        }
        catch { CloseHandle(job); throw; }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    private static Win32Exception LastError(string operation)
    {
        var code = Marshal.GetLastWin32Error();
        return new Win32Exception(code, operation + " failed.");
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfo { public int Size; public IntPtr Reserved, Desktop, Title; public uint X, Y, XSize, YSize, XCountChars, YCountChars, FillAttribute, Flags; public short ShowWindow, ReservedSize; public IntPtr ReservedData, StandardInput, StandardOutput, StandardError; }
    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation { public IntPtr ProcessHandle, ThreadHandle; public int ProcessId, ThreadId; }
    [StructLayout(LayoutKind.Sequential)]
    private struct BasicLimitInformation { public long PerProcessUserTimeLimit, PerJobUserTimeLimit; public uint LimitFlags; public UIntPtr MinimumWorkingSetSize, MaximumWorkingSetSize; public uint ActiveProcessLimit; public UIntPtr Affinity; public uint PriorityClass, SchedulingClass; }
    [StructLayout(LayoutKind.Sequential)]
    private struct IoCounters { public ulong ReadOperationCount, WriteOperationCount, OtherOperationCount, ReadTransferCount, WriteTransferCount, OtherTransferCount; }
    [StructLayout(LayoutKind.Sequential)]
    private struct ExtendedLimitInformation { public BasicLimitInformation Basic; public IoCounters IoInfo; public UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed; }

    [DllImport("advapi32.dll", EntryPoint = "CreateProcessAsUserW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateProcessAsUser(IntPtr token, string applicationName, StringBuilder commandLine,
        IntPtr processAttributes, IntPtr threadAttributes, bool inheritHandles, uint creationFlags, IntPtr environment,
        string currentDirectory, ref StartupInfo startupInfo, out ProcessInformation processInformation);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateJobObject(IntPtr attributes, string name);
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetInformationJobObject(IntPtr job, uint infoClass, IntPtr information, uint length);
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern uint ResumeThread(IntPtr thread);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool GetExitCodeProcess(IntPtr process, out uint exitCode);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool TerminateProcess(IntPtr process, uint exitCode);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CloseHandle(IntPtr handle);
}

internal sealed class ProtectionBrokerJob : IDisposable
{
    private const uint JobObjectExtendedLimitInformation = 9;
    private const uint JobObjectLimitKillOnJobClose = 0x00002000;
    private IntPtr handle;

    private ProtectionBrokerJob(IntPtr handle) { this.handle = handle; }

    internal IntPtr Handle { get { return handle; } }

    internal static ProtectionBrokerJob Create()
    {
        var job = CreateJobObject(IntPtr.Zero, null);
        if (job == IntPtr.Zero) throw LastError("CreateJobObjectW");
        var limits = new ExtendedLimitInformation();
        limits.Basic.LimitFlags = JobObjectLimitKillOnJobClose;
        var buffer = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(ExtendedLimitInformation)));
        try
        {
            Marshal.StructureToPtr(limits, buffer, false);
            if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, buffer,
                (uint)Marshal.SizeOf(typeof(ExtendedLimitInformation)))) throw LastError("SetInformationJobObject");
            return new ProtectionBrokerJob(job);
        }
        catch { CloseHandle(job); throw; }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    public void Dispose()
    {
        var current = Interlocked.Exchange(ref handle, IntPtr.Zero);
        if (current != IntPtr.Zero) CloseHandle(current);
    }

    private static Win32Exception LastError(string operation)
    {
        return new Win32Exception(Marshal.GetLastWin32Error(), operation + " failed.");
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BasicLimitInformation { public long PerProcessUserTimeLimit, PerJobUserTimeLimit; public uint LimitFlags; public UIntPtr MinimumWorkingSetSize, MaximumWorkingSetSize; public uint ActiveProcessLimit; public UIntPtr Affinity; public uint PriorityClass, SchedulingClass; }
    [StructLayout(LayoutKind.Sequential)]
    private struct IoCounters { public ulong ReadOperationCount, WriteOperationCount, OtherOperationCount, ReadTransferCount, WriteTransferCount, OtherTransferCount; }
    [StructLayout(LayoutKind.Sequential)]
    private struct ExtendedLimitInformation { public BasicLimitInformation Basic; public IoCounters IoInfo; public UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed; }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] private static extern IntPtr CreateJobObject(IntPtr attributes, string name);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool SetInformationJobObject(IntPtr job, uint infoClass, IntPtr information, uint length);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CloseHandle(IntPtr handle);
}
