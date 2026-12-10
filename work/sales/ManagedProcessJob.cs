using System;
using System.Collections;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

internal sealed class ManagedProcessJob : IClaudeProcessLease
{
    private const uint CreateSuspended = 0x00000004;
    private const uint CreateNewConsole = 0x00000010;
    private const uint CreateUnicodeEnvironment = 0x00000400;
    private const uint ExtendedStartupInfoPresent = 0x00080000;
    private const uint CreateNoWindow = 0x08000000;
    private const uint StartfUseShowWindow = 0x00000001;
    private const uint JobObjectLimitKillOnJobClose = 0x00002000;
    private const int JobObjectExtendedLimitInformation = 9;
    private const int ProcThreadAttributeJobList = 0x0002000D;
    private const int ErrorInsufficientBuffer = 122;

    private SafeFileHandle job;
    internal Process Process { get; private set; }
    public int ProcessId { get { return Process.Id; } }
    public bool HasExited { get { return Process.HasExited; } }
    public int ExitCode { get { return Process.ExitCode; } }

    private ManagedProcessJob(SafeFileHandle job, Process process)
    {
        this.job = job;
        Process = process;
    }

    internal static ManagedProcessJob Start(ProcessStartInfo start)
    {
        return Start(start, false);
    }

    internal static ManagedProcessJob Start(ProcessStartInfo start, bool newConsole, Action<Action> release = null)
    {
        if (start == null) throw new ArgumentNullException("start");
        if (start.UseShellExecute || start.RedirectStandardInput || start.RedirectStandardOutput || start.RedirectStandardError ||
            !String.IsNullOrEmpty(start.UserName) || start.LoadUserProfile || start.ErrorDialog)
            throw new ArgumentException("A managed process requires direct launch with inherited standard streams and the current user.", "start");
        if (!Path.IsPathRooted(start.FileName))
            throw new ArgumentException("A managed process requires a full executable path.", "start");
        if (newConsole && start.CreateNoWindow)
            throw new ArgumentException("A new console requires a visible process window.", "start");

        var executable = Path.GetFullPath(start.FileName);
        var job = CreateJobObjectW(IntPtr.Zero, null);
        Process process = null;
        try
        {
            if (job.IsInvalid) throw LastError("CreateJobObjectW");
            var limits = new ExtendedLimitInformation();
            limits.BasicLimitInformation.LimitFlags = JobObjectLimitKillOnJobClose;
            if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, ref limits, (uint)Marshal.SizeOf(limits)))
                throw LastError("SetInformationJobObject");

            var native = CreateInJob(start, executable, job, newConsole);
            try
            {
                process = Process.GetProcessById(native.ProcessId);
                // Cache a handle while suspended so even an instantly exiting process can be observed.
                if (process.Handle == IntPtr.Zero) throw new InvalidOperationException("The process handle is unavailable.");
                var managed = new ManagedProcessJob(job, process);
                Action resume = () =>
                {
                    if (ResumeThread(native.ThreadHandle) == UInt32.MaxValue) throw LastError("ResumeThread");
                };
                if (release == null) resume();
                else release(resume);
                return managed;
            }
            finally
            {
                CloseHandle(native.ThreadHandle);
                CloseHandle(native.ProcessHandle);
            }
        }
        catch
        {
            job.Dispose();
            if (process != null) process.Dispose();
            throw;
        }
    }

    private static ProcessInformation CreateInJob(ProcessStartInfo start, string executable, SafeFileHandle job, bool newConsole)
    {
        var size = IntPtr.Zero;
        if (!InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size) &&
            Marshal.GetLastWin32Error() != ErrorInsufficientBuffer)
            throw LastError("InitializeProcThreadAttributeList");

        var list = Marshal.AllocHGlobal(size);
        var jobValue = IntPtr.Zero;
        var environment = IntPtr.Zero;
        var initialized = false;
        try
        {
            if (!InitializeProcThreadAttributeList(list, 1, 0, ref size))
                throw LastError("InitializeProcThreadAttributeList");
            initialized = true;
            jobValue = Marshal.AllocHGlobal(IntPtr.Size);
            Marshal.WriteIntPtr(jobValue, job.DangerousGetHandle());
            // The kernel assigns the job during creation, including if the owner exits before ResumeThread.
            if (!UpdateProcThreadAttribute(list, 0, new IntPtr(ProcThreadAttributeJobList), jobValue,
                new IntPtr(IntPtr.Size), IntPtr.Zero, IntPtr.Zero))
                throw LastError("UpdateProcThreadAttribute");

            environment = Marshal.StringToHGlobalUni(EnvironmentBlock(start));
            var startup = new StartupInfoEx();
            startup.Info.Size = Marshal.SizeOf(startup);
            startup.AttributeList = list;
            if (start.WindowStyle != ProcessWindowStyle.Normal)
            {
                startup.Info.Flags = StartfUseShowWindow;
                startup.Info.ShowWindow = start.WindowStyle == ProcessWindowStyle.Hidden ? (short)0 :
                    start.WindowStyle == ProcessWindowStyle.Minimized ? (short)2 : (short)3;
            }
            var command = new StringBuilder("\"" + executable + "\"");
            if (!String.IsNullOrEmpty(start.Arguments)) command.Append(' ').Append(start.Arguments);
            var flags = CreateSuspended | CreateUnicodeEnvironment | ExtendedStartupInfoPresent;
            if (start.CreateNoWindow) flags |= CreateNoWindow;
            if (newConsole) flags |= CreateNewConsole;
            string directory = String.IsNullOrEmpty(start.WorkingDirectory) ? null : start.WorkingDirectory;
            ProcessInformation process;
            if (!CreateProcessW(executable, command, IntPtr.Zero, IntPtr.Zero, false, flags, environment,
                directory, ref startup, out process))
                throw LastError("CreateProcessW");
            return process;
        }
        finally
        {
            if (initialized) DeleteProcThreadAttributeList(list);
            Marshal.FreeHGlobal(list);
            Marshal.FreeHGlobal(jobValue);
            Marshal.FreeHGlobal(environment);
            GC.KeepAlive(job);
        }
    }

    private static string EnvironmentBlock(ProcessStartInfo start)
    {
        var variables = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (DictionaryEntry entry in start.EnvironmentVariables)
        {
            var name = (string)entry.Key;
            var value = (string)entry.Value;
            if (value == null) continue;
            if (name.Length == 0 || name.IndexOfAny(new[] { '=', '\0' }) >= 0 || value.IndexOf('\0') >= 0)
                throw new ArgumentException("The process environment contains an invalid variable.", "start");
            variables.Add(name, value);
        }
        var block = new StringBuilder();
        foreach (var variable in variables)
            block.Append(variable.Key).Append('=').Append(variable.Value).Append('\0');
        // StringToHGlobalUni supplies the second terminator, including for an empty environment.
        if (block.Length == 0) block.Append('\0');
        return block.ToString();
    }

    public void Dispose()
    {
        var handle = Interlocked.Exchange(ref job, null);
        if (handle == null) return;
        handle.Dispose();
        Process.Dispose();
    }

    private static Win32Exception LastError(string operation)
    {
        int code = Marshal.GetLastWin32Error();
        return new Win32Exception(code, operation + " failed: " + new Win32Exception(code).Message);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BasicLimitInformation
    {
        internal long PerProcessUserTimeLimit, PerJobUserTimeLimit;
        internal uint LimitFlags;
        internal UIntPtr MinimumWorkingSetSize, MaximumWorkingSetSize;
        internal uint ActiveProcessLimit;
        internal UIntPtr Affinity;
        internal uint PriorityClass, SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IoCounters
    {
        internal ulong ReadOperationCount, WriteOperationCount, OtherOperationCount;
        internal ulong ReadTransferCount, WriteTransferCount, OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ExtendedLimitInformation
    {
        internal BasicLimitInformation BasicLimitInformation;
        internal IoCounters IoInfo;
        internal UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfo
    {
        internal int Size;
        internal IntPtr Reserved, Desktop, Title;
        internal uint X, Y, XSize, YSize, XCountChars, YCountChars, FillAttribute, Flags;
        internal short ShowWindow, ReservedSize;
        internal IntPtr ReservedData, StandardInput, StandardOutput, StandardError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfoEx
    {
        internal StartupInfo Info;
        internal IntPtr AttributeList;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        internal IntPtr ProcessHandle, ThreadHandle;
        internal int ProcessId, ThreadId;
    }

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateJobObjectW(IntPtr attributes, string name);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(SafeFileHandle job, int infoClass,
        ref ExtendedLimitInformation information, uint length);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, uint flags, ref IntPtr size);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr attribute,
        IntPtr value, IntPtr size, IntPtr previousValue, IntPtr returnSize);

    [DllImport("kernel32.dll")]
    private static extern void DeleteProcThreadAttributeList(IntPtr list);

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcessW(string application, StringBuilder commandLine, IntPtr processAttributes,
        IntPtr threadAttributes, bool inheritHandles, uint flags, IntPtr environment, string currentDirectory,
        ref StartupInfoEx startupInfo, out ProcessInformation processInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint ResumeThread(IntPtr thread);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);
}
