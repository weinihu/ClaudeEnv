using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32.SafeHandles;

internal sealed class WindowsProtectionServiceOperations : IProtectionServiceOperations
{
    private const uint ScmConnect = 0x0001, ScmCreateService = 0x0002;
    private const uint QueryConfig = 0x0001, QueryStatus = 0x0004, StartAccess = 0x0010, StopAccess = 0x0020, DeleteAccess = 0x10000;
    private const uint OwnProcess = 0x0010, AutoStart = 2, NormalError = 1;
    private const uint StopControl = 1, Stopped = 1, StartPending = 2, StopPending = 3, Running = 4;
    private const int InsufficientBuffer = 122, DoesNotExist = 1060, ServiceNotActive = 1062;
    private static readonly TimeSpan TransitionTimeout = TimeSpan.FromSeconds(30);

    private readonly ProtectionServicePackage package;
    private readonly ProtectionServiceFileStore files;

    internal WindowsProtectionServiceOperations(ProtectionServicePackage package, ProtectionServiceFileStore files)
    {
        package.ValidateProductionIdentity();
        this.package = package;
        this.files = files;
    }

    private string QuotedPath { get { return "\"" + package.ImagePath + "\""; } }

    public ProtectionServiceRegistration Query(string serviceName)
    {
        using (var service = Open(serviceName, 0, true))
        {
            if (service == null) return null;
            var registration = ReadRegistration(service);
            var imageHash = String.Equals(registration.ImagePath, package.ImagePath, StringComparison.Ordinal)
                ? HashInstalledImage() : null;
            return new ProtectionServiceRegistration(serviceName, registration.ImagePath, registration.AccountName,
                registration.StartType, imageHash, registration.Running, registration.RunningProcessId);
        }
    }

    public void Install(ProtectionServiceRegistration registration)
    {
        if (!registration.Matches(package) || registration.Running)
            throw new InvalidOperationException("Unexpected protection service registration.");
        using (files.OpenVerifiedImage())
        using (var manager = OpenManager(ScmCreateService))
        using (var service = CreateService(manager, package.ServiceName, package.ServiceName, QueryStatus,
            OwnProcess, AutoStart, NormalError, QuotedPath, null, IntPtr.Zero, null, ProtectionServicePackage.Account, null))
        {
            if (service.IsInvalid) throw NativeError("Create the protection service");
        }
    }

    public void Start(string serviceName)
    {
        using (var service = Open(serviceName, StartAccess, false))
        using (files.OpenVerifiedImage())
        {
            AssertOwned(service);
            if (!StartService(service, 0, IntPtr.Zero))
                throw NativeError("Start the protection service");
            WaitForState(service, Running, "start");
        }
    }

    public void Stop(string serviceName)
    {
        using (var service = Open(serviceName, StopAccess, false))
        using (files.OpenVerifiedImage())
        {
            AssertOwned(service);
            var state = ReadStatus(service).CurrentState;
            if (state == StartPending)
                state = WaitWhile(service, StartPending);
            if (state == Stopped) return;
            if (state != StopPending)
            {
                ServiceStatus ignored;
                if (!ControlService(service, StopControl, out ignored) && Marshal.GetLastWin32Error() != ServiceNotActive)
                    throw NativeError("Stop the protection service");
            }
            WaitForState(service, Stopped, "stop");
        }
    }

    public void Remove(string serviceName)
    {
        using (var service = Open(serviceName, DeleteAccess, false))
        using (files.OpenVerifiedImage())
        {
            if (AssertOwned(service).Running)
                throw new InvalidOperationException("Stop the protection service before removing it.");
            if (!DeleteService(service)) throw NativeError("Remove the protection service");
        }
    }

    private ProtectionServiceRegistration AssertOwned(ServiceHandle service)
    {
        var registration = ReadRegistration(service);
        if (!registration.Matches(package))
            throw new InvalidOperationException("The Windows protection service registration differs from the package.");
        return registration;
    }

    private ProtectionServiceRegistration ReadRegistration(ServiceHandle service)
    {
        uint bytes;
        if (!QueryServiceConfig(service, IntPtr.Zero, 0, out bytes) && Marshal.GetLastWin32Error() != InsufficientBuffer)
            throw NativeError("Read the protection service configuration");
        var buffer = Marshal.AllocHGlobal(checked((int)bytes));
        try
        {
            if (!QueryServiceConfig(service, buffer, bytes, out bytes))
                throw NativeError("Read the protection service configuration");
            var config = (ServiceConfig)Marshal.PtrToStructure(buffer, typeof(ServiceConfig));
            var command = Marshal.PtrToStringUni(config.BinaryPath);
            var path = MatchesImageCommand(command, package.ImagePath) ? package.ImagePath : null;
            var status = ReadStatus(service);
            return new ProtectionServiceRegistration(package.ServiceName, path, Marshal.PtrToStringUni(config.Account),
                config.Type == OwnProcess && config.Start == AutoStart ? ProtectionServicePackage.StartMode : null,
                package.Sha256, status.CurrentState != Stopped, status.CurrentState == Running ? status.ProcessId : 0);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    internal static bool MatchesImageCommand(string command, string imagePath)
    {
        return String.Equals(command, "\"" + imagePath + "\"", StringComparison.Ordinal);
    }

    private string HashInstalledImage()
    {
        var bytes = files.Read(package.ImagePath);
        return bytes == null ? null : ProtectionServicePackage.HashImage(bytes);
    }

    private static ServiceStatusProcess ReadStatus(ServiceHandle service)
    {
        ServiceStatusProcess status;
        uint needed;
        if (!QueryServiceStatusEx(service, 0, out status, (uint)Marshal.SizeOf(typeof(ServiceStatusProcess)), out needed))
            throw NativeError("Read the protection service status");
        return status;
    }

    private static uint WaitWhile(ServiceHandle service, uint pendingState)
    {
        var watch = Stopwatch.StartNew();
        uint state;
        while ((state = ReadStatus(service).CurrentState) == pendingState && watch.Elapsed < TransitionTimeout)
            Thread.Sleep(200);
        return state;
    }

    private static void WaitForState(ServiceHandle service, uint expected, string operation)
    {
        if (WaitWhile(service, expected == Running ? StartPending : StopPending) != expected)
            throw new InvalidOperationException("The protection service did not complete its " + operation + " transition.");
    }

    private ServiceHandle Open(string serviceName, uint access, bool allowMissing)
    {
        if (!String.Equals(serviceName, package.ServiceName, StringComparison.Ordinal))
            throw new InvalidOperationException("Unexpected protection service name.");
        using (var manager = OpenManager(ScmConnect))
        {
            var service = OpenService(manager, package.ServiceName, QueryConfig | QueryStatus | access);
            if (!service.IsInvalid) return service;
            var error = Marshal.GetLastWin32Error();
            service.Dispose();
            if (allowMissing && error == DoesNotExist) return null;
            throw new Win32Exception(error, "Open the protection service.");
        }
    }

    private static ServiceHandle OpenManager(uint access)
    {
        var manager = OpenSCManager(null, null, access);
        if (!manager.IsInvalid) return manager;
        var error = NativeError("Open the local Service Control Manager");
        manager.Dispose();
        throw error;
    }

    private static Win32Exception NativeError(string operation)
    {
        return new Win32Exception(Marshal.GetLastWin32Error(), operation + " failed.");
    }

    private sealed class ServiceHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        private ServiceHandle() : base(true) { }
        protected override bool ReleaseHandle() { return CloseServiceHandle(handle); }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceConfig
    {
        internal uint Type, Start, ErrorControl;
        internal IntPtr BinaryPath, LoadOrderGroup;
        internal uint Tag;
        internal IntPtr Dependencies, Account, DisplayName;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        internal uint Type, CurrentState, ControlsAccepted, Win32ExitCode, ServiceSpecificExitCode, CheckPoint, WaitHint;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatusProcess
    {
        internal uint Type, CurrentState, ControlsAccepted, Win32ExitCode, ServiceSpecificExitCode, CheckPoint, WaitHint;
        internal int ProcessId;
        internal uint ServiceFlags;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern ServiceHandle OpenSCManager(string machine, string database, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern ServiceHandle OpenService(ServiceHandle manager, string serviceName, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern ServiceHandle CreateService(ServiceHandle manager, string serviceName, string displayName, uint access,
        uint type, uint start, uint error, string binaryPath, string group, IntPtr tag, string dependencies, string account, string password);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryServiceConfig(ServiceHandle service, IntPtr config, uint size, out uint needed);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool QueryServiceStatusEx(ServiceHandle service, int level, out ServiceStatusProcess status, uint size, out uint needed);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool StartService(ServiceHandle service, uint count, IntPtr args);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool ControlService(ServiceHandle service, uint control, out ServiceStatus status);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DeleteService(ServiceHandle service);
    [DllImport("advapi32.dll")]
    private static extern bool CloseServiceHandle(IntPtr handle);
}
