using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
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
        string workingDirectory, string appContainerSid, IntPtr jobHandle, IntPtr[] inheritedHandles)
    {
        Kind = kind;
        ExecutablePath = executablePath;
        WorkingDirectory = workingDirectory;
        AppContainerSid = appContainerSid;
        JobHandle = jobHandle;
        this.inheritedHandles = (IntPtr[])inheritedHandles.Clone();
    }

    public ProtectionAppContainerChildKind Kind { get; private set; }
    public string ExecutablePath { get; private set; }
    public string WorkingDirectory { get; private set; }
    public string AppContainerSid { get; private set; }
    public IntPtr JobHandle { get; private set; }
    public IntPtr[] InheritedHandles { get { return (IntPtr[])inheritedHandles.Clone(); } }

    internal static ProtectionAppContainerChildRequest Create(ProtectionAppContainerChildKind kind,
        string executablePath, string workingDirectory, string appContainerSid, IntPtr jobHandle,
        IntPtr[] inheritedHandles)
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

        SecurityIdentifier sid;
        try { sid = new SecurityIdentifier(appContainerSid); }
        catch (ArgumentException) { throw new ArgumentException("A canonical AppContainer SID is required.", "appContainerSid"); }
        if (!sid.Value.StartsWith("S-1-15-2-", StringComparison.Ordinal) ||
            !String.Equals(sid.Value, appContainerSid, StringComparison.Ordinal))
            throw new ArgumentException("A canonical AppContainer SID is required.", "appContainerSid");

        return new ProtectionAppContainerChildRequest(kind, Path.GetFullPath(executablePath),
            Path.GetFullPath(workingDirectory), sid.Value, jobHandle, inheritedHandles);
    }
}

internal interface IProtectionAppContainerChildLauncher
{
    IProtectionBrokerProcess Launch(ProtectionAppContainerChildRequest request);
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
            DeleteProcThreadAttributeList(attributeList);
            Marshal.FreeHGlobal(attributeList);
            attributeList = IntPtr.Zero;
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
