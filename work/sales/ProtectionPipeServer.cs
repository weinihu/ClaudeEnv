using System;
using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

internal static class ProtectionPipeServer
{
    private const string UiPrefix = "ClaudeEnv-UI-";
    private const string BrokerPrefix = "ClaudeEnv-Broker-";
    internal const string BootstrapPipeName = "ClaudeEnv-Control-v1";
    private const uint PipeAccessDuplex = 0x00000003;
    private const uint FileFlagFirstPipeInstance = 0x00080000;
    private const uint FileFlagOverlapped = 0x40000000;
    private const uint PipeRejectRemoteClients = 0x00000008;

    internal static string CreateUiPipeName() { return CreatePipeName(UiPrefix); }
    internal static string CreateBrokerPipeName() { return CreatePipeName(BrokerPrefix); }

    internal static NamedPipeServerStream CreateUiPipeServer(string pipeName, string logonSid)
    {
        return CreatePipeServer(UiPrefix, pipeName, logonSid);
    }

    internal static NamedPipeServerStream CreateBrokerPipeServer(string pipeName, string logonSid)
    {
        return CreatePipeServer(BrokerPrefix, pipeName, logonSid);
    }

    internal static NamedPipeServerStream CreateBootstrapPipeServer()
    {
        var interactiveSid = new SecurityIdentifier(WellKnownSidType.InteractiveSid, null);
        return CreateRestrictedPipeServer(BootstrapPipeName, interactiveSid, true);
    }

    internal static NamedPipeServerStream CreateBootstrapPipeServer(bool firstInstance)
    {
        var interactiveSid = new SecurityIdentifier(WellKnownSidType.InteractiveSid, null);
        return CreateRestrictedPipeServer(BootstrapPipeName, interactiveSid, firstInstance);
    }

    private static string CreatePipeName(string prefix)
    {
        var randomBytes = new byte[32];
        using (var random = RandomNumberGenerator.Create()) random.GetBytes(randomBytes);
        return prefix + BitConverter.ToString(randomBytes).Replace("-", String.Empty).ToLowerInvariant();
    }

    private static NamedPipeServerStream CreatePipeServer(string prefix, string pipeName, string logonSid)
    {
        if (pipeName == null || !Regex.IsMatch(pipeName, @"\A" + prefix + @"[0-9a-f]{64}\z"))
            throw new ArgumentException("The control pipe name is invalid.", "pipeName");

        if (String.IsNullOrEmpty(logonSid) || logonSid.IndexOf('\0') >= 0)
            throw new ArgumentException("A Windows logon SID is required.", "logonSid");
        var client = new SecurityIdentifier(logonSid);
        if (!client.IsWellKnown(WellKnownSidType.LogonIdsSid))
            throw new ArgumentException("A Windows logon SID is required.", "logonSid");

        return CreateRestrictedPipeServer(pipeName, client, true);
    }

    private static NamedPipeServerStream CreateRestrictedPipeServer(string pipeName, SecurityIdentifier client, bool firstInstance)
    {
        var security = new PipeSecurity();
        security.SetAccessRuleProtection(true, false);
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl, AccessControlType.Allow));
        // Generic write includes FILE_CREATE_PIPE_INSTANCE. Grant the individual client rights.
        security.AddAccessRule(new PipeAccessRule(client, PipeAccessRights.ReadWrite | PipeAccessRights.Synchronize,
            AccessControlType.Allow));

        var descriptor = GCHandle.Alloc(security.GetSecurityDescriptorBinaryForm(), GCHandleType.Pinned);
        SafePipeHandle pipe;
        try
        {
            var attributes = new SecurityAttributes
            {
                Length = Marshal.SizeOf(typeof(SecurityAttributes)),
                SecurityDescriptor = descriptor.AddrOfPinnedObject(),
                InheritHandle = false
            };
            // Byte transmission, byte reads, and blocking semantics all use zero mode bits.
            var openMode = PipeAccessDuplex | FileFlagOverlapped | (firstInstance ? FileFlagFirstPipeInstance : 0u);
            pipe = CreateNamedPipe(@"\\.\pipe\" + pipeName,
                openMode, PipeRejectRemoteClients,
                1, 0, 0, 0, ref attributes);
            if (pipe.IsInvalid)
            {
                var error = Marshal.GetLastWin32Error();
                pipe.Dispose();
                throw new Win32Exception(error, "Cannot create the protected control pipe.");
            }
        }
        finally { descriptor.Free(); }

        try { return new NamedPipeServerStream(PipeDirection.InOut, true, false, pipe); }
        catch
        {
            pipe.Dispose();
            throw;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        internal int Length;
        internal IntPtr SecurityDescriptor;
        [MarshalAs(UnmanagedType.Bool)]
        internal bool InheritHandle;
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateNamedPipeW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafePipeHandle CreateNamedPipe(string name, uint openMode, uint pipeMode,
        uint maximumInstances, uint outputBufferSize, uint inputBufferSize, uint timeout, ref SecurityAttributes attributes);
}
