using System;
using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

internal sealed class ProtectionPipePeerIdentity
{
    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const int TokenLogonSid = 28;
    private const int ErrorInsufficientBuffer = 122;

    internal int PipeClientProcessId { get; private set; }
    internal int OpenedProcessId { get; private set; }
    internal string UserSid { get; private set; }
    internal string LogonSid { get; private set; }
    internal int SessionId { get; private set; }

    internal ProtectionPipePeerIdentity(int pipeClientProcessId, int openedProcessId, string userSid, string logonSid, int sessionId)
    {
        PipeClientProcessId = pipeClientProcessId;
        OpenedProcessId = openedProcessId;
        UserSid = userSid;
        LogonSid = logonSid;
        SessionId = sessionId;
    }

    internal static ProtectionPipePeerIdentity Inspect(NamedPipeServerStream server)
    {
        if (server == null) throw new ArgumentNullException("server");
        if (!server.IsConnected) throw new UnauthorizedAccessException("The control pipe has no connected client.");

        int pipeProcessId;
        if (!GetNamedPipeClientProcessId(server.SafePipeHandle, out pipeProcessId))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot query the control pipe client process.");
        if (pipeProcessId <= 0)
            throw new UnauthorizedAccessException("The control pipe has no local client process.");

        using (var process = OpenProcess(ProcessQueryLimitedInformation, false, pipeProcessId))
        {
            if (process.IsInvalid)
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot open the control pipe client process.");
            int openedProcessId = GetProcessId(process);
            if (openedProcessId != pipeProcessId)
                throw new UnauthorizedAccessException("The control pipe client process identity is inconsistent.");

            string userSid = null;
            string logonSid = null;
            server.RunAsClient(() =>
            {
                using (var identity = WindowsIdentity.GetCurrent(true))
                {
                    if (identity == null || identity.User == null)
                        throw new UnauthorizedAccessException("The control pipe client has no impersonated user SID.");
                    userSid = identity.User.Value;
                    logonSid = ReadLogonSid(identity);
                }
            });
            if (String.IsNullOrEmpty(userSid) || String.IsNullOrEmpty(logonSid))
                throw new UnauthorizedAccessException("The control pipe client token identity is incomplete.");

            int sessionId;
            if (!ProcessIdToSessionId(openedProcessId, out sessionId))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot query the control pipe client session.");
            if (sessionId < 0)
                throw new UnauthorizedAccessException("The control pipe client session is invalid.");
            return new ProtectionPipePeerIdentity(pipeProcessId, openedProcessId, userSid, logonSid, sessionId);
        }
    }

    private static string ReadLogonSid(WindowsIdentity identity)
    {
        int size;
        if (GetTokenInformation(identity.Token, TokenLogonSid, IntPtr.Zero, 0, out size) ||
            Marshal.GetLastWin32Error() != ErrorInsufficientBuffer || size < 2 * IntPtr.Size + sizeof(int))
            throw new UnauthorizedAccessException("Cannot query the control pipe client logon SID.");

        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (!GetTokenInformation(identity.Token, TokenLogonSid, buffer, size, out size))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot read the control pipe client logon SID.");
            if (Marshal.ReadInt32(buffer) != 1)
                throw new UnauthorizedAccessException("The control pipe client token must contain one logon SID.");

            // TOKEN_GROUPS aligns the first SID_AND_ATTRIBUTES pointer after the count.
            var sid = Marshal.ReadIntPtr(buffer, IntPtr.Size);
            if (sid == IntPtr.Zero)
                throw new UnauthorizedAccessException("The control pipe client token has no logon SID.");
            return new SecurityIdentifier(sid).Value;
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out int processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(uint desiredAccess, bool inheritHandle, int processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern int GetProcessId(SafeProcessHandle process);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ProcessIdToSessionId(int processId, out int sessionId);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(IntPtr token, int informationClass,
        IntPtr buffer, int bufferSize, out int size);
}
