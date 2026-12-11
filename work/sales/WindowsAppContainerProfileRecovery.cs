using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Principal;

internal static class ProtectionUserSid
{
    internal static string Validate(string value)
    {
        SecurityIdentifier sid;
        try { sid = new SecurityIdentifier(value); }
        catch (ArgumentException) { throw new ArgumentException("A Windows user account SID is required.", "value"); }
        var parts = sid.Value.Split('-');
        var activeDirectory = parts.Length == 8 && parts[0] == "S" && parts[1] == "1" && parts[2] == "5" && parts[3] == "21";
        var entraId = parts.Length == 8 && parts[0] == "S" && parts[1] == "1" && parts[2] == "12" && parts[3] == "1";
        if ((!activeDirectory && !entraId) || !String.Equals(sid.Value, value, StringComparison.Ordinal))
            throw new ArgumentException("A canonical Windows user account SID is required.", "value");
        return sid.Value;
    }
}

internal sealed class ProtectionProfileSession : IDisposable
{
    private readonly IntPtr userToken;
    private readonly Action<string> fixtureDelete;
    private bool disposed;

    internal string UserSid { get; private set; }

    private ProtectionProfileSession(string userSid, IntPtr userToken, Action<string> fixtureDelete)
    {
        UserSid = ProtectionUserSid.Validate(userSid);
        this.userToken = userToken;
        this.fixtureDelete = fixtureDelete;
    }

    internal static ProtectionProfileSession FromUserToken(IntPtr userToken)
    {
        if (userToken == IntPtr.Zero) throw new ArgumentException("A Windows user token is required.", "userToken");
        using (var identity = new WindowsIdentity(userToken))
        {
            if (identity.User == null) throw new UnauthorizedAccessException("A Windows session token has no user SID.");
            return new ProtectionProfileSession(identity.User.Value, userToken, null);
        }
    }

#if PROTECTION_SERVICE_INSTALL_TESTS
    internal static ProtectionProfileSession CreateFixture(string userSid, Action<string> delete)
    {
        if (delete == null) throw new ArgumentNullException("delete");
        return new ProtectionProfileSession(userSid, IntPtr.Zero, delete);
    }
#endif

    internal void DeleteAppContainerProfile(string profileName)
    {
        if (disposed) throw new ObjectDisposedException("ProtectionProfileSession");
        if (fixtureDelete != null)
        {
            fixtureDelete(profileName);
            return;
        }

        using (var identity = new WindowsIdentity(userToken))
        using (identity.Impersonate())
        {
            var result = DeleteAppContainerProfileNative(profileName);
            if (result < 0) Marshal.ThrowExceptionForHR(result);
        }
    }

    public void Dispose()
    {
        if (disposed) return;
        disposed = true;
        if (userToken != IntPtr.Zero) CloseHandle(userToken);
    }

    [DllImport("userenv.dll", EntryPoint = "DeleteAppContainerProfile", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int DeleteAppContainerProfileNative(string profileName);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);
}

internal static class WindowsAppContainerProfileRecovery
{
    private static readonly object TcbPrivilegeSync = new object();
    private const int WtsActive = 0;
    private const int WtsDisconnected = 4;
    private const int ErrorNoToken = 1008;
    private const int ErrorNotAllAssigned = 1300;
    private const uint TokenAdjustPrivileges = 0x0020;
    private const uint TokenQuery = 0x0008;
    private const uint SePrivilegeEnabled = 0x00000002;

    private sealed class TcbPrivilegeScope : IDisposable
    {
        private readonly IntPtr token;
        private readonly TokenPrivileges previous;

        internal TcbPrivilegeScope()
        {
            using (var current = WindowsIdentity.GetCurrent())
            {
                if (current.User == null || !current.User.IsWellKnown(WellKnownSidType.LocalSystemSid))
                    throw new UnauthorizedAccessException("AppContainer profile recovery requires the LocalSystem service account.");
            }

            if (!OpenProcessToken(GetCurrentProcess(), TokenAdjustPrivileges | TokenQuery, out token))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot open the protection service token.");

            try
            {
                Luid privilege;
                if (!LookupPrivilegeValue(null, "SeTcbPrivilege", out privilege))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot look up the required service privilege.");

                var requested = new TokenPrivileges {
                    Count = 1,
                    Privilege = new LuidAndAttributes { Luid = privilege, Attributes = SePrivilegeEnabled }
                };
                int previousLength;
                if (!AdjustTokenPrivileges(token, false, ref requested, Marshal.SizeOf(typeof(TokenPrivileges)),
                    out previous, out previousLength))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot enable the required service privilege.");
                var privilegeStatus = Marshal.GetLastWin32Error();
                if (privilegeStatus == ErrorNotAllAssigned || previous.Count > 1 ||
                    (previous.Count == 1 && (previous.Privilege.Luid.LowPart != privilege.LowPart ||
                    previous.Privilege.Luid.HighPart != privilege.HighPart)))
                    throw new UnauthorizedAccessException("The LocalSystem token does not contain SeTcbPrivilege.");
            }
            catch (Exception failure)
            {
                Exception restoreFailure = null;
                if (previous.Count > 0)
                {
                    try { RestorePreviousPrivileges(); }
                    catch (Exception error) { restoreFailure = error; }
                }
                CloseHandle(token);
                if (restoreFailure != null)
                    throw new AggregateException("Service privilege validation and restoration both failed.", failure, restoreFailure);
                throw;
            }
        }

        public void Dispose()
        {
            try
            {
                RestorePreviousPrivileges();
            }
            finally { CloseHandle(token); }
        }

        private void RestorePreviousPrivileges()
        {
            if (previous.Count == 0) return;
            int ignoredLength;
            var restore = previous;
            if (!AdjustTokenPrivileges(token, false, ref restore, 0, IntPtr.Zero, out ignoredLength))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot restore the service token privileges.");
            if (Marshal.GetLastWin32Error() == ErrorNotAllAssigned)
                throw new UnauthorizedAccessException("The service token privilege state could not be restored.");
        }
    }

    internal static bool TryDelete(string userSid, string profileName, IEnumerable<ProtectionProfileSession> sessions)
    {
        if (String.IsNullOrWhiteSpace(userSid)) throw new ArgumentException("A profile owner SID is required.", "userSid");
        if (String.IsNullOrWhiteSpace(profileName)) throw new ArgumentException("An AppContainer profile name is required.", "profileName");
        if (sessions == null) throw new ArgumentNullException("sessions");

        var expectedSid = ProtectionUserSid.Validate(userSid);

        var ownedSessions = sessions.ToArray();
        try
        {
            var matching = ownedSessions.FirstOrDefault(session => session != null &&
                String.Equals(session.UserSid, expectedSid, StringComparison.Ordinal));
            if (matching == null) return false;
            matching.DeleteAppContainerProfile(profileName);
            return true;
        }
        finally
        {
            foreach (var session in ownedSessions)
                if (session != null) session.Dispose();
        }
    }

    internal static bool TryDelete(string userSid, string profileName)
    {
        lock (TcbPrivilegeSync)
        {
            using (new TcbPrivilegeScope())
                return TryDelete(userSid, profileName, EnumerateInteractiveSessions());
        }
    }

    private static IEnumerable<ProtectionProfileSession> EnumerateInteractiveSessions()
    {
        IntPtr sessionBuffer;
        int sessionCount;
        if (!WTSEnumerateSessions(IntPtr.Zero, 0, 1, out sessionBuffer, out sessionCount))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot enumerate Windows user sessions for AppContainer recovery.");

        var sessions = new List<ProtectionProfileSession>();
        try
        {
            var entrySize = Marshal.SizeOf(typeof(WtsSessionInfo));
            for (var index = 0; index < sessionCount; index++)
            {
                var entry = (WtsSessionInfo)Marshal.PtrToStructure(IntPtr.Add(sessionBuffer, index * entrySize), typeof(WtsSessionInfo));
                if (entry.SessionId == 0 || (entry.State != WtsActive && entry.State != WtsDisconnected)) continue;

                IntPtr token;
                if (!WTSQueryUserToken(entry.SessionId, out token))
                {
                    var error = Marshal.GetLastWin32Error();
                    if (error == ErrorNoToken) continue;
                    throw new Win32Exception(error, "Cannot query a Windows user token for AppContainer recovery.");
                }
                try
                {
                    sessions.Add(ProtectionProfileSession.FromUserToken(token));
                    token = IntPtr.Zero;
                }
                finally
                {
                    if (token != IntPtr.Zero) CloseHandle(token);
                }
            }
        }
        catch
        {
            foreach (var session in sessions) session.Dispose();
            throw;
        }
        finally { WTSFreeMemory(sessionBuffer); }
        return sessions;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WtsSessionInfo
    {
        internal int SessionId;
        internal IntPtr StationName;
        internal int State;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Luid
    {
        internal uint LowPart;
        internal int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LuidAndAttributes
    {
        internal Luid Luid;
        internal uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TokenPrivileges
    {
        internal uint Count;
        internal LuidAndAttributes Privilege;
    }

    [DllImport("wtsapi32.dll", EntryPoint = "WTSEnumerateSessionsW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WTSEnumerateSessions(IntPtr server, int reserved, int version,
        out IntPtr sessionInfo, out int count);

    [DllImport("wtsapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WTSQueryUserToken(int sessionId, out IntPtr token);

    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr memory);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(IntPtr process, uint desiredAccess, out IntPtr token);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool LookupPrivilegeValue(string systemName, string name, out Luid luid);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAllPrivileges,
        ref TokenPrivileges newState, int bufferLength, out TokenPrivileges previousState, out int returnLength);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAllPrivileges,
        ref TokenPrivileges newState, int bufferLength, IntPtr previousState, out int returnLength);
}
