using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;

internal sealed class ProtectionAppContainerProfile : IDisposable
{
    private readonly string userSid;
    private readonly IntPtr userToken;
    private bool disposed;

    private ProtectionAppContainerProfile(string name, string sid, string userSid, IntPtr userToken)
    {
        Name = name;
        AppContainerSid = sid;
        this.userSid = userSid;
        this.userToken = userToken;
    }

    internal string Name { get; private set; }
    internal string AppContainerSid { get; private set; }
    internal string UserSid { get { return userSid; } }

    internal static ProtectionAppContainerProfile Create(string name, string userSid, IntPtr userToken)
    {
        if (String.IsNullOrWhiteSpace(name) || name.IndexOfAny(new[] { '\0', '/', '\\' }) >= 0)
            throw new ArgumentException("The AppContainer profile name is invalid.", "name");
        if (userToken == IntPtr.Zero) throw new ArgumentException("A user token is required.", "userToken");

        var normalizedUserSid = ProtectionUserSid.Validate(userSid);
        IntPtr profileSid = IntPtr.Zero;
        try
        {
            using (var identity = new WindowsIdentity(userToken))
            using (identity.Impersonate())
            {
                if (identity.User == null || !String.Equals(identity.User.Value, normalizedUserSid, StringComparison.Ordinal))
                    throw new UnauthorizedAccessException("The interactive user token does not match the authenticated client.");
                var result = CreateAppContainerProfileNative(name, "ClaudeEnv protected Claude", 
                    "ClaudeEnv fail-closed Claude Code network profile", IntPtr.Zero, 0, out profileSid);
                if (result != 0) Marshal.ThrowExceptionForHR(result);
            }

            if (profileSid == IntPtr.Zero)
                throw new InvalidOperationException("Windows did not return an AppContainer SID.");
            var sid = new SecurityIdentifier(profileSid).Value;
            return new ProtectionAppContainerProfile(name, sid, normalizedUserSid, userToken);
        }
        finally
        {
            if (profileSid != IntPtr.Zero) FreeSid(profileSid);
        }
    }

    public void Dispose()
    {
        if (disposed) return;
        disposed = true;
    }

    [DllImport("userenv.dll", EntryPoint = "CreateAppContainerProfile", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int CreateAppContainerProfileNative(string appContainerName, string displayName,
        string description, IntPtr capabilities, uint capabilityCount, out IntPtr appContainerSid);

    [DllImport("advapi32.dll")]
    private static extern IntPtr FreeSid(IntPtr sid);
}
