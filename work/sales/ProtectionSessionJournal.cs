using System;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;

internal sealed class ProtectionSessionJournal
{
    private const string Version = "ClaudeEnv-Protected-Session-v2";
    private const int MaximumLength = 4096;
    private static readonly UTF8Encoding StrictUtf8 = new UTF8Encoding(false, true);
    private static readonly Regex ProfileNamePattern = new Regex(@"\AClaudeEnv\.[0-9a-f]{32}\z",
        RegexOptions.CultureInvariant);

    internal WindowsWfpPolicyIdentity Identity { get; private set; }
    internal string AppContainerProfileName { get; private set; }
    internal string UserSid { get; private set; }

    private ProtectionSessionJournal(WindowsWfpPolicyIdentity identity, string appContainerProfileName, string userSid)
    {
        Identity = identity;
        AppContainerProfileName = appContainerProfileName;
        UserSid = userSid;
    }

    internal static string Serialize(WindowsWfpPolicyIdentity identity, string appContainerProfileName, string userSid)
    {
        Validate(identity, appContainerProfileName, userSid);
        var lines = new[] {
            Version,
            identity.RunId.ToString("D"),
            identity.ProviderKey.ToString("D"),
            identity.SublayerKey.ToString("D"),
            identity.AppContainerSid,
            identity.AdapterPort.ToString(CultureInfo.InvariantCulture),
            identity.DynamicPermitFilterKey.ToString("D"),
            identity.PersistentFilterKeys[0].ToString("D"),
            identity.PersistentFilterKeys[1].ToString("D"),
            identity.PersistentFilterKeys[2].ToString("D"),
            identity.PersistentFilterKeys[3].ToString("D"),
            Convert.ToBase64String(StrictUtf8.GetBytes(appContainerProfileName)),
            new SecurityIdentifier(userSid).Value
        };
        var contents = String.Join("\n", lines) + "\n";
        if (StrictUtf8.GetByteCount(contents) > MaximumLength)
            throw new InvalidDataException("The protected session recovery journal is too large.");
        return contents;
    }

    internal static ProtectionSessionJournal Parse(string contents)
    {
        try
        {
            if (String.IsNullOrEmpty(contents) || StrictUtf8.GetByteCount(contents) > MaximumLength ||
                contents.IndexOf('\r') >= 0 || !contents.EndsWith("\n", StringComparison.Ordinal))
                throw InvalidJournal();

            var lines = contents.Split('\n');
            if (lines.Length != 14 || lines[13].Length != 0 || lines[0] != Version)
                throw InvalidJournal();

            var runId = ParseGuid(lines[1]);
            var providerKey = ParseGuid(lines[2]);
            var sublayerKey = ParseGuid(lines[3]);
            SecurityIdentifier sid;
            try { sid = new SecurityIdentifier(lines[4]); }
            catch (ArgumentException) { throw InvalidJournal(); }
            if (!String.Equals(sid.Value, lines[4], StringComparison.Ordinal)) throw InvalidJournal();

            int adapterPort;
            if (!Int32.TryParse(lines[5], NumberStyles.None, CultureInfo.InvariantCulture, out adapterPort) ||
                adapterPort < 1 || adapterPort > UInt16.MaxValue ||
                !String.Equals(adapterPort.ToString(CultureInfo.InvariantCulture), lines[5], StringComparison.Ordinal))
                throw InvalidJournal();

            var identity = new WindowsWfpPolicyIdentity {
                RunId = runId,
                ProviderKey = providerKey,
                SublayerKey = sublayerKey,
                AppContainerSid = sid.Value,
                AdapterPort = adapterPort,
                DynamicPermitFilterKey = ParseGuid(lines[6]),
                PersistentFilterKeys = new[] {
                    ParseGuid(lines[7]), ParseGuid(lines[8]), ParseGuid(lines[9]), ParseGuid(lines[10])
                }
            };

            byte[] profileBytes;
            try { profileBytes = Convert.FromBase64String(lines[11]); }
            catch (FormatException) { throw InvalidJournal(); }
            if (!String.Equals(Convert.ToBase64String(profileBytes), lines[11], StringComparison.Ordinal))
                throw InvalidJournal();
            var profileName = StrictUtf8.GetString(profileBytes);
            SecurityIdentifier userSid;
            try { userSid = new SecurityIdentifier(lines[12]); }
            catch (ArgumentException) { throw InvalidJournal(); }
            if (!String.Equals(userSid.Value, lines[12], StringComparison.Ordinal)) throw InvalidJournal();
            Validate(identity, profileName, userSid.Value);
            return new ProtectionSessionJournal(identity, profileName, userSid.Value);
        }
        catch (InvalidDataException) { throw; }
        catch (Exception error)
        {
            if (!(error is ArgumentException) && !(error is FormatException) &&
                !(error is DecoderFallbackException) && !(error is OverflowException)) throw;
            throw InvalidJournal();
        }
    }

    private static Guid ParseGuid(string value)
    {
        Guid parsed;
        if (!Guid.TryParseExact(value, "D", out parsed) ||
            !String.Equals(parsed.ToString("D"), value, StringComparison.Ordinal))
            throw InvalidJournal();
        return parsed;
    }

    private static void Validate(WindowsWfpPolicyIdentity identity, string profileName, string userSid)
    {
        try { WindowsWfpPolicySession.ValidateRecoveryIdentity(identity); }
        catch (ArgumentException) { throw InvalidJournal(); }
        if (identity == null || String.IsNullOrEmpty(profileName) || !ProfileNamePattern.IsMatch(profileName))
            throw InvalidJournal();
        try { ProtectionUserSid.Validate(userSid); }
        catch (ArgumentException) { throw InvalidJournal(); }

        IntPtr derivedSid;
        var result = DeriveAppContainerSidFromAppContainerName(profileName, out derivedSid);
        if (result < 0) Marshal.ThrowExceptionForHR(result);
        try
        {
            var derived = new SecurityIdentifier(derivedSid).Value;
            if (!String.Equals(derived, identity.AppContainerSid, StringComparison.Ordinal)) throw InvalidJournal();
        }
        finally { FreeSid(derivedSid); }
    }

    private static InvalidDataException InvalidJournal()
    {
        return new InvalidDataException("The protected session recovery journal is invalid.");
    }

    [DllImport("userenv.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int DeriveAppContainerSidFromAppContainerName(string name, out IntPtr appContainerSid);

    [DllImport("advapi32.dll")]
    private static extern IntPtr FreeSid(IntPtr sid);
}
