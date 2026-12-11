using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

internal sealed class ProtectionSessionJournalStore
{
    private sealed class JournalEntry
    {
        internal string Path;
        internal string Contents;
        internal ProtectionSessionJournal Journal;
    }

    private static readonly object Sync = new object();
    private static readonly SecurityIdentifier Administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier SystemAccount = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier TrustedInstaller = new SecurityIdentifier("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");
    private readonly string root;
    private readonly bool fixture;

    private ProtectionSessionJournalStore(string root, bool fixture)
    {
        if (String.IsNullOrWhiteSpace(root)) throw new ArgumentException("The protected session journal root is required.", "root");
        this.root = Path.GetFullPath(root);
        this.fixture = fixture;
    }

    internal static ProtectionSessionJournalStore CreateProduction()
    {
        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        if (String.IsNullOrWhiteSpace(programData)) throw new InvalidOperationException("Windows ProgramData is unavailable.");
        return new ProtectionSessionJournalStore(Path.Combine(programData, "ClaudeEnvProtection", "Sessions"), false);
    }

#if PROTECTION_SERVICE_INSTALL_TESTS
    internal static ProtectionSessionJournalStore CreateFixture(string root)
    {
        return new ProtectionSessionJournalStore(root, true);
    }
#endif

    internal void Write(WindowsWfpPolicyIdentity identity, string appContainerProfileName, string userSid)
    {
        var contents = ProtectionSessionJournal.Serialize(identity, appContainerProfileName, userSid);
        var destination = JournalPath(identity.RunId);
        lock (Sync)
        {
            EnsureRoot(true);
            var matchingTemporaries = FindTemporaryJournals(identity.RunId);
            if (File.Exists(destination))
            {
                AssertJournalFile(destination);
                var existing = ReadFile(destination);
                if (!String.Equals(existing, contents, StringComparison.Ordinal))
                    throw new InvalidOperationException("A different protected session journal already owns this run identifier.");
                foreach (var temporary in matchingTemporaries)
                {
                    if (!String.Equals(temporary.Contents, contents, StringComparison.Ordinal))
                        throw new InvalidOperationException("A different interrupted journal already owns this run identifier.");
                    File.Delete(temporary.Path);
                }
                return;
            }

            if (matchingTemporaries.Count > 0)
            {
                foreach (var temporary in matchingTemporaries)
                    if (!String.Equals(temporary.Contents, contents, StringComparison.Ordinal))
                        throw new InvalidOperationException("A different interrupted journal already owns this run identifier.");
                File.Move(matchingTemporaries[0].Path, destination);
                foreach (var temporary in matchingTemporaries.Skip(1)) File.Delete(temporary.Path);
                return;
            }

            var temporaryPath = Path.Combine(root, identity.RunId.ToString("N") + "." + Guid.NewGuid().ToString("N") + ".tmp");
            try
            {
                var bytes = new UTF8Encoding(false, true).GetBytes(contents);
                using (var stream = new FileStream(temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                    4096, FileOptions.WriteThrough))
                {
                    stream.Write(bytes, 0, bytes.Length);
                    stream.Flush(true);
                }
                if (!fixture) RestrictFile(temporaryPath);
                File.Move(temporaryPath, destination);
            }
            finally
            {
                if (File.Exists(temporaryPath)) File.Delete(temporaryPath);
            }
        }
    }

    internal IEnumerable<ProtectionSessionJournal> ReadAll()
    {
        lock (Sync)
        {
            if (!EnsureRoot(false)) return new ProtectionSessionJournal[0];
            var entries = Directory.GetFileSystemEntries(root, "*", SearchOption.TopDirectoryOnly);
            Array.Sort(entries, StringComparer.Ordinal);
            var journals = new Dictionary<Guid, JournalEntry>();
            foreach (var path in entries)
            {
                if (Directory.Exists(path))
                    throw new InvalidDataException("The protected session journal directory contains an unexpected subdirectory.");
                AssertJournalFile(path);
                var journal = ProtectionSessionJournal.Parse(ReadFile(path));
                var fileName = Path.GetFileName(path);
                if (fileName.EndsWith(".session", StringComparison.Ordinal))
                {
                    if (!String.Equals(fileName, journal.Identity.RunId.ToString("N") + ".session", StringComparison.Ordinal))
                        throw new InvalidDataException("A protected session journal filename does not match its run identifier.");
                }
                else if (fileName.EndsWith(".tmp", StringComparison.Ordinal))
                {
                    Guid fileRunId;
                    if (!TryReadTemporaryRunId(fileName, out fileRunId) || fileRunId != journal.Identity.RunId)
                        throw new InvalidDataException("An interrupted protected session journal filename does not match its run identifier.");
                }
                else
                {
                    throw new InvalidDataException("The protected session journal directory contains an unknown file.");
                }

                JournalEntry existing;
                if (journals.TryGetValue(journal.Identity.RunId, out existing))
                {
                    if (!String.Equals(existing.Contents, ReadFile(path), StringComparison.Ordinal))
                        throw new InvalidDataException("Conflicting recovery records use the same protected session run identifier.");
                }
                else
                {
                    journals.Add(journal.Identity.RunId, new JournalEntry { Path = path, Contents = ReadFile(path), Journal = journal });
                }
            }
            return journals.Values.OrderBy(entry => entry.Journal.Identity.RunId).Select(entry => entry.Journal).ToArray();
        }
    }

    internal void Delete(WindowsWfpPolicyIdentity identity, string appContainerProfileName, string userSid)
    {
        if (identity == null) throw new ArgumentNullException("identity");
        var path = JournalPath(identity.RunId);
        lock (Sync)
        {
            if (!EnsureRoot(false)) return;
            var expected = ProtectionSessionJournal.Serialize(identity, appContainerProfileName, userSid);
            var ownedPaths = new List<string>();
            if (File.Exists(path))
            {
                AssertJournalFile(path);
                var existing = ReadFile(path);
                if (!String.Equals(expected, existing, StringComparison.Ordinal))
                    throw new InvalidOperationException("The protected session journal changed during recovery.");
                ownedPaths.Add(path);
            }
            foreach (var temporary in FindTemporaryJournals(identity.RunId))
            {
                if (!String.Equals(expected, temporary.Contents, StringComparison.Ordinal))
                    throw new InvalidOperationException("An interrupted journal changed during recovery.");
                ownedPaths.Add(temporary.Path);
            }
            foreach (var ownedPath in ownedPaths) File.Delete(ownedPath);
        }
    }

    private bool EnsureRoot(bool create)
    {
        if (fixture)
        {
            if (create && !Directory.Exists(root)) Directory.CreateDirectory(root);
            return Directory.Exists(root);
        }

        var programData = Path.GetFullPath(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
        var productRoot = Path.Combine(programData, "ClaudeEnvProtection");
        if (!String.Equals(root, Path.Combine(productRoot, "Sessions"), StringComparison.Ordinal))
            throw new InvalidOperationException("The protected session journal path is not fixed to the ClaudeEnv recovery root.");
        var programDataDirectory = new DirectoryInfo(programData);
        for (var parent = programDataDirectory; parent != null; parent = parent.Parent)
        {
            if (!CheckDirectory(parent.FullName)) throw new InvalidOperationException("Windows ProgramData is unavailable.");
            AssertProtectedJournalAncestor(new RawSecurityDescriptor(
                parent.GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner).GetSecurityDescriptorBinaryForm(), 0));
        }

        if (!Directory.Exists(productRoot))
        {
            if (!create) return false;
            Directory.CreateDirectory(productRoot, RestrictedDirectorySecurity());
        }
        AssertRestrictedDirectory(productRoot);

        if (!Directory.Exists(root))
        {
            if (!create) return false;
            Directory.CreateDirectory(root, RestrictedDirectorySecurity());
        }
        AssertRestrictedDirectory(root);
        return true;
    }

    private static DirectorySecurity RestrictedDirectorySecurity()
    {
        var security = new DirectorySecurity();
        security.SetOwner(SystemAccount);
        security.SetAccessRuleProtection(true, false);
        var inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        security.AddAccessRule(new FileSystemAccessRule(SystemAccount, FileSystemRights.FullControl, inherit,
            PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(Administrators, FileSystemRights.FullControl, inherit,
            PropagationFlags.None, AccessControlType.Allow));
        return security;
    }

    private static void AssertRestrictedDirectory(string path)
    {
        if (!CheckDirectory(path)) throw new InvalidOperationException("The protected session journal directory has an unexpected filesystem type.");
        var security = Directory.GetAccessControl(path, AccessControlSections.Access | AccessControlSections.Owner);
        var descriptor = new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0);
        if (descriptor.DiscretionaryAcl == null || !SystemAccount.Equals(descriptor.Owner) || !security.AreAccessRulesProtected)
            throw new InvalidOperationException("The protected session journal directory is not owned and protected by LocalSystem.");
        var rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier));
        foreach (FileSystemAccessRule rule in rules)
        {
            var sid = (SecurityIdentifier)rule.IdentityReference;
            if (rule.AccessControlType != AccessControlType.Allow ||
                (!SystemAccount.Equals(sid) && !Administrators.Equals(sid)))
                throw new InvalidOperationException("The protected session journal directory grants access to an unexpected identity.");
        }
        if (rules.Count != 2) throw new InvalidOperationException("The protected session journal directory ACL is not exact.");
    }

    private static void RestrictFile(string path)
    {
        var security = File.GetAccessControl(path, AccessControlSections.Access | AccessControlSections.Owner);
        security.SetOwner(SystemAccount);
        security.SetAccessRuleProtection(true, false);
        security.AddAccessRule(new FileSystemAccessRule(SystemAccount, FileSystemRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(Administrators, FileSystemRights.FullControl, AccessControlType.Allow));
        File.SetAccessControl(path, security);
        var descriptor = new RawSecurityDescriptor(File.GetAccessControl(path,
            AccessControlSections.Access | AccessControlSections.Owner).GetSecurityDescriptorBinaryForm(), 0);
        if (descriptor.DiscretionaryAcl == null || !SystemAccount.Equals(descriptor.Owner))
            throw new InvalidOperationException("The protected session journal file ACL could not be secured.");
    }

    private void AssertJournalFile(string path)
    {
        if (!fixture) RestrictReadFile(path);
        else if (!CheckFile(path)) throw new InvalidDataException("A protected session journal is not a regular file.");
    }

    private static void RestrictReadFile(string path)
    {
        if (!CheckFile(path)) throw new InvalidDataException("A protected session journal is not a regular file.");
        var security = File.GetAccessControl(path, AccessControlSections.Access | AccessControlSections.Owner);
        var descriptor = new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0);
        if (descriptor.DiscretionaryAcl == null || !SystemAccount.Equals(descriptor.Owner) || !security.AreAccessRulesProtected)
            throw new InvalidDataException("A protected session journal has an unexpected owner or ACL.");
        var rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier));
        foreach (FileSystemAccessRule rule in rules)
        {
            var sid = (SecurityIdentifier)rule.IdentityReference;
            if (rule.AccessControlType != AccessControlType.Allow ||
                (!SystemAccount.Equals(sid) && !Administrators.Equals(sid)))
                throw new InvalidDataException("A protected session journal grants access to an unexpected identity.");
        }
        if (rules.Count != 2) throw new InvalidDataException("A protected session journal ACL is not exact.");
    }

    private string ReadFile(string path)
    {
        if (fixture && !CheckFile(path)) throw new InvalidDataException("A protected session journal is not a regular file.");
        using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            if (stream.Length > 4096) throw new InvalidDataException("A protected session journal is too large.");
            using (var reader = new StreamReader(stream, new UTF8Encoding(false, true), false))
                return reader.ReadToEnd();
        }
    }

    private List<JournalEntry> FindTemporaryJournals(Guid runId)
    {
        var prefix = runId.ToString("N") + ".";
        var paths = Directory.GetFiles(root, prefix + "*.tmp", SearchOption.TopDirectoryOnly);
        var entries = new List<JournalEntry>(paths.Length);
        foreach (var path in paths)
        {
            AssertJournalFile(path);
            Guid fileRunId;
            if (!TryReadTemporaryRunId(Path.GetFileName(path), out fileRunId) || fileRunId != runId)
                throw new InvalidDataException("An interrupted protected session journal filename is malformed.");
            var contents = ReadFile(path);
            var journal = ProtectionSessionJournal.Parse(contents);
            if (journal.Identity.RunId != runId)
                throw new InvalidDataException("An interrupted protected session journal has a different run identifier.");
            entries.Add(new JournalEntry { Path = path, Contents = contents, Journal = journal });
        }
        return entries;
    }

    private static bool TryReadTemporaryRunId(string fileName, out Guid runId)
    {
        runId = Guid.Empty;
        if (String.IsNullOrEmpty(fileName) || !fileName.EndsWith(".tmp", StringComparison.Ordinal)) return false;
        var parts = fileName.Split('.');
        Guid nonce;
        return parts.Length == 3 && Guid.TryParseExact(parts[0], "N", out runId) &&
            String.Equals(runId.ToString("N"), parts[0], StringComparison.Ordinal) &&
            Guid.TryParseExact(parts[1], "N", out nonce) &&
            String.Equals(nonce.ToString("N"), parts[1], StringComparison.Ordinal);
    }

    private string JournalPath(Guid runId)
    {
        if (runId == Guid.Empty) throw new ArgumentException("A protected session run identifier is required.", "runId");
        return Path.Combine(root, runId.ToString("N") + ".session");
    }

    private static bool CheckDirectory(string path)
    {
        if (!Directory.Exists(path)) return false;
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            throw new InvalidOperationException("The protected session journal path contains a reparse point.");
        return true;
    }

    private static bool CheckFile(string path)
    {
        if (!File.Exists(path)) return false;
        var attributes = File.GetAttributes(path);
        if ((attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
            throw new InvalidDataException("A protected session journal is not a regular file.");
        return true;
    }

    internal static void AssertProtectedJournalAncestor(RawSecurityDescriptor descriptor)
    {
        if (descriptor == null || descriptor.DiscretionaryAcl == null ||
            (!TrustedOwner(descriptor.Owner) && !TrustedInstaller.Equals(descriptor.Owner)))
            throw new InvalidOperationException("A protected session journal ancestor has an untrusted owner or access control list.");
        const FileSystemRights replacementRights = FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles |
            FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
        const int GenericAll = unchecked((int)0x10000000);
        foreach (GenericAce entry in descriptor.DiscretionaryAcl)
        {
            var rule = entry as QualifiedAce;
            if (rule != null && rule.AceQualifier == AceQualifier.AccessAllowed &&
                (rule.AceFlags & AceFlags.InheritOnly) == 0 &&
                !TrustedOwner(rule.SecurityIdentifier) && !TrustedInstaller.Equals(rule.SecurityIdentifier) &&
                (rule.AccessMask & ((int)replacementRights | GenericAll)) != 0)
                throw new InvalidOperationException("A protected session journal ancestor permits untrusted replacement of the recovery directory.");
        }
    }

    private static bool TrustedOwner(SecurityIdentifier sid)
    {
        return SystemAccount.Equals(sid) || Administrators.Equals(sid);
    }
}
