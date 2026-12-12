using System;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.ExceptionServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

internal static class ProtectionServiceRecoveryTests
{
    internal static void Run()
    {
        var journalType = typeof(SalesTests).Assembly.GetType("ProtectionSessionJournal", false);
        Check(journalType != null, "production API missing: ProtectionSessionJournal");
        var serialize = RequireMethod(journalType, "Serialize", typeof(string),
            typeof(WindowsWfpPolicyIdentity), typeof(string), typeof(string));
        var parse = RequireMethod(journalType, "Parse", journalType, typeof(string));

        var profileName = "ClaudeEnv." + Guid.NewGuid().ToString("N");
        IntPtr profileSid;
        CreateProfile(profileName, out profileSid);
        try
        {
            var sid = new SecurityIdentifier(profileSid).Value;
            var userSid = WindowsIdentity.GetCurrent().User.Value;
            var identity = WindowsWfpPolicySession.Prepare(sid, 51234);
            var contents = (string)Invoke(serialize, null, identity, profileName, userSid);
            var parsed = Invoke(parse, null, contents);
            var restoredIdentity = (WindowsWfpPolicyIdentity)Property(parsed, "Identity");
            Check(restoredIdentity.RunId == identity.RunId && restoredIdentity.ProviderKey == identity.ProviderKey &&
                restoredIdentity.SublayerKey == identity.SublayerKey && restoredIdentity.AppContainerSid == identity.AppContainerSid &&
                restoredIdentity.AdapterPort == identity.AdapterPort && restoredIdentity.DynamicPermitFilterKey == identity.DynamicPermitFilterKey &&
                restoredIdentity.PersistentFilterKeys.Length == identity.PersistentFilterKeys.Length,
                "journal round trip preserves the exact validated WFP recovery identity");
            for (var index = 0; index < identity.PersistentFilterKeys.Length; index++)
                Check(restoredIdentity.PersistentFilterKeys[index] == identity.PersistentFilterKeys[index],
                    "journal round trip preserves each persistent filter key");
            Check((string)Property(parsed, "AppContainerProfileName") == profileName,
                "journal round trip preserves the AppContainer profile to remove");
            Check((string)Property(parsed, "UserSid") == userSid,
                "journal round trip preserves the Windows user that owns the AppContainer profile");
            Check(contents.IndexOf("\r", StringComparison.Ordinal) < 0 && contents.EndsWith("\n", StringComparison.Ordinal),
                "journal format uses canonical LF records and a final newline");

            Expect<System.IO.InvalidDataException>(() => Invoke(parse, null, contents + "extra\n"),
                "journal rejects appended records");
            Expect<System.IO.InvalidDataException>(() => Invoke(parse, null, contents.Replace(identity.AppContainerSid,
                "S-1-15-2-1-2-3-4-5-6-7")), "journal rejects a profile/SID mismatch");
            var encodedProfile = Convert.ToBase64String(Encoding.UTF8.GetBytes(profileName));
            var invalidProfile = Convert.ToBase64String(Encoding.UTF8.GetBytes("ClaudeEnv.Untrusted"));
            Expect<System.IO.InvalidDataException>(() => Invoke(parse, null, contents.Replace(encodedProfile, invalidProfile)),
                "journal rejects an invalid profile name");
            Expect<System.IO.InvalidDataException>(() => Invoke(parse, null, contents.Replace(identity.RunId.ToString("D"),
                Guid.Empty.ToString("D"))), "journal rejects an empty run identity");
            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null).Value;
            Expect<System.IO.InvalidDataException>(() => Invoke(parse, null, contents.Replace(userSid, systemSid)),
                "journal rejects a service identity as the profile owner");
            Expect<System.IO.InvalidDataException>(() => Invoke(parse, null, contents.Replace("\n", "\r\n")),
                "journal rejects noncanonical line endings");
            Expect<System.IO.InvalidDataException>(() => Invoke(parse, null, new string('x', 4097)),
                "journal rejects oversized recovery records");
            TestRecoveryOrder(parsed, parse, contents, userSid);
            TestJournalStore(journalType, identity, profileName, userSid, contents);
            TestProfileOwnerSession(userSid, profileName);
            TestProgramDataAncestors();
        }
        finally
        {
            FreeSid(profileSid);
            DeleteProfile(profileName);
        }
    }

    private static void TestProfileOwnerSession(string userSid, string profileName)
    {
        var assembly = typeof(SalesTests).Assembly;
        var ownerSidType = assembly.GetType("ProtectionUserSid", false);
        var sessionType = assembly.GetType("ProtectionProfileSession", false);
        var recoveryType = assembly.GetType("WindowsAppContainerProfileRecovery", false);
        Check(ownerSidType != null && sessionType != null && recoveryType != null,
            "production API missing: user-token AppContainer profile recovery");
        var validateUserSid = RequireMethod(ownerSidType, "Validate", typeof(string), typeof(string));
        var entraUserSid = "S-1-12-1-101-202-303-404";
        Check((string)Invoke(validateUserSid, null, entraUserSid) == entraUserSid,
            "user SID validation accepts Microsoft Entra ID accounts");
        Expect<ArgumentException>(() => Invoke(validateUserSid, null,
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null).Value),
            "user SID validation rejects service and machine principals");
        var create = sessionType.GetMethod("CreateFixture", BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic,
            null, new[] { typeof(string), typeof(Action<string>) }, null);
        Check(create != null, "user-session fixture factory is missing");
        var tryDelete = RequireMethod(recoveryType, "TryDelete", typeof(bool), typeof(string), typeof(string),
            typeof(System.Collections.Generic.IEnumerable<>).MakeGenericType(sessionType));

        var calls = new System.Collections.Generic.List<string>();
        var wrongOwner = create.Invoke(null, new object[] { "S-1-5-21-100-200-300-1001", (Action<string>)(name => calls.Add("wrong:" + name)) });
        var noSession = Array.CreateInstance(sessionType, 1);
        noSession.SetValue(wrongOwner, 0);
        Check(!(bool)Invoke(tryDelete, null, userSid, profileName, noSession) && calls.Count == 0,
            "profile recovery defers when no live session token matches the recorded user SID");

        var matchingOwner = create.Invoke(null, new object[] { userSid, (Action<string>)(name => calls.Add("owner:" + name)) });
        var sessions = Array.CreateInstance(sessionType, 2);
        sessions.SetValue(wrongOwner, 0);
        sessions.SetValue(matchingOwner, 1);
        Check((bool)Invoke(tryDelete, null, userSid, profileName, sessions),
            "profile recovery uses the token belonging to the journal owner");
        Check(calls.Count == 1 && calls[0] == "owner:" + profileName,
            "profile recovery deletes only the recorded profile under the matching user token");
    }

    private static void TestProgramDataAncestors()
    {
        var programData = new System.IO.DirectoryInfo(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
        for (var parent = programData; parent != null; parent = parent.Parent)
        {
            var security = parent.GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
            ProtectionSessionJournalStore.AssertProtectedJournalAncestor(new RawSecurityDescriptor(
                security.GetSecurityDescriptorBinaryForm(), 0));
        }
        ProtectionSessionJournalStore.AssertProtectedJournalAncestor(new RawSecurityDescriptor("O:SYG:SYD:PAI(A;;0x116;;;BU)"));
        Expect<InvalidOperationException>(() => ProtectionSessionJournalStore.AssertProtectedJournalAncestor(
            new RawSecurityDescriptor("O:SYG:SYD:PAI(A;;0x40;;;BU)")),
            "journal root rejects untrusted delete-child permission on ProgramData");
    }

    private static void TestJournalStore(Type journalType, WindowsWfpPolicyIdentity identity,
        string profileName, string userSid, string contents)
    {
        var storeType = typeof(SalesTests).Assembly.GetType("ProtectionSessionJournalStore", false);
        Check(storeType != null, "production API missing: ProtectionSessionJournalStore");
        var createFixture = storeType.GetMethod("CreateFixture", BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic,
            null, new[] { typeof(string) }, null);
        Check(createFixture != null, "journal store test factory is missing");
        var root = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "claude-protection-journals-" + Guid.NewGuid().ToString("N"));
        try
        {
            var store = createFixture.Invoke(null, new object[] { root });
            var write = RequireInstanceMethod(storeType, "Write", typeof(void), typeof(WindowsWfpPolicyIdentity), typeof(string), typeof(string));
            var readAll = RequireInstanceMethod(storeType, "ReadAll", typeof(System.Collections.Generic.IEnumerable<>).MakeGenericType(journalType));
            var delete = RequireInstanceMethod(storeType, "Delete", typeof(void), typeof(WindowsWfpPolicyIdentity), typeof(string), typeof(string));
            Invoke(write, store, identity, profileName, userSid);
            Invoke(write, store, identity, profileName, userSid);
            var recovered = new System.Collections.Generic.List<object>();
            foreach (var journal in (System.Collections.IEnumerable)Invoke(readAll, store)) recovered.Add(journal);
            Check(recovered.Count == 1 && (string)Property(recovered[0], "AppContainerProfileName") == profileName,
                "journal store durably reads one idempotently written run record");

            var journalFiles = System.IO.Directory.GetFiles(root, "*.session");
            Check(journalFiles.Length == 1, "journal store creates only the fixed session file");
            System.IO.File.WriteAllText(journalFiles[0], "corrupt\n", new UTF8Encoding(false));
            Expect<System.IO.InvalidDataException>(() => Invoke(readAll, store),
                "journal store refuses a corrupt persistent recovery record");
            Check(System.IO.File.Exists(journalFiles[0]), "journal store retains a corrupt record for diagnosis and recovery");

            System.IO.File.WriteAllText(journalFiles[0], contents, new UTF8Encoding(false));
            var interruptedWrite = System.IO.Path.Combine(root, identity.RunId.ToString("N") + "." + Guid.NewGuid().ToString("N") + ".tmp");
            System.IO.File.Move(journalFiles[0], interruptedWrite);
            recovered.Clear();
            foreach (var journal in (System.Collections.IEnumerable)Invoke(readAll, store)) recovered.Add(journal);
            Check(recovered.Count == 1 && (string)Property(recovered[0], "AppContainerProfileName") == profileName,
                "startup enumerates and validates an interrupted temporary journal");
            Invoke(delete, store, identity, profileName, userSid);
            Check(System.IO.Directory.GetFiles(root, "*.session").Length == 0 &&
                System.IO.Directory.GetFiles(root, "*.tmp").Length == 0,
                "journal store removes both canonical and interrupted records after recovery");

            var corruptTemporary = System.IO.Path.Combine(root, identity.RunId.ToString("N") + "." + Guid.NewGuid().ToString("N") + ".tmp");
            System.IO.File.WriteAllText(corruptTemporary, "corrupt\n", new UTF8Encoding(false));
            Expect<System.IO.InvalidDataException>(() => Invoke(readAll, store),
                "startup refuses a corrupt interrupted recovery record");
            Check(System.IO.File.Exists(corruptTemporary), "startup preserves a corrupt interrupted record");
        }
        finally
        {
            if (System.IO.Directory.Exists(root)) System.IO.Directory.Delete(root, true);
        }
    }

    private static void TestRecoveryOrder(object firstJournal, MethodInfo parse, string contents, string userSid)
    {
        var recoveryType = typeof(SalesTests).Assembly.GetType("ProtectionServiceRecoveryCoordinator", false);
        Check(recoveryType != null, "production API missing: ProtectionServiceRecoveryCoordinator");
        var recover = RequireMethod(recoveryType, "Recover", typeof(void), typeof(System.Collections.Generic.IEnumerable<>).MakeGenericType(firstJournal.GetType()),
            typeof(Action<WindowsWfpPolicyIdentity>), typeof(Func<string, string, bool>),
            typeof(Action<WindowsWfpPolicyIdentity, string, string>));
        var secondJournal = Invoke(parse, null, contents);

        var journalList = Array.CreateInstance(firstJournal.GetType(), 2);
        journalList.SetValue(firstJournal, 0);
        journalList.SetValue(secondJournal, 1);
        var actions = new System.Collections.Generic.List<string>();
        var removeWfp = new Action<WindowsWfpPolicyIdentity>(identity => actions.Add("wfp:" + identity.RunId));
        var removeProfile = new Func<string, string, bool>((profile, ownerSid) =>
        { actions.Add("profile:" + ownerSid + ":" + profile); return true; });
        var removeJournal = new Action<WindowsWfpPolicyIdentity, string, string>((identity, profile, ownerSid) =>
            actions.Add("journal:" + ownerSid + ":" + profile));
        Invoke(recover, null, journalList, removeWfp, removeProfile, removeJournal);
        Check(actions.Count == 6 && actions[0].StartsWith("wfp:", StringComparison.Ordinal) &&
            actions[1].StartsWith("profile:", StringComparison.Ordinal) &&
            actions[2].StartsWith("journal:", StringComparison.Ordinal) &&
            actions[3].StartsWith("wfp:", StringComparison.Ordinal) &&
            actions[4].StartsWith("profile:", StringComparison.Ordinal) &&
            actions[5].StartsWith("journal:", StringComparison.Ordinal),
            "startup recovery removes each WFP state and profile before deleting its journal");

        actions.Clear();
        var removeWfpRetry = new Action<WindowsWfpPolicyIdentity>(identity => actions.Add("wfp:" + identity.RunId));
        var removeProfileFails = new Func<string, string, bool>((profile, ownerSid) =>
        { actions.Add("profile:" + profile); throw new InvalidOperationException("injected profile cleanup failure"); });
        var removeJournalMustNotRun = new Action<WindowsWfpPolicyIdentity, string, string>((identity, profile, ownerSid) =>
            { throw new InvalidOperationException("journal deleted before profile cleanup"); });
        Expect<InvalidOperationException>(() => Invoke(recover, null, journalList,
            removeWfpRetry, removeProfileFails, removeJournalMustNotRun), "profile cleanup failure did not stop recovery");
        Check(actions.Count == 2 && actions[0].StartsWith("wfp:", StringComparison.Ordinal) &&
            actions[1].StartsWith("profile:", StringComparison.Ordinal),
            "startup recovery preserves the journal when AppContainer profile removal fails");

        actions.Clear();
        var noSession = new Func<string, string, bool>((profile, ownerSid) =>
        { actions.Add("profile-deferred:" + ownerSid + ":" + profile); return false; });
        Invoke(recover, null, journalList, removeWfp, noSession, removeJournalMustNotRun);
        Check(actions.Count == 4 && actions[0].StartsWith("wfp:", StringComparison.Ordinal) &&
            actions[1].StartsWith("profile-deferred:", StringComparison.Ordinal) &&
            actions[2].StartsWith("wfp:", StringComparison.Ordinal) &&
            actions[3].StartsWith("profile-deferred:", StringComparison.Ordinal),
            "startup clears stale WFP state and defers AppContainer deletion when its owner has no session token");
    }

    private static MethodInfo RequireMethod(Type type, string name, Type result, params Type[] parameters)
    {
        var method = type.GetMethod(name, BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic,
            null, parameters, null);
        Check(method != null && method.ReturnType == result, "required journal API is missing: " + name);
        return method;
    }

    private static MethodInfo RequireInstanceMethod(Type type, string name, Type result, params Type[] parameters)
    {
        var method = type.GetMethod(name, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic,
            null, parameters, null);
        Check(method != null && method.ReturnType == result, "required journal store API is missing: " + name);
        return method;
    }

    private static object Invoke(MethodInfo method, object target, params object[] arguments)
    {
        try { return method.Invoke(target, arguments); }
        catch (TargetInvocationException error)
        {
            ExceptionDispatchInfo.Capture(error.InnerException).Throw();
            throw;
        }
    }

    private static object Property(object target, string name)
    {
        var property = target.GetType().GetProperty(name, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic);
        Check(property != null && property.GetGetMethod(true) != null, "recovery journal property missing: " + name);
        return property.GetValue(target, null);
    }

    private static void Expect<T>(Action action, string message) where T : Exception
    {
        try { action(); }
        catch (T) { return; }
        throw new InvalidOperationException(message);
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    [DllImport("userenv.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int CreateAppContainerProfile(string name, string displayName, string description,
        IntPtr capabilities, int capabilityCount, out IntPtr appContainerSid);

    [DllImport("userenv.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int DeleteAppContainerProfile(string name);

    [DllImport("advapi32.dll")]
    private static extern IntPtr FreeSid(IntPtr sid);

    private static void CreateProfile(string name, out IntPtr sid)
    {
        var result = CreateAppContainerProfile(name, "Recovery fixture", "ClaudeEnv recovery journal test", IntPtr.Zero, 0, out sid);
        if (result != 0) throw new InvalidOperationException("CreateAppContainerProfile failed with " + result + ".");
    }

    private static void DeleteProfile(string name)
    {
        var result = DeleteAppContainerProfile(name);
        if (result != 0) throw new InvalidOperationException("DeleteAppContainerProfile failed with " + result + ".");
    }
}
