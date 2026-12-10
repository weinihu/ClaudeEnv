using System;
using System.Linq;
using System.Runtime.InteropServices;

internal static class WindowsWfpPolicySessionTests
{
    internal static void Run()
    {
        var runId = new Guid("9cdecc17-51f2-4bd7-b5ac-8f6805b9a1f2");
        const string appContainerSid = "S-1-15-2-100-200-300-400-500-600-700";
        const int adapterPort = 50101;
        var prepared = WindowsWfpPolicySession.Prepare(appContainerSid, adapterPort);
        Check(prepared.RunId != Guid.Empty && prepared.PersistentFilterKeys.Length == 4 &&
            prepared.DynamicPermitFilterKey != Guid.Empty,
            "WFP policy identity can be durably recorded before any WFP object is installed");
        Check(prepared.AppContainerSid == appContainerSid && prepared.AdapterPort == adapterPort,
            "prepared WFP recovery identity retains the exact package SID and adapter port");
        var derivedProfileSid = DeriveAppContainerSid("ClaudeEnv.WfpPolicyFixture");
        Check(WindowsWfpPolicySession.Prepare(derivedProfileSid, adapterPort).AppContainerSid == derivedProfileSid,
            "WFP policy accepts the SID shape returned by the Windows AppContainer API");
        var filters = WindowsWfpPolicySession.BuildFilterPlan(appContainerSid, adapterPort, runId);

        Check(filters.Count == 5, "WFP policy contains one adapter permit and four package blocks");
        Check(filters.Select(filter => filter.FilterKey).Distinct().Count() == filters.Count,
            "WFP policy assigns unique keys to every per-run filter");
        Check(filters.All(filter => filter.RunId == runId && filter.PackageSid == appContainerSid),
            "WFP policy scopes every filter to its run and AppContainer SID");

        var permit = filters.Single(filter => filter.Permit);
        Check(permit.LayerKey == WindowsWfpPolicySession.ConnectV4Layer && permit.Protocol == 6 &&
            permit.RemoteAddress == 0x7f000001 && permit.RemotePort == adapterPort,
            "WFP permit matches only TCP to IPv4 loopback at the configured adapter port");
        Check(permit.HardAction && !permit.Persistent,
            "WFP adapter permit is a hard action in the dynamic session");
        Check(WindowsWfpPolicySession.GetNativeFilterFlags(permit) == 8,
            "WFP hard adapter permit clears the native action-write right");

        var blocks = filters.Where(filter => !filter.Permit).ToArray();
        Check(blocks.Length == 4 && blocks.All(filter => filter.HardAction && filter.Persistent &&
            filter.RemoteAddress == 0 && filter.RemotePort == 0),
            "WFP package deny filters are persistent hard actions without destination exceptions");
        Check(blocks.Count(filter => filter.LayerKey == WindowsWfpPolicySession.ConnectV4Layer && filter.Protocol == 6) == 1 &&
            blocks.Count(filter => filter.LayerKey == WindowsWfpPolicySession.ConnectV4Layer && filter.Protocol == 17) == 1 &&
            blocks.Count(filter => filter.LayerKey == WindowsWfpPolicySession.ConnectV6Layer && filter.Protocol == 6) == 1 &&
            blocks.Count(filter => filter.LayerKey == WindowsWfpPolicySession.ConnectV6Layer && filter.Protocol == 17) == 1,
            "WFP package deny filters cover IPv4 and IPv6 TCP and UDP");
        Check(blocks.All(filter => WindowsWfpPolicySession.GetNativeFilterFlags(filter) == 1),
            "WFP persistent hard blocks map to the native persistent flag without a soft-action flag");
        var softPermit = new WindowsWfpFilterSpec { Permit = true, HardAction = false, Persistent = false };
        var softBlock = new WindowsWfpFilterSpec { Permit = false, HardAction = false, Persistent = false };
        Check(WindowsWfpPolicySession.GetNativeFilterFlags(softPermit) == 0 &&
            WindowsWfpPolicySession.GetNativeFilterFlags(softBlock) == 8,
            "WFP soft actions retain the native clear-action-right flag only when required to soften a block");
        Check(permit.ProviderKey == WindowsWfpPolicySession.GetProviderKey(runId) &&
            permit.SublayerKey == WindowsWfpPolicySession.GetSublayerKey(runId),
            "WFP policy exposes deterministic provider and sublayer keys for recovery");

        ExpectArgument(() => WindowsWfpPolicySession.BuildFilterPlan(appContainerSid, 0, runId),
            "WFP policy rejects adapter port zero");
        ExpectArgument(() => WindowsWfpPolicySession.BuildFilterPlan(appContainerSid, 65536, runId),
            "WFP policy rejects adapter ports above the TCP port range");
        ExpectArgument(() => WindowsWfpPolicySession.BuildFilterPlan("S-1-15-2-1", adapterPort, runId),
            "WFP policy rejects the built-in all-application-packages SID");
        ExpectArgument(() => WindowsWfpPolicySession.BuildFilterPlan("S-1-15-2-100-200-300", adapterPort, runId),
            "WFP policy rejects abbreviated package SIDs without a full profile digest");
        ExpectArgument(() => WindowsWfpPolicySession.BuildFilterPlan("S-1-15-2-100-200-300-400-500-600-700-800", adapterPort, runId),
            "WFP policy rejects package SIDs with an unexpected digest length");
        ExpectArgument(() => WindowsWfpPolicySession.BuildFilterPlan("S-1-5-21-100-200-300", adapterPort, runId),
            "WFP policy rejects non-AppContainer SIDs");
        ExpectArgument(() => WindowsWfpPolicySession.BuildFilterPlan("not-a-sid", adapterPort, runId),
            "WFP policy rejects malformed SIDs");
        ExpectArgument(() => WindowsWfpPolicySession.RemovePersistentState(new WindowsWfpPolicyIdentity {
            RunId = runId,
            ProviderKey = Guid.NewGuid(),
            SublayerKey = WindowsWfpPolicySession.GetSublayerKey(runId),
            AppContainerSid = appContainerSid,
            AdapterPort = adapterPort,
            PersistentFilterKeys = filters.Where(filter => filter.Persistent).Select(filter => filter.FilterKey).ToArray(),
            DynamicPermitFilterKey = permit.FilterKey
        }), "WFP recovery rejects identities whose provider key does not match the run");

        var cleanupAttempts = 0;
        var cleanupOrder = new System.Collections.Generic.List<string>();
        var retryAction = WindowsWfpPolicyCleanupException.CombineRetry(
            () => {
                cleanupOrder.Add("close");
                cleanupAttempts++;
                if (cleanupAttempts == 1) throw new InvalidOperationException("fixture close failure");
            },
            () => { cleanupOrder.Add("remove"); });
        var retainedCleanup = new WindowsWfpPolicyCleanupException("retry fixture", new InvalidOperationException("close failed"), retryAction);
        ExpectFailure(retainedCleanup.RetryCleanup, "WFP cleanup does not remove state while closing the previous session still fails");
        Check(cleanupOrder.SequenceEqual(new[] { "close" }),
            "WFP recovery waits for the retained management session to close before retrying removal");
        retainedCleanup.RetryCleanup();
        Check(cleanupAttempts == 2 && cleanupOrder.SequenceEqual(new[] { "close", "close", "remove" }),
            "WFP cleanup retries session close before policy removal and permits another retry");

        WindowsWfpPolicySession.ValidateInteropLayouts();

        Console.WriteLine("PROTECTED_WFP_POLICY=PASS");
    }

    private static void ExpectArgument(Action operation, string check)
    {
        var rejected = false;
        try { operation(); }
        catch (ArgumentException) { rejected = true; }
        Check(rejected, check);
    }

    private static void ExpectFailure(Action operation, string check)
    {
        var failed = false;
        try { operation(); }
        catch (InvalidOperationException) { failed = true; }
        Check(failed, check);
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException("Failed: " + message);
    }

    private static string DeriveAppContainerSid(string profileName)
    {
        IntPtr sid = IntPtr.Zero;
        IntPtr text = IntPtr.Zero;
        var result = DeriveAppContainerSidFromAppContainerName(profileName, out sid);
        if (result != 0) throw new InvalidOperationException("AppContainer SID derivation failed with " + result + ".");
        try
        {
            if (!ConvertSidToStringSidW(sid, out text))
                throw new InvalidOperationException("ConvertSidToStringSidW failed with " + Marshal.GetLastWin32Error() + ".");
            return Marshal.PtrToStringUni(text);
        }
        finally
        {
            if (text != IntPtr.Zero) LocalFree(text);
            if (sid != IntPtr.Zero) FreeSid(sid);
        }
    }

    [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
    private static extern int DeriveAppContainerSidFromAppContainerName(string appContainerName, out IntPtr appContainerSid);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ConvertSidToStringSidW(IntPtr sid, out IntPtr stringSid);

    [DllImport("advapi32.dll")]
    private static extern IntPtr FreeSid(IntPtr sid);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);
}
