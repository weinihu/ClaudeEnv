using System;
using System.IO;
using System.Security.Principal;
using System.Threading;

internal static class ProtectionAppContainerLaunchTests
{
    internal static void Run()
    {
        TestRequestEnforcesChildHandleBoundary();
        TestAttributePlanCarriesNoCapabilitiesAndExactHandles();
        TestNativeLauncherUsesSuspendedJobBoundedAttributes();
        TestNativeLauncherRollsBackAssignmentFailure();
        TestNativeLauncherRollsBackResumeFailure();
        TestNativeLauncherRetriesAfterWaitTimeout();
        TestNativeLauncherSerializesStopAndWait();
        TestUnsupportedLaunchFailsClosed();
    }

    private sealed class FakeNativeApi : IProtectionAppContainerProcessApi
    {
        internal ProtectionAppContainerNativeLaunchSpec Spec;
        internal int AssignCalls;
        internal int TerminateCalls;
        internal int WaitCalls;
        internal int CloseCalls;
        internal int ExitCodeCalls;
        internal bool FailAssignment;
        internal bool FailResume;
        internal int WaitTimeoutsRemaining;
        internal bool BlockWait;
        internal readonly ManualResetEventSlim WaitEntered = new ManualResetEventSlim(false);
        internal readonly ManualResetEventSlim AllowWait = new ManualResetEventSlim(true);

        public ProtectionAppContainerNativeProcessInfo CreateProcess(ProtectionAppContainerNativeLaunchSpec spec)
        {
            Spec = spec;
            return new ProtectionAppContainerNativeProcessInfo(new IntPtr(101), new IntPtr(102), 7001);
        }

        public void AssignProcessToJob(IntPtr job, IntPtr process)
        {
            AssignCalls++;
            if (FailAssignment) throw new InvalidOperationException("Injected job assignment failure.");
        }

        public uint ResumeThread(IntPtr thread) { return FailResume ? UInt32.MaxValue : 0; }
        public bool GetExitCodeProcess(IntPtr process, out uint exitCode)
        {
            ExitCodeCalls++;
            if (CloseCalls > 0) throw new InvalidOperationException("The exit query used a closed process handle.");
            exitCode = 259;
            return true;
        }
        public void TerminateProcess(IntPtr process, uint exitCode) { TerminateCalls++; }
        public uint WaitForSingleObject(IntPtr process, uint milliseconds)
        {
            WaitCalls++;
            WaitEntered.Set();
            if (BlockWait) AllowWait.Wait();
            if (WaitTimeoutsRemaining > 0)
            {
                WaitTimeoutsRemaining--;
                return 0x102;
            }
            return 0;
        }
        public void CloseHandle(IntPtr handle) { CloseCalls++; }
    }

    private static void TestNativeLauncherUsesSuspendedJobBoundedAttributes()
    {
        var request = ProtectionAppContainerChildRequest.Create(
            ProtectionAppContainerChildKind.Adapter, @"C:\fixture\ClaudeEnvAdapter.exe", @"C:\fixture",
            "S-1-15-2-1", new IntPtr(7), new[] { new IntPtr(1), new IntPtr(2) });
        var api = new FakeNativeApi();
        var child = new WindowsProtectionAppContainerChildLauncher(api).Launch(request);
        Check(api.Spec != null && api.Spec.AttributeList != IntPtr.Zero,
            "the native launcher consumes the STARTUPINFOEX attribute list");
        Check(api.Spec.InheritHandles && api.Spec.InheritedHandleCount == 2,
            "the adapter launch enables inheritance only for its exact two handles");
        Check(!api.Spec.ClaudeInheritsHandles && api.Spec.CreateSuspended && api.Spec.HasExtendedStartupInfo,
            "the protected child launch is suspended with extended startup info");
        Check(api.AssignCalls == 1 && child.ProcessId == 7001,
            "the child is assigned to the retained kill-on-close job before returning");
        child.StopAndWait();
        Check(api.TerminateCalls == 1 && api.WaitCalls == 1 && api.CloseCalls == 2,
            "stopping the child terminates, waits, and closes its process handles");
        Check(child.HasExited, "a stopped child reports exited without querying a closed process handle");

        var claudeRequest = ProtectionAppContainerChildRequest.Create(
            ProtectionAppContainerChildKind.Claude, @"C:\fixture\claude.exe", @"C:\fixture",
            "S-1-15-2-1", new IntPtr(7), new IntPtr[0]);
        var claudeApi = new FakeNativeApi();
        var claude = new WindowsProtectionAppContainerChildLauncher(claudeApi).Launch(claudeRequest);
        Check(!claudeApi.Spec.InheritHandles && claudeApi.Spec.InheritedHandleCount == 0 &&
            !claudeApi.Spec.ClaudeInheritsHandles,
            "Claude launch disables inherited handles and carries none");
        claude.StopAndWait();
    }

    private static void TestNativeLauncherRollsBackAssignmentFailure()
    {
        var request = ProtectionAppContainerChildRequest.Create(
            ProtectionAppContainerChildKind.Claude, @"C:\fixture\claude.exe", @"C:\fixture",
            "S-1-15-2-1", new IntPtr(7), new IntPtr[0]);
        var api = new FakeNativeApi { FailAssignment = true };
        var failure = ExpectFailure(() => new WindowsProtectionAppContainerChildLauncher(api).Launch(request));
        Check(failure is InvalidOperationException && api.TerminateCalls == 1 && api.WaitCalls == 1 && api.CloseCalls == 2,
            "job-assignment failure rolls back the suspended child and closes both process handles");
    }

    private static void TestNativeLauncherRollsBackResumeFailure()
    {
        var request = ProtectionAppContainerChildRequest.Create(
            ProtectionAppContainerChildKind.Claude, @"C:\fixture\claude.exe", @"C:\fixture",
            "S-1-15-2-1", new IntPtr(7), new IntPtr[0]);
        var api = new FakeNativeApi { FailResume = true };
        var child = new WindowsProtectionAppContainerChildLauncher(api).Launch(request);
        var failure = ExpectFailure(() => child.Resume());
        Check(failure is InvalidOperationException && api.TerminateCalls == 1 && api.WaitCalls == 1 && api.CloseCalls == 2,
            "resume failure rolls back the suspended child and closes both process handles");
    }

    private static void TestNativeLauncherRetriesAfterWaitTimeout()
    {
        var request = ProtectionAppContainerChildRequest.Create(
            ProtectionAppContainerChildKind.Claude, @"C:\fixture\claude.exe", @"C:\fixture",
            "S-1-15-2-1", new IntPtr(7), new IntPtr[0]);
        var api = new FakeNativeApi { WaitTimeoutsRemaining = 1 };
        var child = new WindowsProtectionAppContainerChildLauncher(api).Launch(request);
        var failure = ExpectFailure(() => child.StopAndWait());
        Check(failure is InvalidOperationException && api.CloseCalls == 0,
            "a wait timeout keeps the child handles available for retry");
        child.StopAndWait();
        Check(api.WaitCalls == 2 && api.CloseCalls == 2,
            "child cleanup retries after a wait timeout and closes handles after exit");
    }

    private static void TestNativeLauncherSerializesStopAndWait()
    {
        var request = ProtectionAppContainerChildRequest.Create(
            ProtectionAppContainerChildKind.Claude, @"C:\fixture\claude.exe", @"C:\fixture",
            "S-1-15-2-1", new IntPtr(7), new IntPtr[0]);
        var api = new FakeNativeApi { BlockWait = true };
        api.AllowWait.Reset();
        var child = new WindowsProtectionAppContainerChildLauncher(api).Launch(request);
        var first = new Thread(child.StopAndWait);
        var second = new Thread(child.StopAndWait);
        first.Start();
        Check(api.WaitEntered.Wait(3000), "the first stop reaches the native wait");
        second.Start();
        Thread.Sleep(100);
        Check(api.WaitCalls == 1 && api.CloseCalls == 0,
            "a concurrent stop caller waits for the active cleanup (waits=" + api.WaitCalls +
            ", closes=" + api.CloseCalls + ")");
        api.AllowWait.Set();
        first.Join();
        second.Join();
        Check(api.WaitCalls == 1 && api.CloseCalls == 2,
            "concurrent stop callers share one native wait and handle close");
    }

    private static void TestRequestEnforcesChildHandleBoundary()
    {
        var adapterWrongCount = ExpectFailure(() => ProtectionAppContainerChildRequest.Create(
            ProtectionAppContainerChildKind.Adapter, @"C:\fixture\ClaudeEnvAdapter.exe", @"C:\fixture",
            "S-1-15-2-1", new IntPtr(7), new[] { new IntPtr(1) }));
        Check(adapterWrongCount is ArgumentException, "the adapter requires exactly two inherited handles");

        var claudeHandles = ExpectFailure(() => ProtectionAppContainerChildRequest.Create(
            ProtectionAppContainerChildKind.Claude, @"C:\fixture\claude.exe", @"C:\fixture",
            "S-1-15-2-1", new IntPtr(7), new[] { new IntPtr(1), new IntPtr(2) }));
        Check(claudeHandles is ArgumentException, "Claude cannot inherit adapter handles");

        var sid = ExpectFailure(() => ProtectionAppContainerChildRequest.Create(
            ProtectionAppContainerChildKind.Adapter, @"C:\fixture\ClaudeEnvAdapter.exe", @"C:\fixture",
            "S-1-5-18", new IntPtr(7), new[] { new IntPtr(1), new IntPtr(2) }));
        Check(sid is ArgumentException, "the child request requires an AppContainer package SID");

        var job = ExpectFailure(() => ProtectionAppContainerChildRequest.Create(
            ProtectionAppContainerChildKind.Adapter, @"C:\fixture\ClaudeEnvAdapter.exe", @"C:\fixture",
            "S-1-15-2-1", IntPtr.Zero, new[] { new IntPtr(1), new IntPtr(2) }));
        Check(job is ArgumentException, "the child request requires a retained Job Object handle");
    }

    private static void TestAttributePlanCarriesNoCapabilitiesAndExactHandles()
    {
        var adapter = ProtectionAppContainerChildRequest.Create(
            ProtectionAppContainerChildKind.Adapter, @"C:\fixture\ClaudeEnvAdapter.exe", @"C:\fixture",
            "S-1-15-2-1", new IntPtr(7), new[] { new IntPtr(1), new IntPtr(2) });
        using (var plan = ProtectionAppContainerAttributePlan.Create(adapter))
        {
            Check(plan.AttributeCount == 2, "the adapter plan carries security capabilities and handle-list attributes");
            Check(plan.InheritedHandleCount == 2, "the adapter plan carries exactly two handles");
            Check(plan.CapabilityCount == 0, "the no-capability AppContainer plan has zero network capabilities");
            Check(String.Equals(plan.AppContainerSid, adapter.AppContainerSid, StringComparison.Ordinal),
                "the security capabilities attribute binds the requested AppContainer SID");
            Check(plan.CreateSuspended, "protected children are created suspended");
        }

        var claude = ProtectionAppContainerChildRequest.Create(
            ProtectionAppContainerChildKind.Claude, @"C:\fixture\claude.exe", @"C:\fixture",
            "S-1-15-2-1", new IntPtr(7), new IntPtr[0]);
        using (var plan = ProtectionAppContainerAttributePlan.Create(claude))
        {
            Check(plan.AttributeCount == 1, "Claude receives only the AppContainer security capabilities attribute");
            Check(plan.InheritedHandleCount == 0, "Claude receives no inherited adapter handles");
            Check(plan.CapabilityCount == 0, "Claude has no AppContainer network capabilities");
        }
    }

    private static void TestUnsupportedLaunchFailsClosed()
    {
        var request = ProtectionAppContainerChildRequest.Create(
            ProtectionAppContainerChildKind.Adapter, @"C:\fixture\ClaudeEnvAdapter.exe", @"C:\fixture",
            "S-1-15-2-1", new IntPtr(7), new[] { new IntPtr(1), new IntPtr(2) });
        var failure = ExpectFailure(() => new UnsupportedProtectionAppContainerChildLauncher().Launch(request));
        Check(failure is UnauthorizedAccessException && failure.Message.Contains("AppContainer"),
            "unavailable AppContainer launch fails closed");
    }

    private static Exception ExpectFailure(Action action)
    {
        try { action(); }
        catch (Exception error) { return error; }
        throw new InvalidOperationException("The fixture expected the operation to fail closed.");
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
