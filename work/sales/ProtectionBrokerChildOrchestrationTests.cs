using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;

internal static class ProtectionBrokerChildOrchestrationTests
{
    private sealed class FakeChild : IProtectionBrokerProcess
    {
        internal readonly int Id;
        internal bool Resumed;
        internal bool Stopped;
        internal int StopFailuresRemaining;
        internal FakeChild(int id) { Id = id; }
        public int ProcessId { get { return Id; } }
        public bool HasExited { get { return Stopped; } }
        public void Resume() { Resumed = true; }
        public void StopAndWait()
        {
            if (StopFailuresRemaining > 0)
            {
                StopFailuresRemaining--;
                throw new IOException("Injected child cleanup failure.");
            }
            Stopped = true;
        }
        public void Dispose() { Stopped = true; }
    }

    private sealed class FakeLauncher : IProtectionAppContainerChildLauncher
    {
        internal readonly List<ProtectionAppContainerChildKind> Kinds = new List<ProtectionAppContainerChildKind>();
        internal bool FailClaude;
        internal FakeChild Adapter = new FakeChild(7101);
        internal FakeChild Claude = new FakeChild(7102);
        public IProtectionBrokerProcess Launch(ProtectionAppContainerChildRequest request)
        {
            Kinds.Add(request.Kind);
            if (FailClaude && request.Kind == ProtectionAppContainerChildKind.Claude)
                throw new InvalidOperationException("Injected Claude launch failure.");
            return request.Kind == ProtectionAppContainerChildKind.Adapter ? (IProtectionBrokerProcess)Adapter : Claude;
        }
    }

    private sealed class Ready : IProtectionAdapterReadiness
    {
        internal bool Called;
        internal bool Block;
        internal readonly ManualResetEventSlim Entered = new ManualResetEventSlim(false);
        internal readonly ManualResetEventSlim Release = new ManualResetEventSlim(true);
        public void WaitForReady(ProtectionAppContainerChildRequest request, IProtectionBrokerProcess adapter,
            CancellationToken stop)
        {
            Called = true;
            Entered.Set();
            if (Block)
            {
                WaitHandle.WaitAny(new[] { Release.WaitHandle, stop.WaitHandle });
                if (stop.IsCancellationRequested) throw new OperationCanceledException(stop);
            }
            if (request.Kind != ProtectionAppContainerChildKind.Adapter || adapter == null)
                throw new InvalidOperationException("The readiness callback received an invalid adapter.");
        }
    }

    internal static void Run()
    {
        TestOrderAndSuspendedResume();
        TestRollbackOnClaudeFailure();
        TestStopDuringReadinessPreventsClaudeLaunch();
        TestCleanupContinuesAfterClaudeFailure();
        TestRequestRejectsUnsafePaths();
    }

    private static void TestOrderAndSuspendedResume()
    {
        var launcher = new FakeLauncher();
        var ready = new Ready();
        var orchestration = ProtectionBrokerChildOrchestration.Create(CreateRequest(), launcher, ready);
        orchestration.Prepare(CancellationToken.None);
        Check(ready.Called && launcher.Kinds.Count == 2 && launcher.Kinds[0] == ProtectionAppContainerChildKind.Adapter &&
            launcher.Kinds[1] == ProtectionAppContainerChildKind.Claude, "adapter launches before Claude after readiness");
        Check(!launcher.Adapter.Resumed && !launcher.Claude.Resumed, "both children remain suspended before Resume");
        orchestration.Resume();
        Check(launcher.Adapter.Resumed && launcher.Claude.Resumed, "Resume releases adapter and Claude in order");
        orchestration.StopAndWait();
        Check(launcher.Claude.Stopped && launcher.Adapter.Stopped, "cleanup stops both children");
    }

    private static void TestRollbackOnClaudeFailure()
    {
        var launcher = new FakeLauncher { FailClaude = true };
        var orchestration = ProtectionBrokerChildOrchestration.Create(CreateRequest(), launcher, new Ready());
        var failure = ExpectFailure(() => orchestration.Prepare(CancellationToken.None));
        Check(failure is InvalidOperationException && launcher.Adapter.Stopped,
            "Claude launch failure rolls back the already-launched adapter");
    }

    private static void TestStopDuringReadinessPreventsClaudeLaunch()
    {
        var launcher = new FakeLauncher();
        var ready = new Ready { Block = true };
        ready.Release.Reset();
        var orchestration = ProtectionBrokerChildOrchestration.Create(CreateRequest(), launcher, ready);
        Exception preparationFailure = null;
        var preparation = new Thread(() =>
        {
            try { orchestration.Prepare(CancellationToken.None); }
            catch (Exception error) { preparationFailure = error; }
        });
        preparation.Start();
        Check(ready.Entered.Wait(3000), "preparation reaches adapter readiness before stop");
        orchestration.StopAndWait();
        ready.Release.Set();
        preparation.Join();
        Check(preparationFailure != null && launcher.Kinds.Count == 1 && launcher.Adapter.Stopped,
            "stop during readiness prevents Claude launch and rolls back adapter");
    }

    private static void TestCleanupContinuesAfterClaudeFailure()
    {
        var launcher = new FakeLauncher();
        var ready = new Ready();
        var orchestration = ProtectionBrokerChildOrchestration.Create(CreateRequest(), launcher, ready);
        orchestration.Prepare(CancellationToken.None);
        launcher.Claude.StopFailuresRemaining = 1;
        var failure = ExpectFailure(() => orchestration.StopAndWait());
        Check(failure is IOException && launcher.Adapter.Stopped,
            "Claude cleanup failure does not skip adapter cleanup");
        orchestration.StopAndWait();
        Check(launcher.Claude.Stopped && launcher.Adapter.Stopped,
            "child cleanup can be retried after a transient Claude stop failure");
    }

    private static void TestRequestRejectsUnsafePaths()
    {
        var failure = ExpectFailure(() => ProtectionBrokerChildRequest.Create(
            @"C:\fixture\wrong.exe", @"C:\fixture\claude.exe", @"C:\fixture", "S-1-15-2-1",
            new IntPtr(7), 43123, new[] { new IntPtr(1), new IntPtr(2) }));
        Check(failure is ArgumentException, "the orchestration request rejects a non-adapter executable");
    }

    private static ProtectionBrokerChildRequest CreateRequest()
    {
        return ProtectionBrokerChildRequest.Create(@"C:\fixture\ClaudeEnvAdapter.exe", @"C:\fixture\claude.exe",
            @"C:\fixture", "S-1-15-2-1", new IntPtr(7), 43123, new[] { new IntPtr(1), new IntPtr(2) });
    }

    private static Exception ExpectFailure(Action action)
    {
        try { action(); }
        catch (Exception error) { return error; }
        throw new InvalidOperationException("The fixture expected failure.");
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
