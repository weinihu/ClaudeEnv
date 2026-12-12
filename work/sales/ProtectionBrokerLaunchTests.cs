using System;
using System.IO;
using System.Security.Principal;
using System.Threading;

internal static class ProtectionBrokerLaunchTests
{
    private sealed class FakeProcess : IProtectionBrokerProcess
    {
        internal bool Resumed;
        internal bool Stopped;
        internal bool HasExitedValue;
        internal int StopFailuresRemaining;
        internal int StopCalls;
        internal int DisposeCalls;
        internal readonly ManualResetEventSlim DisposeEntered = new ManualResetEventSlim(false);
        internal readonly ManualResetEventSlim AllowDispose = new ManualResetEventSlim(true);

        public int ProcessId { get { return 4100; } }
        public bool HasExited { get { return HasExitedValue; } }
        public void Resume() { Resumed = true; }
        public void StopAndWait()
        {
            StopCalls++;
            if (StopFailuresRemaining > 0)
            {
                StopFailuresRemaining--;
                throw new IOException("Injected broker stop failure.");
            }
            Stopped = true;
            HasExitedValue = true;
        }
        public void Dispose()
        {
            DisposeCalls++;
            DisposeEntered.Set();
            AllowDispose.Wait();
            Stopped = true;
            HasExitedValue = true;
        }
    }

    private sealed class FakeLauncher : IProtectionBrokerProcessLauncher
    {
        internal ProtectionBrokerLaunchRequest Request;
        internal FakeProcess Process = new FakeProcess();
        public IProtectionBrokerProcess Launch(ProtectionBrokerLaunchRequest request)
        {
            Request = request;
            return Process;
        }
    }

    internal static void Run()
    {
        TestRequestRejectsUnsafeChildLaunchShape();
        TestSessionRequiresPreparedChildMetadata();
        TestInvalidPreparedMetadataRollsBackBroker();
        TestConcurrentAttachDoesNotStopSuccessfulSession();
        TestSessionDelegatesResumeAndCleanup();
        TestStopRetryAfterFailure();
        TestConcurrentDisposeDisposesOnce();
        TestInvalidMetadataRollbackRemainsRetryable();
        TestNativeLauncherFailsClosedWithoutServiceToken();
    }

    private static void TestRequestRejectsUnsafeChildLaunchShape()
    {
        var tokenError = ExpectFailure(() => ProtectionBrokerLaunchRequest.Create(
            @"C:\fixture\ClaudeEnvBroker.exe", @"C:\fixture", "S-1-15-2-1", 43123, 20001, 7, IntPtr.Zero,
            new[] { new IntPtr(1), new IntPtr(2) }, new IntPtr[0]));
        Check(tokenError is ArgumentException, "a broker launch requires a verified interactive user token");

        var handleError = ExpectFailure(() => ProtectionBrokerLaunchRequest.Create(
            @"C:\fixture\ClaudeEnvBroker.exe", @"C:\fixture", "S-1-15-2-1", 43123, 20001, 7, new IntPtr(7),
            new[] { new IntPtr(1) }, new IntPtr[0]));
        Check(handleError is ArgumentException, "the adapter launch must carry exactly two inherited pipe handles");

        var claudeHandleError = ExpectFailure(() => ProtectionBrokerLaunchRequest.Create(
            @"C:\fixture\ClaudeEnvBroker.exe", @"C:\fixture", "S-1-15-2-1", 43123, 20001, 7, new IntPtr(7),
            new[] { new IntPtr(1), new IntPtr(2) }, new[] { new IntPtr(3) }));
        Check(claudeHandleError is ArgumentException, "Claude launch cannot inherit adapter pipe handles");

        var sidError = ExpectFailure(() => ProtectionBrokerLaunchRequest.Create(
            @"C:\fixture\ClaudeEnvBroker.exe", @"C:\fixture", "S-1-5-18", 43123, 20001, 7, new IntPtr(7),
            new[] { new IntPtr(1), new IntPtr(2) }, new IntPtr[0]));
        Check(sidError is ArgumentException, "the broker child plan requires an AppContainer package SID");
    }

    private static void TestSessionRequiresPreparedChildMetadata()
    {
        var request = CreateRequest();
        var launcher = new FakeLauncher();
        var session = ProtectionBrokerSession.Create(request, launcher);
        var wrongSid = ExpectFailure(() => session.AttachPrepared("S-1-15-2-2", 4101, 4102, 43123,
            new[] { Guid.NewGuid().ToString("D") }));
        Check(wrongSid is UnauthorizedAccessException, "prepared metadata must retain the requested AppContainer SID");

        session = ProtectionBrokerSession.Create(request, new FakeLauncher());
        var wrongPort = ExpectFailure(() => session.AttachPrepared("S-1-15-2-1", 4101, 4102, 43124,
            new[] { Guid.NewGuid().ToString("D") }));
        Check(wrongPort is InvalidDataException, "prepared metadata must retain the exact adapter port");

        session = ProtectionBrokerSession.Create(request, new FakeLauncher());
        var badPolicy = ExpectFailure(() => session.AttachPrepared("S-1-15-2-1", 4101, 4102, 43123,
            new[] { "not-a-guid" }));
        Check(badPolicy is InvalidDataException, "prepared metadata must contain canonical policy identifiers");
    }

    private static void TestSessionDelegatesResumeAndCleanup()
    {
        var request = CreateRequest();
        var launcher = new FakeLauncher();
        var session = ProtectionBrokerSession.Create(request, launcher);
        session.AttachPrepared("S-1-15-2-1", 4101, 4102, 43123,
            new[] { Guid.NewGuid().ToString("D") });
        Check(session.ProcessId == 4100, "the session exposes the retained broker process ID");
        Check(session.AdapterProcessId == 4101 && session.ClaudeProcessId == 4102,
            "the session exposes the prepared child process IDs");
        session.Resume();
        Check(launcher.Process.Resumed, "session resume delegates to the retained broker process");
        session.StopAndWait();
        Check(launcher.Process.Stopped, "session stop terminates and waits for the broker process");
        session.Dispose();
    }

    private static void TestConcurrentAttachDoesNotStopSuccessfulSession()
    {
        var request = CreateRequest();
        var launcher = new FakeLauncher();
        var session = ProtectionBrokerSession.Create(request, launcher);
        var start = new ManualResetEventSlim(false);
        var successes = 0;
        Exception firstFailure = null;
        var threads = new[] { 1, 2 };
        var workers = new Thread[threads.Length];
        for (var index = 0; index < workers.Length; index++)
        {
            workers[index] = new Thread(() =>
            {
                start.Wait();
                try
                {
                    session.AttachPrepared("S-1-15-2-1", 4101, 4102, 43123,
                        new[] { Guid.NewGuid().ToString("D") });
                    Interlocked.Increment(ref successes);
                }
                catch (Exception error) { Interlocked.CompareExchange(ref firstFailure, error, null); }
            });
            workers[index].Start();
        }
        start.Set();
        foreach (var worker in workers) worker.Join();
        Check(successes == 1 && firstFailure is InvalidOperationException,
            "concurrent preparation permits one commit and rejects the duplicate without rollback");
        Check(!launcher.Process.Stopped, "a duplicate preparation cannot stop the successful broker session");
        session.Dispose();
    }

    private static void TestInvalidPreparedMetadataRollsBackBroker()
    {
        var request = CreateRequest();
        var launcher = new FakeLauncher();
        var session = ProtectionBrokerSession.Create(request, launcher);
        var failure = ExpectFailure(() => session.AttachPrepared("S-1-15-2-2", 4101, 4102, 43123,
            new[] { Guid.NewGuid().ToString("D") }));
        Check(failure is UnauthorizedAccessException, "invalid prepared metadata is rejected");
        Check(launcher.Process.Stopped && launcher.Process.DisposeCalls == 1,
            "invalid prepared metadata rolls back the launched broker process");
    }

    private static void TestStopRetryAfterFailure()
    {
        var request = CreateRequest();
        var launcher = new FakeLauncher();
        launcher.Process.StopFailuresRemaining = 1;
        var session = ProtectionBrokerSession.Create(request, launcher);
        session.AttachPrepared("S-1-15-2-1", 4101, 4102, 43123,
            new[] { Guid.NewGuid().ToString("D") });
        var firstFailure = ExpectFailure(() => session.StopAndWait());
        Check(firstFailure is IOException, "the injected first stop failure is surfaced");
        session.StopAndWait();
        Check(launcher.Process.StopCalls == 2 && launcher.Process.Stopped,
            "a failed broker stop remains retryable");
        session.Dispose();
    }

    private static void TestConcurrentDisposeDisposesOnce()
    {
        var request = CreateRequest();
        var launcher = new FakeLauncher();
        var session = ProtectionBrokerSession.Create(request, launcher);
        session.AttachPrepared("S-1-15-2-1", 4101, 4102, 43123,
            new[] { Guid.NewGuid().ToString("D") });
        launcher.Process.AllowDispose.Reset();
        var first = new Thread(session.Dispose);
        var second = new Thread(session.Dispose);
        first.Start();
        Check(launcher.Process.DisposeEntered.Wait(3000), "the first dispose reaches the process exactly once");
        second.Start();
        Thread.Sleep(100);
        Check(launcher.Process.DisposeCalls == 1, "the second dispose waits for the active cleanup");
        launcher.Process.AllowDispose.Set();
        first.Join();
        second.Join();
        Check(launcher.Process.DisposeCalls == 1, "concurrent dispose callers share one process disposal");
    }

    private static void TestInvalidMetadataRollbackRemainsRetryable()
    {
        var request = CreateRequest();
        var launcher = new FakeLauncher();
        launcher.Process.StopFailuresRemaining = 1;
        var session = ProtectionBrokerSession.Create(request, launcher);
        var failure = ExpectFailure(() => session.AttachPrepared("S-1-15-2-2", 4101, 4102, 43123,
            new[] { Guid.NewGuid().ToString("D") }));
        Check(failure is AggregateException, "a rollback failure is surfaced without hiding the metadata failure");
        Check(launcher.Process.StopCalls == 1 && !launcher.Process.Stopped,
            "the first failed rollback leaves the broker available for retry");
        session.StopAndWait();
        Check(launcher.Process.StopCalls == 2 && launcher.Process.Stopped,
            "invalid metadata rollback remains retryable after a stop failure");
        session.Dispose();
    }

    private static void TestNativeLauncherFailsClosedWithoutServiceToken()
    {
        var path = Path.Combine(Path.GetTempPath(), "ClaudeEnvBroker.exe");
        File.WriteAllText(path, "fixture");
        try
        {
            var request = ProtectionBrokerLaunchRequest.Create(path, Path.GetTempPath(), "S-1-15-2-1",
                43123, 20001, 7, new IntPtr(7), new[] { new IntPtr(1), new IntPtr(2) }, new IntPtr[0]);
            var launcher = new WindowsProtectionBrokerProcessLauncher(
                new UnsupportedProtectionBrokerUserTokenProvider());
            var failure = ExpectFailure(() => launcher.Launch(request));
            Check(failure is UnauthorizedAccessException && failure.Message.Contains("interactive user token"),
                "native broker launch fails closed when LocalSystem cannot obtain the interactive user token (got " +
                failure.GetType().FullName + ": " + failure.Message + ")");
        }
        finally { File.Delete(path); }
    }

    private static ProtectionBrokerLaunchRequest CreateRequest()
    {
        return ProtectionBrokerLaunchRequest.Create(@"C:\fixture\ClaudeEnvBroker.exe", @"C:\fixture",
            "S-1-15-2-1", 43123, 20001, 7, new IntPtr(7), new[] { new IntPtr(1), new IntPtr(2) }, new IntPtr[0]);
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
