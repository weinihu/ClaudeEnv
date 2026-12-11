using System;
using System.IO;
using System.Security.Principal;

internal static class ProtectionBrokerLaunchTests
{
    private sealed class FakeProcess : IProtectionBrokerProcess
    {
        internal bool Resumed;
        internal bool Stopped;
        internal bool HasExitedValue;

        public int ProcessId { get { return 4100; } }
        public bool HasExited { get { return HasExitedValue; } }
        public void Resume() { Resumed = true; }
        public void StopAndWait() { Stopped = true; HasExitedValue = true; }
        public void Dispose() { Stopped = true; HasExitedValue = true; }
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
        TestSessionDelegatesResumeAndCleanup();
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

        var wrongPort = ExpectFailure(() => session.AttachPrepared("S-1-15-2-1", 4101, 4102, 43124,
            new[] { Guid.NewGuid().ToString("D") }));
        Check(wrongPort is InvalidDataException, "prepared metadata must retain the exact adapter port");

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
