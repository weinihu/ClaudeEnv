using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;

internal static class ProtectionBrokerSessionAdapterTests
{
    private sealed class Child : IProtectionBrokerProcess
    {
        internal readonly int Id;
        internal bool Resumed;
        internal bool Stopped;

        internal Child(int id) { Id = id; }
        public int ProcessId { get { return Id; } }
        public bool HasExited { get { return Stopped; } }
        public void Resume() { Resumed = true; }
        public void StopAndWait() { Stopped = true; }
        public void Dispose() { Stopped = true; }
    }

    private sealed class Launcher : IProtectionAppContainerChildLauncher
    {
        internal readonly Child Adapter = new Child(7201);
        internal readonly Child Claude = new Child(7202);
        internal readonly List<ProtectionAppContainerChildKind> Kinds = new List<ProtectionAppContainerChildKind>();

        public IProtectionBrokerProcess Launch(ProtectionAppContainerChildRequest request)
        {
            Kinds.Add(request.Kind);
            return request.Kind == ProtectionAppContainerChildKind.Adapter ? (IProtectionBrokerProcess)Adapter : Claude;
        }
    }

    private sealed class Ready : IProtectionAdapterReadiness
    {
        public void WaitForReady(ProtectionAppContainerChildRequest request, IProtectionBrokerProcess adapter,
            CancellationToken stop)
        {
            if (request.Kind != ProtectionAppContainerChildKind.Adapter || adapter == null)
                throw new InvalidOperationException("Unexpected readiness request.");
        }
    }

    internal static void Run()
    {
        TestAdapterMapsPreparedSessionAndCleanupCallbacks();
        TestCallbacksAreRequiredAndRetryable();
        TestFactoryRejectsUnavailableProductionPackage();
    }

    private static void TestAdapterMapsPreparedSessionAndCleanupCallbacks()
    {
        var launcher = new Launcher();
        var dynamicClosed = false;
        var persistentRemoved = false;
        var adapter = ProtectionBrokerSessionAdapter.Create(
            CreateRequest(), launcher, new Ready(),
            new[] { "11111111-1111-1111-1111-111111111111" },
            () => dynamicClosed = true, () => persistentRemoved = true, CancellationToken.None);

        Check(adapter.AppContainerSid == "S-1-15-2-1" && adapter.AdapterProcessId == 7201 &&
            adapter.ClaudeProcessId == 7202 && adapter.AdapterPort == 43123,
            "the service adapter exposes the prepared child metadata");
        Check(adapter.PolicyIds.Length == 1 && adapter.PolicyIds[0] == "11111111-1111-1111-1111-111111111111",
            "the service adapter retains canonical policy identifiers");
        adapter.Resume();
        Check(launcher.Adapter.Resumed && launcher.Claude.Resumed,
            "the service adapter resumes both protected children");
        adapter.StopAndWait();
        adapter.CloseDynamicPermit();
        adapter.RemovePersistentState();
        adapter.Dispose();
        Check(dynamicClosed && persistentRemoved && launcher.Adapter.Stopped && launcher.Claude.Stopped,
            "the service adapter maps stop and cleanup callbacks without leaving children alive");
    }

    private static void TestFactoryRejectsUnavailableProductionPackage()
    {
        var start = ProtectionHostMessage.Parse(ProtectionHostMessage.CreateStart(
            NewToken(), @"C:\fixture\claude.exe", @"C:\fixture", @"C:\Users\fixture\.claude", 43123));
        var failure = ExpectFailure(() => ProtectionBrokerSessionFactory.CreateProduction(start));
        Check(failure is InvalidOperationException && failure.Message.Contains("signed"),
            "the default production factory fails closed until the fixed signed child package is available");
    }

    private static void TestCallbacksAreRequiredAndRetryable()
    {
        var launcher = new Launcher();
        var missing = ExpectFailure(() => ProtectionBrokerSessionAdapter.Create(
            CreateRequest(), launcher, new Ready(),
            new[] { "11111111-1111-1111-1111-111111111111" }, null, () => { }, CancellationToken.None));
        Check(missing is ArgumentNullException, "dynamic cleanup callback is required");

        var attempts = 0;
        var adapter = ProtectionBrokerSessionAdapter.Create(
            CreateRequest(), launcher, new Ready(),
            new[] { "11111111-1111-1111-1111-111111111111" },
            () => { if (++attempts == 1) throw new IOException("Injected dynamic cleanup failure."); },
            () => { }, CancellationToken.None);
        Check(ExpectFailure(() => adapter.CloseDynamicPermit()) is IOException,
            "dynamic cleanup failure is surfaced");
        adapter.CloseDynamicPermit();
        Check(attempts == 2, "dynamic cleanup retries after a callback failure");
        adapter.Dispose();
    }

    private static ProtectionBrokerChildRequest CreateRequest()
    {
        return ProtectionBrokerChildRequest.Create(@"C:\fixture\ClaudeEnvAdapter.exe", @"C:\fixture\claude.exe",
            @"C:\fixture", "S-1-15-2-1", new IntPtr(7), 43123,
            new[] { new IntPtr(1), new IntPtr(2) });
    }

    private static byte[] NewToken()
    {
        var token = new byte[ProtectionPipeAuthenticator.RunTokenLength];
        using (var random = System.Security.Cryptography.RandomNumberGenerator.Create()) random.GetBytes(token);
        return token;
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
