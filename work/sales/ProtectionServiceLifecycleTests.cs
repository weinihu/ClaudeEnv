using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Runtime.ExceptionServices;
using System.Threading;
using System.Threading.Tasks;

internal static class ProtectionServiceLifecycleTests
{
    internal static void Run()
    {
        var assembly = Assembly.GetExecutingAssembly();
        var coordinator = assembly.GetType("ProtectionServiceRunCoordinator", false);
        Check(coordinator != null, "production API missing: ProtectionServiceRunCoordinator");

        var actions = new List<string>();
        var now = 100L;
        var run = CreateRun(coordinator, actions, () => now, 10);
        var markPrepared = RequireMethod(coordinator, "MarkPrepared", typeof(void));
        var resume = RequireMethod(coordinator, "Resume", typeof(void), typeof(Action));
        var markRunning = RequireMethod(coordinator, "MarkRunning", typeof(void));
        var heartbeat = RequireMethod(coordinator, "Heartbeat", typeof(void));
        var checkLease = RequireMethod(coordinator, "CheckHealthLease", typeof(bool));
        var disconnectUi = RequireMethod(coordinator, "OnUiDisconnected", typeof(void));
        var disconnectBroker = RequireMethod(coordinator, "OnBrokerDisconnected", typeof(void));

        Expect<InvalidOperationException>(() => Invoke(resume, run, (Action)(() => actions.Add("resume"))),
            "Claude cannot resume before the broker reports Prepared");
        Check(actions.Count == 0, "an invalid early resume does not run Claude or cleanup actions");

        Invoke(markPrepared, run);
        var resumeRequested = false;
        Invoke(resume, run, (Action)(() => { resumeRequested = true; actions.Add("claude-resumed"); }));
        Check(resumeRequested && actions.Sequence("claude-resumed"), "the broker resumes Claude only after Prepared");
        Invoke(markRunning, run);
        now = 109;
        Check(!(bool)Invoke(checkLease, run), "the health lease remains active before its deadline");
        Invoke(heartbeat, run);
        now = 118;
        Check(!(bool)Invoke(checkLease, run), "a heartbeat renews the service lease");
        now = 128;
        Check((bool)Invoke(checkLease, run), "the service lease trips at its deadline");
        Check(actions.Sequence("claude-resumed", "broker-killed-and-waited", "dynamic-permit-closed", "persistent-policy-removed"),
            "lease expiry kills and waits for the broker job before removing WFP state");
        Check(ReadProperty(run, "State").ToString() == "Stopped", "lease expiry leaves the run stopped");
        Expect<InvalidOperationException>(() => Invoke(heartbeat, run), "a stopped run rejects later heartbeats");

        actions.Clear();
        now = 200;
        run = CreateRun(coordinator, actions, () => now, 10);
        Invoke(disconnectUi, run);
        Check(actions.Sequence("broker-killed-and-waited", "dynamic-permit-closed", "persistent-policy-removed"),
            "UI pipe disconnect performs fail-closed cleanup in order");

        actions.Clear();
        now = 300;
        run = CreateRun(coordinator, actions, () => now, 10);
        Invoke(disconnectBroker, run);
        Check(actions.Sequence("broker-killed-and-waited", "dynamic-permit-closed", "persistent-policy-removed"),
            "broker pipe disconnect performs fail-closed cleanup in order");

        actions.Clear();
        now = 400;
        run = CreateRun(coordinator, actions, () => now, 10);
        Invoke(markPrepared, run);
        var failure = new InvalidOperationException("resume failed");
        var observed = Expect<InvalidOperationException>(() => Invoke(resume, run, (Action)(() => { throw failure; })),
            "resume failure trips the run");
        Check(Object.ReferenceEquals(observed, failure), "resume reports the original failure");
        Check(actions.Sequence("broker-killed-and-waited", "dynamic-permit-closed", "persistent-policy-removed"),
            "resume failure performs fail-closed cleanup");

        TestConcurrentCleanupRetry(coordinator, disconnectUi, disconnectBroker);
    }

    private static void TestConcurrentCleanupRetry(Type coordinator, MethodInfo disconnectUi, MethodInfo disconnectBroker)
    {
        var actions = new List<string>();
        var calls = 0;
        var firstCleanupStarted = new ManualResetEventSlim();
        var finishFirstCleanup = new ManualResetEventSlim();
        var secondStarted = new ManualResetEventSlim();
        var secondDone = new ManualResetEventSlim();
        Exception secondFailure = null;
        var run = CreateRun(coordinator, actions, () => 500, 10,
            () =>
            {
                if (Interlocked.Increment(ref calls) == 1)
                {
                    actions.Add("broker-killed-and-waited");
                    firstCleanupStarted.Set();
                    if (!finishFirstCleanup.Wait(5000)) throw new TimeoutException("cleanup fixture was not released");
                    throw new IOException("injected first cleanup failure");
                }
                actions.Add("broker-killed-and-waited");
            });

        var first = Task.Run(() => InvokeAndCapture(disconnectUi, run));
        Check(firstCleanupStarted.Wait(5000), "the first disconnect begins cleanup");
        var secondThread = new Thread(() =>
        {
            secondStarted.Set();
            secondFailure = InvokeAndCapture(disconnectBroker, run);
            secondDone.Set();
        });
        secondThread.Start();
        Check(secondStarted.Wait(5000), "the second disconnect starts while cleanup is in progress");
        Check(SpinWait.SpinUntil(() => secondDone.IsSet ||
            (secondThread.ThreadState & ThreadState.WaitSleepJoin) != 0, 5000),
            "the second disconnect either waits for cleanup or incorrectly returns");
        Check(!secondDone.IsSet, "the second disconnect waits for the in-flight cleanup result");
        finishFirstCleanup.Set();
        Check(first.Wait(5000) && secondDone.Wait(5000), "concurrent disconnect cleanup attempts finish");
        Check(secondThread.Join(5000), "the waiting disconnect thread exits");
        Check(first.Result is IOException, "the initiating disconnect observes its cleanup failure");
        Check(secondFailure == null, "the waiting disconnect retries cleanup successfully");
        Check(ReadProperty(run, "State").ToString() == "Stopped" && calls == 2,
            "a concurrent disconnect retries a failed cleanup and stops the run");
        Check(actions.Sequence("broker-killed-and-waited", "broker-killed-and-waited",
            "dynamic-permit-closed", "persistent-policy-removed"),
            "concurrent retry preserves broker-before-WFP cleanup order");
        firstCleanupStarted.Dispose();
        finishFirstCleanup.Dispose();
        secondStarted.Dispose();
        secondDone.Dispose();
    }

    private static object CreateRun(Type type, List<string> actions, Func<long> clock, long leaseTicks)
    {
        return CreateRun(type, actions, clock, leaseTicks, () => actions.Add("broker-killed-and-waited"));
    }

    private static object CreateRun(Type type, List<string> actions, Func<long> clock, long leaseTicks, Action terminate)
    {
        Action closePermit = () => actions.Add("dynamic-permit-closed");
        Action removePolicy = () => actions.Add("persistent-policy-removed");
        var constructor = type.GetConstructor(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic,
            null, new[] { typeof(Action), typeof(Action), typeof(Action), typeof(Func<long>), typeof(long) }, null);
        Check(constructor != null, "run coordinator exposes an injectable monotonic clock constructor");
        return constructor.Invoke(new object[] { terminate, closePermit, removePolicy, clock, leaseTicks });
    }

    private static Exception InvokeAndCapture(MethodInfo method, object target)
    {
        try { Invoke(method, target); return null; }
        catch (Exception error) { return error; }
    }

    private static MethodInfo RequireMethod(Type type, string name, Type result, params Type[] parameters)
    {
        var method = type.GetMethod(name, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic,
            null, parameters, null);
        Check(method != null && method.ReturnType == result, "required run coordinator method is missing: " + name);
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

    private static object ReadProperty(object target, string name)
    {
        var property = target.GetType().GetProperty(name, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic);
        Check(property != null && property.GetGetMethod(true) != null, "run coordinator property is missing: " + name);
        return property.GetValue(target, null);
    }

    private static T Expect<T>(Action action, string message) where T : Exception
    {
        try { action(); }
        catch (T error) { return error; }
        throw new InvalidOperationException(message);
    }

    private static bool Sequence(this List<string> actual, params string[] expected)
    {
        if (actual.Count != expected.Length) return false;
        for (var index = 0; index < expected.Length; index++)
            if (actual[index] != expected[index]) return false;
        return true;
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
