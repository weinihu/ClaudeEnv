using System;
using System.IO;
using System.Security.Principal;

internal static class ProtectionAppContainerLaunchTests
{
    internal static void Run()
    {
        TestRequestEnforcesChildHandleBoundary();
        TestAttributePlanCarriesNoCapabilitiesAndExactHandles();
        TestUnsupportedLaunchFailsClosed();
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
