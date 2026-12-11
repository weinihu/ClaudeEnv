using System;

internal static class ProtectedClaudeLauncherTests
{
    private sealed class Lease : IClaudeProcessLease
    {
        public int ProcessId { get { return 7203; } }
        public bool HasExited { get { return false; } }
        public int ExitCode { get { return 0; } }
        public void Dispose() { }
    }

    internal static void Run()
    {
        var calls = 0;
        string executable = null;
        string workingDirectory = null;
        string configDirectory = null;
        var relayPort = 0;
        var lease = ProtectedClaudeLauncher.Start(
            @"C:\fixture\claude.exe", @"C:\fixture", @"C:\Users\fixture\.claude", 43123,
            resume => { },
            (exe, folder, config, port, resume) =>
            {
                calls++;
                executable = exe;
                workingDirectory = folder;
                configDirectory = config;
                relayPort = port;
                return new Lease();
            });

        Check(lease != null && calls == 1, "protected Claude launch invokes the host launcher exactly once");
        Check(executable == @"C:\fixture\claude.exe" && workingDirectory == @"C:\fixture" &&
            configDirectory == @"C:\Users\fixture\.claude" && relayPort == 43123,
            "protected Claude launch forwards validated paths and relay port");

        var invalid = ExpectFailure(() => ProtectedClaudeLauncher.Start(
            "claude.exe", @"C:\fixture", @"C:\Users\fixture\.claude", 43123, resume => { },
            (exe, folder, config, port, resume) => new Lease()));
        Check(invalid is ArgumentException, "protected Claude launch rejects a relative executable path");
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
