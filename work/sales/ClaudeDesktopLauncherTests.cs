using System;
using System.IO;

internal static class ClaudeDesktopLauncherTests
{
    internal static void Run()
    {
        var folder = Path.Combine(Path.GetTempPath(), "claude-desktop-discovery-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            var root = Path.Combine(folder, "AnthropicClaude");
            Directory.CreateDirectory(root);
            File.WriteAllText(Path.Combine(root, "Claude.cmd"), "should not execute");
            Check(ClaudeCodeLauncher.FindDesktopExecutable(new[] { root }) == null,
                "desktop discovery accepted a command script");
            var executable = Path.Combine(root, "Claude.exe");
            File.Copy(typeof(ClaudeDesktopLauncherTests).Assembly.Location, executable);
            Check(String.Equals(ClaudeCodeLauncher.FindDesktopExecutable(new[] { root }), executable,
                StringComparison.OrdinalIgnoreCase), "desktop discovery missed Claude.exe");
            Check(String.Equals(ClaudeCodeLauncher.ResolveDesktopExecutable(executable), executable,
                StringComparison.OrdinalIgnoreCase), "desktop resolver changed the executable path");
            Console.WriteLine("Claude Desktop discovery tests passed.");
        }
        finally { if (Directory.Exists(folder)) Directory.Delete(folder, true); }
    }

    private static void Check(bool value, string message)
    {
        if (!value) throw new InvalidOperationException(message);
    }
}
