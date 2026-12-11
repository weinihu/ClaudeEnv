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
            var start = ClaudeDesktopLauncher.CreateStartInfo(executable, new Uri("http://127.0.0.1:29365"), folder);
            Check(start.Arguments.Contains("--proxy-server=\"http://127.0.0.1:29365\""),
                "desktop launcher did not pass Electron proxy-server");
            Check(start.Arguments.Contains("--proxy-bypass-list=\"localhost;127.0.0.1;::1\""),
                "desktop launcher did not pass Electron proxy-bypass-list");
            Check(start.EnvironmentVariables["HTTP_PROXY"] == "http://127.0.0.1:29365",
                "desktop launcher did not set HTTP_PROXY");
            Check(start.EnvironmentVariables["HTTPS_PROXY"] == "http://127.0.0.1:29365",
                "desktop launcher did not set HTTPS_PROXY");
            Check(start.EnvironmentVariables["NO_PROXY"] == "localhost,127.0.0.1,::1",
                "desktop launcher did not set NO_PROXY");
            Check(!start.EnvironmentVariables.ContainsKey("ALL_PROXY"),
                "desktop launcher retained ALL_PROXY");
            Console.WriteLine("Claude Desktop discovery tests passed.");
        }
        finally { if (Directory.Exists(folder)) Directory.Delete(folder, true); }
    }

    private static void Check(bool value, string message)
    {
        if (!value) throw new InvalidOperationException(message);
    }
}
