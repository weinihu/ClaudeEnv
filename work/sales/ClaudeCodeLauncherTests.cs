using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Web.Script.Serialization;

internal static class ClaudeCodeLauncherTests
{
    private const string ProxyUrl = "http://127.0.0.1:29365";
    private const string Loopback = "localhost,127.0.0.1,::1";
    private const string ResultFile = "launch-result.txt";

    private static int Main(string[] args)
    {
        if (args.Length > 0) return RunChild(args);

        string folder = Path.Combine(Path.GetTempPath(), "claude-launch-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            string executable = TestDiscovery(folder);
            TestDesktopDiscovery(folder);
            TestLaunchConfiguration(executable, folder);
            TestLaunch(executable, folder, ProxyUrl);
            TestLaunch(executable, folder, "http://[::1]:29365");
            TestRejectsUnsafeInputs(executable, folder);
            Console.WriteLine("Claude Code launcher tests passed.");
            return 0;
        }
        catch (Exception error)
        {
            Console.Error.WriteLine(error.Message);
            return 1;
        }
        finally { Directory.Delete(folder, true); }
    }

    private static string TestDiscovery(string folder)
    {
        string packageRoot = Path.Combine(folder, "winget", "Anthropic.ClaudeCode_Microsoft.Winget.Source_id");
        string pathFolder = Path.Combine(folder, "path");
        Directory.CreateDirectory(packageRoot);
        Directory.CreateDirectory(pathFolder);
        string package = Path.Combine(packageRoot, "claude.exe");
        string path = Path.Combine(pathFolder, "claude.exe");
        File.WriteAllText(Path.Combine(pathFolder, "claude.cmd"), "should not execute");
        Equal(null, ClaudeCodeLauncher.FindExecutable(null, null, Path.GetDirectoryName(packageRoot), pathFolder));
        File.Copy(typeof(ClaudeCodeLauncherTests).Assembly.Location, path);
        Equal(path, ClaudeCodeLauncher.FindExecutable(null, null, null, "relative;\"" + pathFolder + "\""));
        File.Copy(path, package);
        Equal(package, ClaudeCodeLauncher.FindExecutable(null, null, Path.GetDirectoryName(packageRoot), pathFolder));
        return package;
    }

    private static void TestDesktopDiscovery(string folder)
    {
        var desktopRoot = Path.Combine(folder, "desktop", "AnthropicClaude");
        Directory.CreateDirectory(desktopRoot);
        var executable = Path.Combine(desktopRoot, "Claude.exe");
        File.WriteAllText(Path.Combine(desktopRoot, "Claude.cmd"), "should not execute");
        Equal(null, ClaudeCodeLauncher.FindDesktopExecutable(new[] { desktopRoot }));
        File.Copy(typeof(ClaudeCodeLauncherTests).Assembly.Location, executable);
        Equal(executable, ClaudeCodeLauncher.FindDesktopExecutable(new[] { desktopRoot }));
        Equal(executable, ClaudeCodeLauncher.ResolveDesktopExecutable(executable));
        RejectConfiguration(() => ClaudeCodeLauncher.ResolveDesktopExecutable(Path.Combine(folder, "missing", "Claude.exe")));
    }

    private static void TestLaunchConfiguration(string executable, string folder)
    {
        var npmPrefix = Path.Combine(folder, "npm prefix");
        var bin = Path.Combine(npmPrefix, "node_modules", "@anthropic-ai", "claude-code", "bin");
        Directory.CreateDirectory(bin);
        var npm = Path.Combine(bin, "claude.exe");
        File.Copy(executable, npm);
        File.WriteAllText(Path.Combine(npmPrefix, "claude.cmd"), "should not execute");
        Equal(npm, ClaudeCodeLauncher.FindNpmExecutable(new[] { "relative", "\"" + npmPrefix + "\"" }));
        Equal(executable, ClaudeCodeLauncher.ResolveExecutable(executable));
        Equal(folder, ClaudeCodeLauncher.ResolveWorkingDirectory(folder));
        RejectConfiguration(() => ClaudeCodeLauncher.ResolveExecutable(Path.Combine(folder, "missing", "claude.exe")));
        RejectConfiguration(() => ClaudeCodeLauncher.ResolveWorkingDirectory(Path.Combine(folder, "missing")));
        Equal(true, ClaudeCodeLauncher.HasManagedProxy(@"{""env"":{""https_proxy"":""http://example.invalid""}}"));
        Equal(true, ClaudeCodeLauncher.HasManagedProxy(@"{""env"":{""NO_PROXY"":""*""}}"));
        Equal(false, ClaudeCodeLauncher.HasManagedProxy(@"{""env"":{""ANTHROPIC_MODEL"":""example""}}"));
        Equal(false, ClaudeCodeLauncher.HasManagedProxy("not json"));
    }

    private static void RejectConfiguration(Func<string> attempt)
    {
        try { attempt(); }
        catch (IOException) { return; }
        throw new Exception("An unavailable Claude launch path was accepted.");
    }

    private static void TestLaunch(string executable, string folder, string proxyUrl)
    {
        Environment.SetEnvironmentVariable("http_proxy", "http://untrusted.invalid");
        Environment.SetEnvironmentVariable("https_proxy", "http://untrusted.invalid");
        Environment.SetEnvironmentVariable("no_proxy", "*");
        Environment.SetEnvironmentVariable("all_proxy", "socks5://untrusted.invalid");
        Environment.SetEnvironmentVariable("NETWORKSETTINGS_FIXTURE_PROXY", proxyUrl);
        using (var job = ClaudeCodeLauncher.Start(executable, new Uri(proxyUrl), folder))
        {
            if (!job.Process.WaitForExit(5000)) throw new Exception("Managed launcher timed out.");
            var result = Path.Combine(folder, ResultFile);
            Equal("ok", File.ReadAllText(result));
            File.Delete(result);
            Equal(0, job.Process.ExitCode);
        }
        Equal("http://untrusted.invalid", Environment.GetEnvironmentVariable("HTTP_PROXY"));
        Equal("http://untrusted.invalid", Environment.GetEnvironmentVariable("HTTPS_PROXY"));
        Equal("*", Environment.GetEnvironmentVariable("NO_PROXY"));
        Equal("socks5://untrusted.invalid", Environment.GetEnvironmentVariable("ALL_PROXY"));
    }

    private static int RunChild(string[] args)
    {
        try
        {
            Equal(2, args.Length);
            Equal("--settings", args[0]);
            var config = new JavaScriptSerializer().Deserialize<Dictionary<string, Dictionary<string, string>>>(args[1]);
            string proxyUrl = Environment.GetEnvironmentVariable("NETWORKSETTINGS_FIXTURE_PROXY");
            Equal(proxyUrl, config["env"]["HTTP_PROXY"]);
            Equal(proxyUrl, config["env"]["https_proxy"]);
            Equal(Loopback, config["env"]["NO_PROXY"]);
            Equal(Loopback, config["env"]["no_proxy"]);
            Equal("", config["env"]["ALL_PROXY"]);
            Equal("", config["env"]["all_proxy"]);
            Equal(proxyUrl, Environment.GetEnvironmentVariable("http_proxy"));
            Equal(proxyUrl, Environment.GetEnvironmentVariable("HTTPS_PROXY"));
            Equal(Loopback, Environment.GetEnvironmentVariable("NO_PROXY"));
            Equal(null, Environment.GetEnvironmentVariable("ALL_PROXY"));
            if (GetConsoleWindow() == IntPtr.Zero) throw new Exception("Claude fixture did not start with a visible console.");
            File.WriteAllText(ResultFile, "ok");
            return 0;
        }
        catch (Exception error)
        {
            File.WriteAllText(ResultFile, error.Message);
            return 1;
        }
    }

    private static void TestRejectsUnsafeInputs(string executable, string folder)
    {
        Reject(() => ClaudeCodeLauncher.Start(executable, new Uri("socks5://127.0.0.1:1080"), folder));
        Reject(() => ClaudeCodeLauncher.Start(executable, new Uri("http://example.invalid:8080"), folder));
        Reject(() => ClaudeCodeLauncher.Start(executable, new Uri("http://user@127.0.0.1:8080"), folder));
        Reject(() => ClaudeCodeLauncher.Start(executable, new Uri("http://127.0.0.1:8080/path"), folder));
        Reject(() => ClaudeCodeLauncher.Start("claude.exe", new Uri(ProxyUrl), folder));
    }

    private static void Reject(Func<IDisposable> attempt)
    {
        try { using (attempt()) { } }
        catch (ArgumentException) { return; }
        throw new Exception("The launcher accepted an unsafe setting.");
    }

    private static void Equal(object expected, object actual)
    {
        if (!Object.Equals(expected, actual))
            throw new Exception("Expected " + Convert.ToString(expected) + ", got " + Convert.ToString(actual) + ".");
    }

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetConsoleWindow();
}
