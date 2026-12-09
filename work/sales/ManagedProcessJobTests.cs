using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Threading;

internal static class ManagedProcessJobTests
{
    private const string EnvironmentName = "NETWORKSETTINGS_PROCESS_JOB_TEST";
    private const string EnvironmentValue = "独立环境";
    private static readonly string Executable = typeof(ManagedProcessJobTests).Assembly.Location;

    private static int Main(string[] args)
    {
        try { return Run(args); }
        catch (Exception error)
        {
            Console.Error.WriteLine(error.Message);
            return 1;
        }
    }

    private static int Run(string[] args)
    {
        if (args.Length > 0) return RunFixture(args[0]);
        CheckTreeCleanup(false);
        CheckTreeCleanup(true);
        using (var job = ManagedProcessJob.Start(StartInfo("exit", Environment.CurrentDirectory)))
        {
            if (!job.Process.WaitForExit(5000) || job.Process.ExitCode != 17)
                throw new InvalidOperationException("Could not observe the managed process exit code.");
        }
        Console.WriteLine("Managed process job tests passed.");
        return 0;
    }

    private static int RunFixture(string role)
    {
        if (role == "exit") return 17;
        if (role == "owner")
        {
            using (var job = ManagedProcessJob.Start(StartInfo("child", Environment.CurrentDirectory)))
                Thread.Sleep(20000);
        }
        else
        {
            if (Environment.GetEnvironmentVariable(EnvironmentName) != EnvironmentValue) return 1;
            using (var process = Process.GetCurrentProcess())
                File.WriteAllText(role + ".pid", process.Id.ToString(CultureInfo.InvariantCulture));
            if (role == "child")
                using (Process.Start(StartInfo("grandchild", Environment.CurrentDirectory))) { }
            Thread.Sleep(20000);
        }
        return 0;
    }

    private static void CheckTreeCleanup(bool killOwner)
    {
        var folder = Path.Combine(Path.GetTempPath(), "process-job-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        ManagedProcessJob job = null;
        Process owner = null, child = null, grandchild = null;
        try
        {
            if (killOwner)
                owner = Process.Start(StartInfo("owner", folder));
            else
                job = ManagedProcessJob.Start(StartInfo("child", folder));
            child = WaitForProcess(Path.Combine(folder, "child.pid"));
            grandchild = WaitForProcess(Path.Combine(folder, "grandchild.pid"));
            if (killOwner)
                owner.Kill();
            else
                job.Dispose();
            if (!child.WaitForExit(3000) || !grandchild.WaitForExit(3000))
                throw new InvalidOperationException("The process tree survived " + (killOwner ? "owner termination." : "job disposal."));
        }
        finally
        {
            if (job != null) job.Dispose();
            StopFixture(owner);
            StopFixture(child);
            StopFixture(grandchild);
            Directory.Delete(folder, true);
        }
    }

    private static ProcessStartInfo StartInfo(string role, string folder)
    {
        var start = new ProcessStartInfo(Executable, role)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = folder
        };
        start.EnvironmentVariables[EnvironmentName] = EnvironmentValue;
        return start;
    }

    private static Process WaitForProcess(string file)
    {
        var timer = Stopwatch.StartNew();
        while (timer.ElapsedMilliseconds < 5000)
        {
            int pid;
            if (File.Exists(file) && Int32.TryParse(File.ReadAllText(file), out pid))
                return Process.GetProcessById(pid);
            Thread.Sleep(25);
        }
        throw new InvalidOperationException("Child did not start in the expected environment and working directory.");
    }

    private static void StopFixture(Process process)
    {
        if (process == null) return;
        using (process)
        {
            try { if (!process.HasExited) process.Kill(); }
            catch (InvalidOperationException) { }
            process.WaitForExit(3000);
        }
    }
}
