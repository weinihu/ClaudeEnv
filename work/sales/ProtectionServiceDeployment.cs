using System;
using System.Diagnostics;
using System.IO;
using System.ServiceProcess;

internal interface IProtectionServiceDeploymentRunner { int Run(string path, string args); }
internal interface IProtectionServiceDeploymentProbe { bool IsRunning(string name); }

internal sealed class WindowsProtectionServiceDeploymentRunner : IProtectionServiceDeploymentRunner
{
    public int Run(string path, string args)
    {
        var info = new ProcessStartInfo(path, args) { UseShellExecute = true, Verb = "runas", CreateNoWindow = true, WindowStyle = ProcessWindowStyle.Hidden };
        using (var process = Process.Start(info))
        {
            if (process == null) throw new InvalidOperationException("无法启动 ClaudeEnv 服务安装程序。");
            process.WaitForExit();
            return process.ExitCode;
        }
    }
}

internal sealed class WindowsProtectionServiceDeploymentProbe : IProtectionServiceDeploymentProbe
{
    public bool IsRunning(string name)
    {
        using (var service = new ServiceController(name))
        {
            try { service.Refresh(); } catch (InvalidOperationException) { return false; }
            return service.Status == ServiceControllerStatus.Running;
        }
    }
}

internal static class ProtectionServiceDeployment
{
    internal const string ServiceName = "ClaudeEnvProtection";
    internal const string InstallAction = "install-protection-service";

    internal static void EnsureInstalled()
    {
        EnsureInstalled(new WindowsProtectionServiceDeploymentRunner(), new WindowsProtectionServiceDeploymentProbe(),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
    }

    internal static void EnsureInstalled(IProtectionServiceDeploymentRunner runner,
        IProtectionServiceDeploymentProbe probe, string programFiles)
    {
        if (runner == null) throw new ArgumentNullException("runner");
        if (probe == null) throw new ArgumentNullException("probe");
        if (String.IsNullOrWhiteSpace(programFiles) || !Path.IsPathRooted(programFiles))
            throw new InvalidOperationException("Windows Program Files 目录不可用。");
        var setup = Path.Combine(programFiles, "ClaudeEnv", "ClaudeEnvProtectionSetup.exe");
        if (!File.Exists(setup)) throw new InvalidOperationException("ClaudeEnv 服务安装程序不可用。请先安装已签名的服务包。");
        // Always invoke the signed helper. Its idempotent installer validates the
        // exact service registration and embedded image digest before accepting a
        // running service, so a same-named foreign service cannot bypass setup.
        if (runner.Run(setup, InstallAction) != 0) throw new InvalidOperationException("ClaudeEnv 服务安装失败。");
        if (!probe.IsRunning(ServiceName)) throw new InvalidOperationException("ClaudeEnv 服务安装后未运行。");
    }
}
