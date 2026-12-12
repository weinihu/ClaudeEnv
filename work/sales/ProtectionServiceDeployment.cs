using System;
using System.IO;

internal static class ProtectionServiceDeployment
{
    internal static int RequireRunningProcess()
    {
        try
        {
            var package = ProtectionServicePackage.CreateEmbedded();
            var files = new ProtectionServiceFileStore(package);
            var services = new WindowsProtectionServiceOperations(package, files);
            return RequireRunningProcess(package, services.Query(package.ServiceName));
        }
        catch (InvalidDataException error)
        {
            throw new InvalidOperationException("此客户端缺少保护服务校验材料。请下载并运行完整客户安装包。", error);
        }
    }

    internal static int RequireRunningProcess(ProtectionServicePackage package, ProtectionServiceRegistration registration)
    {
        if (registration == null || !registration.Running || registration.RunningProcessId <= 0)
            throw new InvalidOperationException("ClaudeEnv 保护服务未运行。请运行 Install-ClaudeEnv.cmd。");
        if (!registration.Matches(package))
            throw new InvalidOperationException("ClaudeEnv 保护服务与当前客户包不匹配。请使用同一版本的客户包。");
        return registration.RunningProcessId;
    }
}
