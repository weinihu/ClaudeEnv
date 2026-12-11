using System;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;

internal static class ProtectionServiceSetup
{
    private static int Main(string[] args)
    {
        try
        {
            var request = ProtectionServiceInstallRequest.Parse(args);
            var package = ProtectionServicePackage.CreateEmbedded();
            using (var identity = WindowsIdentity.GetCurrent())
            {
                if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                    throw new UnauthorizedAccessException("Run the ClaudeEnv protection service setup with administrator privileges.");
            }

            var security = new MutexSecurity();
            foreach (var sid in new[] { WellKnownSidType.BuiltinAdministratorsSid, WellKnownSidType.LocalSystemSid })
                security.AddAccessRule(new MutexAccessRule(new SecurityIdentifier(sid, null), MutexRights.FullControl, AccessControlType.Allow));
            bool created;
            using (var setup = new Mutex(false, @"Global\ClaudeEnvProtectionSetup", out created, security))
            {
                try
                {
                    if (!setup.WaitOne(TimeSpan.FromMinutes(2)))
                        throw new TimeoutException("Another ClaudeEnv protection service setup is running.");
                }
                catch (AbandonedMutexException)
                {
                    // The previous setup exited. Execute rechecks ownership before changing state.
                }

                try
                {
                    var files = new ProtectionServiceFileStore(package);
                    var runtime = ProtectionRuntimePackage.CreateEmbedded();
                    if (request.Action == ProtectionServiceInstallRequest.Install)
                    {
                        var runtimeInstall = runtime.Install();
                        try
                        {
                            ProtectionServiceInstaller.Execute(request, package, new WindowsProtectionServiceOperations(package, files), files);
                        }
                        catch
                        {
                            try { runtimeInstall.Rollback(); } catch { }
                            throw;
                        }
                    }
                    else
                    {
                        ProtectionServiceInstaller.Execute(request, package, new WindowsProtectionServiceOperations(package, files), files);
                        runtime.Remove();
                    }
                }
                finally
                {
                    setup.ReleaseMutex();
                }
            }
            return 0;
        }
        catch (Exception error)
        {
            Console.Error.WriteLine(error.Message);
            return 1;
        }
    }
}
