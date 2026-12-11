using System;
using System.IO;
using System.ServiceProcess;
using System.Threading;
using System.Threading.Tasks;

internal interface IProtectionServiceRuntime
{
    void Start();
    void Stop();
}

internal sealed class ProtectionService : ServiceBase
{
    private readonly IProtectionServiceRuntime runtime;

    internal ProtectionService(IProtectionServiceRuntime runtime)
    {
        if (runtime == null) throw new ArgumentNullException("runtime");
        this.runtime = runtime;
        ServiceName = ProtectionServicePackage.ProductionServiceName;
        CanStop = true;
        CanShutdown = true;
        AutoLog = true;
    }

    protected override void OnStart(string[] args)
    {
        if (args != null && args.Length != 0)
            throw new InvalidOperationException("The ClaudeEnv protection service does not accept startup arguments.");
        runtime.Start();
    }

    protected override void OnStop()
    {
        runtime.Stop();
    }

    protected override void OnShutdown()
    {
        try { runtime.Stop(); }
        finally { base.OnShutdown(); }
    }
}

internal sealed class WindowsProtectionServiceRuntime : IProtectionServiceRuntime
{
    private readonly object sync = new object();
    private ProtectionServiceControlServer controlServer;
    private bool running;

    public void Start()
    {
        lock (sync)
        {
            if (running) throw new InvalidOperationException("The ClaudeEnv protection service runtime is already started.");

            var journals = ProtectionSessionJournalStore.CreateProduction();
            var recoveryRecords = journals.ReadAll();
            ProtectionServiceRecoveryCoordinator.Recover(recoveryRecords,
                WindowsWfpPolicySession.RemovePersistentState,
                WindowsAppContainerProfileRecovery.TryDelete,
                journals.Delete);
            var server = ProtectionServiceControlServer.CreateProduction(RejectProtectedSessionUntilBrokerIsInstalled);
            try
            {
                server.Start();
                controlServer = server;
                running = true;
            }
            catch
            {
                server.Dispose();
                throw;
            }
        }
    }

    public void Stop()
    {
        ProtectionServiceControlServer server;
        lock (sync)
        {
            if (!running) return;
            running = false;
            server = controlServer;
            controlServer = null;
        }
        if (server != null) server.Dispose();
    }

    private static Task RejectProtectedSessionUntilBrokerIsInstalled(Stream pipe, ProtectionPipePeerIdentity peer,
        byte[] runToken, ProtectionHostMessage start, CancellationToken stop)
    {
        ProtectionHostMessage.Write(pipe, ProtectionHostMessage.CreateError(runToken,
            "SESSION_HOST_UNAVAILABLE", "The protected Claude session host is not installed yet."));
        return Task.FromResult(0);
    }
}

internal static class ProtectionServiceExecutable
{
    [STAThread]
    private static void Main()
    {
        ServiceBase.Run(new ProtectionService(new WindowsProtectionServiceRuntime()));
    }
}
