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
    private readonly ProtectionServiceSessionHost sessionHost;
    private ProtectionServiceControlServer controlServer;
    private bool running;

    internal WindowsProtectionServiceRuntime() : this(ProtectionServiceSessionHost.CreateProduction()) { }

    internal WindowsProtectionServiceRuntime(Func<ProtectionHostMessage, IProtectionBrokerSession> brokerFactory,
        TimeSpan healthLease)
        : this(new ProtectionServiceSessionHost(brokerFactory, healthLease)) { }

    internal WindowsProtectionServiceRuntime(
        Func<ProtectionHostMessage, CancellationToken, IProtectionBrokerSession> brokerFactory,
        TimeSpan healthLease)
        : this(new ProtectionServiceSessionHost(brokerFactory, healthLease)) { }

    private WindowsProtectionServiceRuntime(ProtectionServiceSessionHost sessionHost)
    {
        if (sessionHost == null) throw new ArgumentNullException("sessionHost");
        this.sessionHost = sessionHost;
    }

    internal Func<Stream, ProtectionPipePeerIdentity, byte[], ProtectionHostMessage, CancellationToken, Task>
        CreateSessionHandler()
    {
        return sessionHost.Handle;
    }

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
            var server = ProtectionServiceControlServer.CreateProduction(CreateSessionHandler());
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

}

internal static class ProtectionServiceExecutable
{
    [STAThread]
    private static void Main()
    {
        ServiceBase.Run(new ProtectionService(new WindowsProtectionServiceRuntime()));
    }
}
