using System;
using System.IO;
using System.Threading;

internal interface IProtectionAdapterReadiness
{
    void WaitForReady(ProtectionAppContainerChildRequest request, IProtectionBrokerProcess adapter,
        CancellationToken stop);
}

internal sealed class ProtectionBrokerChildRequest
{
    private readonly IntPtr[] adapterHandles;

    private ProtectionBrokerChildRequest(string adapterPath, string claudePath, string workingDirectory,
        string appContainerSid, IntPtr jobHandle, int adapterPort, IntPtr[] adapterHandles,
        string adapterArguments, string claudeArguments, bool resumeAdapterForReadiness)
    {
        AdapterPath = adapterPath;
        ClaudePath = claudePath;
        WorkingDirectory = workingDirectory;
        AppContainerSid = appContainerSid;
        JobHandle = jobHandle;
        AdapterPort = adapterPort;
        AdapterArguments = adapterArguments ?? String.Empty;
        ClaudeArguments = claudeArguments ?? String.Empty;
        ResumeAdapterForReadiness = resumeAdapterForReadiness;
        this.adapterHandles = (IntPtr[])adapterHandles.Clone();
    }

    public string AdapterPath { get; private set; }
    public string ClaudePath { get; private set; }
    public string WorkingDirectory { get; private set; }
    public string AppContainerSid { get; private set; }
    public IntPtr JobHandle { get; private set; }
    public int AdapterPort { get; private set; }
    public string AdapterArguments { get; private set; }
    public string ClaudeArguments { get; private set; }
    public bool ResumeAdapterForReadiness { get; private set; }
    public IntPtr[] AdapterHandles { get { return (IntPtr[])adapterHandles.Clone(); } }

    internal static ProtectionBrokerChildRequest Create(string adapterPath, string claudePath,
        string workingDirectory, string appContainerSid, IntPtr jobHandle, int adapterPort,
        IntPtr[] adapterHandles)
    {
        return Create(adapterPath, claudePath, workingDirectory, appContainerSid, jobHandle,
            adapterPort, adapterHandles, null, null, false);
    }

    internal static ProtectionBrokerChildRequest Create(string adapterPath, string claudePath,
        string workingDirectory, string appContainerSid, IntPtr jobHandle, int adapterPort,
        IntPtr[] adapterHandles, string adapterArguments, string claudeArguments,
        bool resumeAdapterForReadiness)
    {
        ValidatePath(adapterPath, "ClaudeEnvAdapter.exe", "adapterPath");
        ValidatePath(claudePath, "claude.exe", "claudePath");
        ValidatePath(workingDirectory, null, "workingDirectory");
        if (jobHandle == IntPtr.Zero || jobHandle == new IntPtr(-1))
            throw new ArgumentException("A retained kill-on-close Job Object handle is required.", "jobHandle");
        if (adapterPort < 1 || adapterPort > UInt16.MaxValue)
            throw new ArgumentOutOfRangeException("adapterPort");
        if (adapterHandles == null || adapterHandles.Length != 2)
            throw new ArgumentException("The adapter requires exactly two inherited handles.", "adapterHandles");
        foreach (var handle in adapterHandles)
            if (handle == IntPtr.Zero || handle == new IntPtr(-1))
                throw new ArgumentException("The adapter handle list contains an invalid handle.", "adapterHandles");

        try
        {
            var sid = new System.Security.Principal.SecurityIdentifier(appContainerSid);
            if (!sid.Value.StartsWith("S-1-15-2-", StringComparison.Ordinal) ||
                !String.Equals(sid.Value, appContainerSid, StringComparison.Ordinal))
                throw new ArgumentException("A canonical AppContainer SID is required.", "appContainerSid");
            return new ProtectionBrokerChildRequest(Path.GetFullPath(adapterPath), Path.GetFullPath(claudePath),
                Path.GetFullPath(workingDirectory), sid.Value, jobHandle, adapterPort, adapterHandles,
                adapterArguments, claudeArguments, resumeAdapterForReadiness);
        }
        catch (ArgumentException) { throw new ArgumentException("A canonical AppContainer SID is required.", "appContainerSid"); }
    }

    private static void ValidatePath(string path, string fileName, string parameter)
    {
        if (String.IsNullOrWhiteSpace(path) || !Path.IsPathRooted(path) ||
            path.IndexOfAny(new[] { '\0', '"', '<', '>', '|', '*', '?' }) >= 0 ||
            (fileName != null && !String.Equals(Path.GetFileName(path), fileName, StringComparison.OrdinalIgnoreCase)))
            throw new ArgumentException("The protected child path is invalid.", parameter);
    }
}

internal sealed class ProtectionBrokerChildOrchestration : IDisposable
{
    private readonly object sync = new object();
    private readonly ProtectionBrokerChildRequest request;
    private readonly IProtectionAppContainerChildLauncher launcher;
    private readonly IProtectionAdapterReadiness readiness;
    private readonly CancellationTokenSource stopSignal = new CancellationTokenSource();
    private IProtectionBrokerProcess adapter;
    private IProtectionBrokerProcess claude;
    private bool prepared;
    private bool preparing;
    private bool resumed;
    private bool stopped;
    private bool stopping;
    private bool stopRequested;
    private bool disposeInProgress;
    private bool disposed;

    private ProtectionBrokerChildOrchestration(ProtectionBrokerChildRequest request,
        IProtectionAppContainerChildLauncher launcher, IProtectionAdapterReadiness readiness)
    {
        this.request = request;
        this.launcher = launcher;
        this.readiness = readiness;
    }

    internal static ProtectionBrokerChildOrchestration Create(ProtectionBrokerChildRequest request,
        IProtectionAppContainerChildLauncher launcher, IProtectionAdapterReadiness readiness)
    {
        if (request == null) throw new ArgumentNullException("request");
        if (launcher == null) throw new ArgumentNullException("launcher");
        if (readiness == null) throw new ArgumentNullException("readiness");
        return new ProtectionBrokerChildOrchestration(request, launcher, readiness);
    }

    internal int AdapterProcessId { get { lock (sync) return adapter == null ? 0 : adapter.ProcessId; } }
    internal int ClaudeProcessId { get { lock (sync) return claude == null ? 0 : claude.ProcessId; } }
    internal string AppContainerSid { get { return request.AppContainerSid; } }
    internal int AdapterPort { get { return request.AdapterPort; } }
    internal bool HasExited
    {
        get
        {
            lock (sync)
            {
                return stopped || (adapter != null && adapter.HasExited) || (claude != null && claude.HasExited);
            }
        }
    }

    internal void Prepare(CancellationToken stop)
    {
        lock (sync)
        {
            if (prepared || preparing || stopped || stopRequested || disposed)
                throw new InvalidOperationException("The protected child orchestration is not available.");
            preparing = true;
        }
        using (var linkedStop = CancellationTokenSource.CreateLinkedTokenSource(stop, stopSignal.Token))
        try
        {
            var adapterRequest = ProtectionAppContainerChildRequest.Create(
                ProtectionAppContainerChildKind.Adapter, request.AdapterPath, request.WorkingDirectory,
                request.AppContainerSid, request.JobHandle, request.AdapterHandles,
                request.AdapterArguments);
            IProtectionBrokerProcess adapterProcess;
            lock (sync)
            {
                if (stopRequested || stopped || disposed) throw new OperationCanceledException("The protected child orchestration was stopped.");
                adapterProcess = launcher.Launch(adapterRequest);
                if (adapterProcess == null) throw new InvalidOperationException("The adapter process was not created.");
                adapter = adapterProcess;
            }
            if (request.ResumeAdapterForReadiness)
                adapterProcess.Resume();
            linkedStop.Token.ThrowIfCancellationRequested();
            readiness.WaitForReady(adapterRequest, adapterProcess, linkedStop.Token);
            linkedStop.Token.ThrowIfCancellationRequested();

            var claudeRequest = ProtectionAppContainerChildRequest.Create(
                ProtectionAppContainerChildKind.Claude, request.ClaudePath, request.WorkingDirectory,
                request.AppContainerSid, request.JobHandle, new IntPtr[0], request.ClaudeArguments);
            lock (sync)
            {
                if (stopRequested || stopped || disposed) throw new OperationCanceledException("The protected child orchestration was stopped.");
                var claudeProcess = launcher.Launch(claudeRequest);
                if (claudeProcess == null) throw new InvalidOperationException("The Claude process was not created.");
                claude = claudeProcess;
                prepared = true;
            }
        }
        catch (Exception failure)
        {
            try { StopAndWait(); }
            catch (Exception cleanupFailure) { throw new AggregateException("Protected child preparation and cleanup failed.", failure, cleanupFailure); }
            throw;
        }
        finally
        {
            lock (sync)
            {
                preparing = false;
                Monitor.PulseAll(sync);
            }
        }
    }

    internal void Resume()
    {
        lock (sync)
        {
            if (!prepared || resumed || stopped || adapter == null || claude == null)
                throw new InvalidOperationException("The protected children are not ready to resume.");
            resumed = true;
        }
        try
        {
            if (!request.ResumeAdapterForReadiness)
                adapter.Resume();
            claude.Resume();
        }
        catch
        {
            try { StopAndWait(); }
            catch { }
            throw;
        }
    }

    internal void StopAndWait()
    {
        stopSignal.Cancel();
        lock (sync)
        {
            while (stopping) Monitor.Wait(sync);
            if (stopped) return;
            stopRequested = true;
            stopping = true;
        }
        Exception firstFailure = null;
        try
        {
            try { StopProcess(claude); }
            catch (Exception error) { firstFailure = error; }
            try { StopProcess(adapter); }
            catch (Exception error)
            {
                firstFailure = firstFailure == null ? error : new AggregateException(firstFailure, error);
            }
            if (firstFailure != null) throw firstFailure;
            lock (sync) stopped = true;
        }
        finally
        {
            lock (sync)
            {
                stopping = false;
                Monitor.PulseAll(sync);
            }
        }
    }

    private static void StopProcess(IProtectionBrokerProcess process)
    {
        if (process == null) return;
        process.StopAndWait();
        process.Dispose();
    }

    public void Dispose()
    {
        lock (sync)
        {
            while (disposeInProgress) Monitor.Wait(sync);
            if (disposed) return;
            disposeInProgress = true;
        }
        try
        {
            StopAndWait();
            lock (sync) disposed = true;
        }
        catch
        {
            lock (sync) disposed = false;
            throw;
        }
        finally
        {
            lock (sync)
            {
                disposeInProgress = false;
                Monitor.PulseAll(sync);
            }
        }
    }
}
