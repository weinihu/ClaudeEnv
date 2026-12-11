using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;

internal sealed class ProtectionBrokerSessionAdapter : IProtectionBrokerSession
{
    private readonly object sync = new object();
    private readonly ProtectionBrokerChildOrchestration children;
    private readonly string[] policyIds;
    private readonly Action closeDynamicPermit;
    private readonly Action removePersistentState;
    private bool dynamicClosed;
    private bool dynamicInProgress;
    private bool persistentRemoved;
    private bool persistentInProgress;
    private bool disposeInProgress;
    private bool disposed;

    private ProtectionBrokerSessionAdapter(ProtectionBrokerChildOrchestration children, string[] policyIds,
        Action closeDynamicPermit, Action removePersistentState)
    {
        this.children = children;
        this.policyIds = (string[])policyIds.Clone();
        this.closeDynamicPermit = closeDynamicPermit;
        this.removePersistentState = removePersistentState;
    }

    internal static ProtectionBrokerSessionAdapter Create(ProtectionBrokerChildRequest request,
        IProtectionAppContainerChildLauncher launcher, IProtectionAdapterReadiness readiness,
        string[] policyIds, Action closeDynamicPermit, Action removePersistentState, CancellationToken stop)
    {
        if (request == null) throw new ArgumentNullException("request");
        if (launcher == null) throw new ArgumentNullException("launcher");
        if (readiness == null) throw new ArgumentNullException("readiness");
        if (closeDynamicPermit == null) throw new ArgumentNullException("closeDynamicPermit");
        if (removePersistentState == null) throw new ArgumentNullException("removePersistentState");
        ValidatePolicyIds(policyIds);
        var children = ProtectionBrokerChildOrchestration.Create(request, launcher, readiness);
        try
        {
            children.Prepare(stop);
            return new ProtectionBrokerSessionAdapter(children, policyIds,
                closeDynamicPermit, removePersistentState);
        }
        catch (Exception failure)
        {
            try { children.Dispose(); }
            catch (Exception cleanupFailure)
            {
                throw new AggregateException("Protected broker adapter preparation and rollback failed.",
                    failure, cleanupFailure);
            }
            throw;
        }
    }

    public string AppContainerSid { get { return children.AppContainerSid; } }
    public int AdapterProcessId { get { return children.AdapterProcessId; } }
    public int ClaudeProcessId { get { return children.ClaudeProcessId; } }
    public int AdapterPort { get { return children.AdapterPort; } }
    public string[] PolicyIds { get { return (string[])policyIds.Clone(); } }
    public bool HasExited { get { return children.HasExited; } }

    public void Resume()
    {
        lock (sync)
        {
            if (disposed) throw new ObjectDisposedException("ProtectionBrokerSessionAdapter");
        }
        children.Resume();
    }

    public void StopAndWait()
    {
        children.StopAndWait();
    }

    public void CloseDynamicPermit()
    {
        lock (sync)
        {
            while (dynamicInProgress) Monitor.Wait(sync);
            if (dynamicClosed) return;
            dynamicInProgress = true;
        }
        try
        {
            closeDynamicPermit();
            lock (sync) dynamicClosed = true;
        }
        finally
        {
            lock (sync)
            {
                dynamicInProgress = false;
                Monitor.PulseAll(sync);
            }
        }
    }

    public void RemovePersistentState()
    {
        lock (sync)
        {
            while (persistentInProgress) Monitor.Wait(sync);
            if (persistentRemoved) return;
            persistentInProgress = true;
        }
        try
        {
            removePersistentState();
            lock (sync) persistentRemoved = true;
        }
        finally
        {
            lock (sync)
            {
                persistentInProgress = false;
                Monitor.PulseAll(sync);
            }
        }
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
            children.Dispose();
            lock (sync) disposed = true;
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

    private static void ValidatePolicyIds(string[] policyIds)
    {
        if (policyIds == null || policyIds.Length == 0)
            throw new InvalidDataException("The protected session requires at least one WFP policy identifier.");
        var unique = new HashSet<string>(StringComparer.Ordinal);
        foreach (var policyId in policyIds)
        {
            Guid parsed;
            if (!Guid.TryParseExact(policyId, "D", out parsed) ||
                !String.Equals(policyId, parsed.ToString("D"), StringComparison.Ordinal) ||
                !unique.Add(policyId))
                throw new InvalidDataException("The protected session policy identifiers are invalid.");
        }
    }
}

internal static class ProtectionBrokerSessionFactory
{
    internal static IProtectionBrokerSession CreateProduction(ProtectionHostMessage start,
        CancellationToken stop)
    {
        if (start == null || start.Command != "Start")
            throw new InvalidDataException("The protected session requires a validated Start request.");
        stop.ThrowIfCancellationRequested();
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (String.IsNullOrEmpty(programFiles))
            throw new InvalidOperationException("The signed ClaudeEnv broker package is unavailable.");
        var root = Path.Combine(programFiles, "ClaudeEnv");
        var broker = Path.Combine(root, "ClaudeEnvBroker.exe");
        var adapter = Path.Combine(root, "ClaudeEnvAdapter.exe");
        var claude = Path.Combine(root, "claude.exe");
        if (!File.Exists(broker) || !File.Exists(adapter) || !File.Exists(claude))
            throw new InvalidOperationException("The signed ClaudeEnv broker package is unavailable.");
        throw new InvalidOperationException(
            "The signed ClaudeEnv broker package is present but its WFP and relay runtime is not installed.");
    }

    internal static IProtectionBrokerSession CreateProduction(ProtectionHostMessage start)
    {
        return CreateProduction(start, CancellationToken.None);
    }
}
