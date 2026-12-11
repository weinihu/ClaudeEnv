using System;
using System.Diagnostics;
using System.IO;
using System.Threading;

internal sealed class ProtectionServiceRunCoordinator
{
    internal enum RunState
    {
        Starting,
        Prepared,
        Resuming,
        Running,
        Stopped
    }

    private readonly object sync = new object();
    private readonly Action terminateAndWaitBroker;
    private readonly Action closeDynamicWfpPermit;
    private readonly Action removePersistentWfpState;
    private readonly Func<long> timestampProvider;
    private readonly long leaseTicks;
    private long lastActivity;
    private bool cleanupInProgress;
    private int cleanupOwnerThreadId;

    internal RunState State { get; private set; }

    internal ProtectionServiceRunCoordinator(Action terminateAndWaitBroker, Action closeDynamicWfpPermit,
        Action removePersistentWfpState, Func<long> timestampProvider, long leaseTicks)
    {
        if (terminateAndWaitBroker == null) throw new ArgumentNullException("terminateAndWaitBroker");
        if (closeDynamicWfpPermit == null) throw new ArgumentNullException("closeDynamicWfpPermit");
        if (removePersistentWfpState == null) throw new ArgumentNullException("removePersistentWfpState");
        if (timestampProvider == null) throw new ArgumentNullException("timestampProvider");
        if (leaseTicks < 1) throw new ArgumentOutOfRangeException("leaseTicks");

        this.terminateAndWaitBroker = terminateAndWaitBroker;
        this.closeDynamicWfpPermit = closeDynamicWfpPermit;
        this.removePersistentWfpState = removePersistentWfpState;
        this.timestampProvider = timestampProvider;
        this.leaseTicks = leaseTicks;
        lastActivity = timestampProvider();
        State = RunState.Starting;
    }

    internal static ProtectionServiceRunCoordinator Create(Action terminateAndWaitBroker,
        Action closeDynamicWfpPermit, Action removePersistentWfpState, TimeSpan healthLease)
    {
        if (healthLease <= TimeSpan.Zero) throw new ArgumentOutOfRangeException("healthLease");
        var leaseTicks = checked((long)(healthLease.TotalSeconds * Stopwatch.Frequency));
        return new ProtectionServiceRunCoordinator(terminateAndWaitBroker, closeDynamicWfpPermit,
            removePersistentWfpState, Stopwatch.GetTimestamp, Math.Max(1, leaseTicks));
    }

    internal void MarkPrepared()
    {
        lock (sync)
        {
            RequireState(RunState.Starting);
            State = RunState.Prepared;
            lastActivity = timestampProvider();
        }
    }

    internal void Resume(Action resumeClaude)
    {
        if (resumeClaude == null) throw new ArgumentNullException("resumeClaude");
        lock (sync)
        {
            RequireState(RunState.Prepared);
            State = RunState.Resuming;
        }

        try
        {
            resumeClaude();
            lock (sync)
            {
                if (State != RunState.Resuming)
                    throw new IOException("The protected run stopped while Claude was resuming.");
                lastActivity = timestampProvider();
            }
        }
        catch (Exception resumeFailure)
        {
            try { Stop(); }
            catch (Exception cleanupFailure)
            {
                throw new AggregateException("Claude resume and protected cleanup both failed.", resumeFailure, cleanupFailure);
            }
            throw;
        }
    }

    internal void MarkRunning()
    {
        lock (sync)
        {
            RequireState(RunState.Resuming);
            State = RunState.Running;
            lastActivity = timestampProvider();
        }
    }

    internal void Heartbeat()
    {
        lock (sync)
        {
            RequireState(RunState.Running);
            lastActivity = timestampProvider();
        }
    }

    internal bool CheckHealthLease()
    {
        bool expired;
        lock (sync)
        {
            if (State == RunState.Stopped) return true;
            var now = timestampProvider();
            expired = now >= lastActivity && now - lastActivity >= leaseTicks;
        }
        if (expired) Stop();
        return expired;
    }

    internal void OnUiDisconnected() { Stop(); }
    internal void OnBrokerDisconnected() { Stop(); }

    private void Stop()
    {
        var currentThreadId = Thread.CurrentThread.ManagedThreadId;
        lock (sync)
        {
            while (cleanupInProgress)
            {
                if (cleanupOwnerThreadId == currentThreadId) return;
                Monitor.Wait(sync);
                if (State == RunState.Stopped) return;
            }
            if (State == RunState.Stopped) return;
            cleanupInProgress = true;
            cleanupOwnerThreadId = currentThreadId;
        }

        try
        {
            ProtectionDisconnectCoordinator.OnBrokerDisconnected(terminateAndWaitBroker,
                closeDynamicWfpPermit, removePersistentWfpState);
            lock (sync) State = RunState.Stopped;
        }
        finally
        {
            lock (sync)
            {
                cleanupInProgress = false;
                cleanupOwnerThreadId = 0;
                Monitor.PulseAll(sync);
            }
        }
    }

    private void RequireState(RunState expected)
    {
        if (State != expected)
            throw new InvalidOperationException("The protected run received an out-of-order lifecycle event.");
    }
}
