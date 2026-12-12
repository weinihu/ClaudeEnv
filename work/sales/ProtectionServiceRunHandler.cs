using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

internal interface IProtectionBrokerSession : IDisposable
{
    string AppContainerSid { get; }
    int AdapterProcessId { get; }
    int ClaudeProcessId { get; }
    int AdapterPort { get; }
    string[] PolicyIds { get; }
    bool HasExited { get; }
    void Resume();
    void StopAndWait();
    void CloseDynamicPermit();
    void RemovePersistentState();
}

internal static class ProtectionServiceRunHandler
{
    private const int HealthPollMilliseconds = 100;

    internal static Task Handle(Stream control, byte[] runToken, ProtectionHostMessage start,
        Func<ProtectionHostMessage, IProtectionBrokerSession> prepare, TimeSpan healthLease,
        CancellationToken stop)
    {
        if (prepare == null) throw new ArgumentNullException("prepare");
        return HandleCore(control, runToken, start,
            (request, peer, cancellation) => prepare(request), null, healthLease, stop);
    }

    internal static Task Handle(Stream control, byte[] runToken, ProtectionHostMessage start,
        Func<ProtectionHostMessage, CancellationToken, IProtectionBrokerSession> prepare,
        TimeSpan healthLease, CancellationToken stop)
    {
        if (prepare == null) throw new ArgumentNullException("prepare");
        return HandleCore(control, runToken, start,
            (request, peer, cancellation) => prepare(request, cancellation), null, healthLease, stop);
    }

    internal static Task Handle(Stream control, byte[] runToken, ProtectionHostMessage start,
        Func<ProtectionHostMessage, ProtectionPipePeerIdentity, CancellationToken, IProtectionBrokerSession> prepare,
        ProtectionPipePeerIdentity peer, TimeSpan healthLease, CancellationToken stop)
    {
        if (prepare == null) throw new ArgumentNullException("prepare");
        return HandleCore(control, runToken, start, prepare, peer, healthLease, stop);
    }

    private static Task HandleCore(Stream control, byte[] runToken, ProtectionHostMessage start,
        Func<ProtectionHostMessage, ProtectionPipePeerIdentity, CancellationToken, IProtectionBrokerSession> prepare,
        ProtectionPipePeerIdentity peer, TimeSpan healthLease, CancellationToken stop)
    {
        if (control == null) throw new ArgumentNullException("control");
        if (!control.CanRead || !control.CanWrite)
            throw new ArgumentException("The protected service control stream must support reading and writing.", "control");
        if (runToken == null || runToken.Length != ProtectionPipeAuthenticator.RunTokenLength)
            throw new ArgumentException("The protected session token is invalid.", "runToken");
        if (start == null || start.Command != "Start")
            throw new ArgumentException("The protected session requires a validated Start request.", "start");
        if (prepare == null) throw new ArgumentNullException("prepare");
        if (healthLease <= TimeSpan.Zero) throw new ArgumentOutOfRangeException("healthLease");

        return Task.Factory.StartNew(() => Run(control, runToken, start, prepare, peer, healthLease, stop),
            CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
    }

    private static void Run(Stream control, byte[] runToken, ProtectionHostMessage start,
        Func<ProtectionHostMessage, ProtectionPipePeerIdentity, CancellationToken, IProtectionBrokerSession> prepare,
        ProtectionPipePeerIdentity peer, TimeSpan healthLease,
        CancellationToken stop)
    {
        IProtectionBrokerSession broker = null;
        ProtectionServiceRunCoordinator coordinator = null;
        var running = false;
        Exception runFailure = null;

        using (stop.Register(() =>
        {
            try { control.Dispose(); }
            catch (IOException) { }
        }))
        {
            try
            {
                broker = prepare(start, peer, stop);
                if (broker == null) throw new InvalidOperationException("The protected broker was not created.");
                coordinator = ProtectionServiceRunCoordinator.Create(broker.StopAndWait, broker.CloseDynamicPermit,
                    broker.RemovePersistentState, healthLease);
                coordinator.MarkPrepared();

                ProtectionHostMessage.Write(control, ProtectionHostMessage.CreatePrepared(runToken,
                    broker.AppContainerSid, broker.AdapterProcessId, broker.ClaudeProcessId,
                    broker.AdapterPort, broker.PolicyIds));

                var pendingRead = Task.Run(() => ProtectionHostMessage.Read(control));
                while (!stop.IsCancellationRequested)
                {
                    var completed = Task.WhenAny(pendingRead, Task.Delay(HealthPollMilliseconds, stop)).GetAwaiter().GetResult();
                    if (completed == pendingRead)
                    {
                        var message = pendingRead.GetAwaiter().GetResult();
                        if (message == null) break;
                        RequireRunToken(message, runToken);
                        if (message.Command == "Resume")
                        {
                            if (running) throw new InvalidDataException("The protected Claude session received a duplicate Resume command.");
                            coordinator.Resume(broker.Resume);
                            coordinator.MarkRunning();
                            running = true;
                            ProtectionHostMessage.Write(control,
                                ProtectionHostMessage.CreateRunning(runToken, broker.ClaudeProcessId));
                        }
                        else if (message.Command == "Heartbeat")
                        {
                            coordinator.Heartbeat();
                        }
                        else if (message.Command == "Stop")
                        {
                            coordinator.OnUiDisconnected();
                            return;
                        }
                        else
                        {
                            throw new InvalidDataException("The protected Claude session received an unexpected command.");
                        }

                        pendingRead = Task.Run(() => ProtectionHostMessage.Read(control));
                    }

                    if (broker.HasExited)
                    {
                        coordinator.OnBrokerDisconnected();
                        return;
                    }
                    if (running && coordinator.CheckHealthLease()) return;
                }
            }
            catch (Exception error)
            {
                runFailure = error;
                try
                {
                    ProtectionHostMessage.Write(control, ProtectionHostMessage.CreateError(runToken,
                        "SESSION_START_FAILED", "The protected Claude session could not be started."));
                }
                catch (Exception) { }
            }
            finally
            {
                if (coordinator != null)
                {
                    try { coordinator.OnUiDisconnected(); }
                    catch (Exception cleanupError)
                    {
                        runFailure = runFailure == null ? cleanupError : new AggregateException(runFailure, cleanupError);
                    }
                }

                if (broker != null)
                {
                    try { broker.Dispose(); }
                    catch (Exception disposeError)
                    {
                        runFailure = runFailure == null ? disposeError : new AggregateException(runFailure, disposeError);
                    }
                }

                try { control.Dispose(); }
                catch (IOException) { }
            }
        }

        Array.Clear(runToken, 0, runToken.Length);
        if (runFailure != null && !stop.IsCancellationRequested) throw new IOException("The protected Claude session failed.", runFailure);
    }

    private static void RequireRunToken(ProtectionHostMessage message, byte[] expected)
    {
        if (message == null || message.RunToken == null)
            throw new UnauthorizedAccessException("The protected session command omitted its run token.");
        byte[] presented;
        try { presented = Convert.FromBase64String(message.RunToken); }
        catch (FormatException) { throw new UnauthorizedAccessException("The protected session command run token is invalid."); }
        if (presented.Length != expected.Length)
        {
            Array.Clear(presented, 0, presented.Length);
            throw new UnauthorizedAccessException("The protected session command run token did not match.");
        }
        var difference = 0;
        for (var index = 0; index < expected.Length; index++) difference |= presented[index] ^ expected[index];
        Array.Clear(presented, 0, presented.Length);
        if (difference != 0) throw new UnauthorizedAccessException("The protected session command run token did not match.");
    }
}
