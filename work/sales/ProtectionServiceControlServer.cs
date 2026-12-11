using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Security.Principal;
using System.Threading;
using System.Threading.Tasks;

internal sealed class ProtectionServiceControlServer : IDisposable
{
    internal const int MaximumConcurrentSessions = 32;
    private const int BootstrapTimeoutMilliseconds = 5000;
    private const int SessionConnectTimeoutMilliseconds = 10000;

    private readonly Func<Stream, ProtectionPipePeerIdentity, byte[], ProtectionHostMessage, CancellationToken, Task> sessionHandler;
    private readonly CancellationTokenSource stop = new CancellationTokenSource();
    private readonly TaskCompletionSource<bool> listening = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly ConcurrentDictionary<long, NamedPipeServerStream> openPipes = new ConcurrentDictionary<long, NamedPipeServerStream>();
    private readonly ConcurrentDictionary<NamedPipeServerStream, long> pipeIds =
        new ConcurrentDictionary<NamedPipeServerStream, long>();
    private readonly ConcurrentDictionary<int, Task> sessions = new ConcurrentDictionary<int, Task>();
    private Task listener;
    private volatile string lastFailureType;
    private int nextSessionId;
    private long nextPipeId;
    private int firstBootstrapInstance;
    private int started;
    private int disposed;

    internal string LastFailureType { get { return lastFailureType; } }

    private ProtectionServiceControlServer(
        Func<Stream, ProtectionPipePeerIdentity, byte[], ProtectionHostMessage, CancellationToken, Task> sessionHandler)
    {
        if (sessionHandler == null) throw new ArgumentNullException("sessionHandler");
        this.sessionHandler = sessionHandler;
    }

    internal static ProtectionServiceControlServer CreateProduction(
        Func<Stream, ProtectionPipePeerIdentity, byte[], ProtectionHostMessage, CancellationToken, Task> sessionHandler)
    {
        return new ProtectionServiceControlServer(sessionHandler);
    }

#if PROTECTION_SERVICE_INSTALL_TESTS
    internal static ProtectionServiceControlServer CreateFixture(
        Func<Stream, ProtectionPipePeerIdentity, byte[], ProtectionHostMessage, CancellationToken, Task> sessionHandler)
    {
        return new ProtectionServiceControlServer(sessionHandler);
    }
#endif

    internal void Start()
    {
        if (Volatile.Read(ref disposed) != 0) throw new ObjectDisposedException("ProtectionServiceControlServer");
        if (Interlocked.CompareExchange(ref started, 1, 0) != 0)
            throw new InvalidOperationException("The ClaudeEnv service control server is already running.");
        listener = Task.Run((Func<Task>)Listen);
        if (Task.WaitAny(new Task[] { listening.Task }, 5000) < 0)
        {
            Stop();
            throw new TimeoutException("The ClaudeEnv service control pipe did not become ready.");
        }
        if (listening.Task.IsFaulted)
        {
            Stop();
            throw new InvalidOperationException("The ClaudeEnv service control pipe could not be created.",
                listening.Task.Exception.InnerException);
        }
    }

    private async Task Listen()
    {
        while (!stop.IsCancellationRequested)
        {
            NamedPipeServerStream bootstrap = null;
            var firstInstance = Interlocked.Exchange(ref firstBootstrapInstance, 1) == 0;
            var bootstrapCreated = false;
            Exception retryError = null;
            try
            {
                bootstrap = ProtectionPipeServer.CreateBootstrapPipeServer(firstInstance);
                if (!Track(bootstrap)) { bootstrap.Dispose(); break; }
                bootstrapCreated = true;
                listening.TrySetResult(true);
                var connect = bootstrap.WaitForConnectionAsync();
                var completed = await Task.WhenAny(connect, Task.Delay(Timeout.Infinite, stop.Token)).ConfigureAwait(false);
                if (completed != connect)
                {
                    bootstrap.Dispose();
                    break;
                }
                await connect.ConfigureAwait(false);

                if (sessions.Count >= MaximumConcurrentSessions)
                {
                    bootstrap.Dispose();
                    Untrack(bootstrap);
                    bootstrap = null;
                    continue;
                }

                var sessionId = Interlocked.Increment(ref nextSessionId);
                var sessionTask = HandleBootstrap(sessionId, bootstrap);
                if (!sessions.TryAdd(sessionId, sessionTask))
                    throw new InvalidOperationException("A service session identifier collided.");
#pragma warning disable 4014
                sessionTask.ContinueWith(completedTask =>
                {
                    var observedFailure = completedTask.Exception;
                    Task ignored;
                    sessions.TryRemove(sessionId, out ignored);
                }, TaskScheduler.Default);
#pragma warning restore 4014
                bootstrap = null;
            }
            catch (OperationCanceledException) { break; }
            catch (InvalidDataException) { }
            catch (ObjectDisposedException error)
            {
                if (stop.IsCancellationRequested) break;
                if (firstInstance && !bootstrapCreated) { FailListener(error); break; }
                retryError = error;
            }
            catch (IOException error)
            {
                if (stop.IsCancellationRequested) break;
                if (firstInstance && !bootstrapCreated) { FailListener(error); break; }
                retryError = error;
            }
            catch (UnauthorizedAccessException error)
            {
                if (stop.IsCancellationRequested) break;
                if (firstInstance && !bootstrapCreated) { FailListener(error); break; }
                retryError = error;
            }
            catch (FormatException) { }
            catch (Exception error)
            {
                if (stop.IsCancellationRequested) break;
                if (firstInstance && !bootstrapCreated) { FailListener(error); break; }
                retryError = error;
            }
            finally
            {
                if (bootstrap != null)
                {
                    Untrack(bootstrap);
                    bootstrap.Dispose();
                }
            }
            if (retryError != null) await RetryAfter(retryError).ConfigureAwait(false);
        }
        if (!listening.Task.IsCompleted && stop.IsCancellationRequested)
            listening.TrySetCanceled();
    }

    private void FailListener(Exception error)
    {
        lastFailureType = error.GetType().FullName;
        listening.TrySetException(error);
        stop.Cancel();
    }

    private async Task RetryAfter(Exception error)
    {
        lastFailureType = error.GetType().FullName;
        try { await Task.Delay(250, stop.Token).ConfigureAwait(false); }
        catch (OperationCanceledException) { }
    }

    private async Task HandleBootstrap(int sessionId, NamedPipeServerStream bootstrap)
    {
        NamedPipeServerStream uiPipe = null;
        try
        {
            var bootstrapPeer = ProtectionPipePeerIdentity.Inspect(bootstrap);
            var openMessage = await ReadWithin(bootstrap, BootstrapTimeoutMilliseconds).ConfigureAwait(false);
            if (openMessage == null || openMessage.Command != "OpenSession")
                throw new InvalidDataException("The service bootstrap accepts only OpenSession.");

            var runToken = Convert.FromBase64String(openMessage.RunToken);
            var bootstrapAuthenticator = new ProtectionPipeAuthenticator(bootstrapPeer.UserSid,
                bootstrapPeer.LogonSid, bootstrapPeer.SessionId, runToken);
            bootstrapAuthenticator.AuthorizeUiPeer(bootstrapPeer, runToken);

            var pipeName = ProtectionPipeServer.CreateUiPipeName();
            uiPipe = ProtectionPipeServer.CreateUiPipeServer(pipeName, bootstrapPeer.LogonSid);
            if (!Track(uiPipe)) throw new OperationCanceledException(stop.Token);
            ProtectionHostMessage.Write(bootstrap, ProtectionHostMessage.CreateSessionReady(pipeName, runToken));
            bootstrap.Dispose();
            Untrack(bootstrap);

            var connection = uiPipe.WaitForConnectionAsync();
            var connected = await Task.WhenAny(connection,
                Task.Delay(SessionConnectTimeoutMilliseconds, stop.Token)).ConfigureAwait(false);
            if (connected != connection)
                throw new TimeoutException("The authenticated client did not reconnect to its private service pipe.");
            await connection.ConfigureAwait(false);

            var uiPeer = ProtectionPipePeerIdentity.Inspect(uiPipe);
            if (uiPeer.PipeClientProcessId != bootstrapPeer.PipeClientProcessId ||
                uiPeer.OpenedProcessId != bootstrapPeer.OpenedProcessId ||
                uiPeer.SessionId != bootstrapPeer.SessionId ||
                !String.Equals(uiPeer.UserSid, bootstrapPeer.UserSid, StringComparison.Ordinal) ||
                !String.Equals(uiPeer.LogonSid, bootstrapPeer.LogonSid, StringComparison.Ordinal))
                throw new UnauthorizedAccessException("The private service pipe client differs from the authenticated bootstrap process.");

            var runAuthenticator = new ProtectionPipeAuthenticator(uiPeer.UserSid, uiPeer.LogonSid,
                uiPeer.SessionId, runToken);
            runAuthenticator.AuthorizeUiPeer(uiPeer, runToken);
            var startMessage = await ReadWithin(uiPipe, BootstrapTimeoutMilliseconds).ConfigureAwait(false);
            if (startMessage == null || startMessage.Command != "Start" ||
                !String.Equals(startMessage.RunToken, openMessage.RunToken, StringComparison.Ordinal))
                throw new InvalidDataException("The private service pipe did not receive its matching Start request.");

            await sessionHandler(uiPipe, uiPeer, runToken, startMessage, stop.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) { }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
        catch (TimeoutException) { }
        catch (InvalidDataException) { }
        catch (FormatException) { }
        catch (Exception error) { lastFailureType = error.GetType().FullName; }
        finally
        {
            if (uiPipe != null)
            {
                Untrack(uiPipe);
                uiPipe.Dispose();
            }
            Untrack(bootstrap);
            bootstrap.Dispose();
        }
    }

    private async Task<ProtectionHostMessage> ReadWithin(Stream pipe, int milliseconds)
    {
        var read = Task.Run(() => ProtectionHostMessage.Read(pipe));
        var completed = await Task.WhenAny(read, Task.Delay(milliseconds, stop.Token)).ConfigureAwait(false);
        if (completed != read) throw new TimeoutException("The service pipe message timed out.");
        return await read.ConfigureAwait(false);
    }

    private bool Track(NamedPipeServerStream pipe)
    {
        if (stop.IsCancellationRequested) return false;
        var id = Interlocked.Increment(ref nextPipeId);
        if (!pipeIds.TryAdd(pipe, id)) throw new InvalidOperationException("A service pipe was tracked twice.");
        if (!openPipes.TryAdd(id, pipe))
        {
            long ignored;
            pipeIds.TryRemove(pipe, out ignored);
            throw new InvalidOperationException("A service pipe identity collided.");
        }
        if (stop.IsCancellationRequested)
        {
            Untrack(pipe);
            return false;
        }
        return true;
    }

    private void Untrack(NamedPipeServerStream pipe)
    {
        long id;
        if (!pipeIds.TryRemove(pipe, out id)) return;
        NamedPipeServerStream ignored;
        openPipes.TryRemove(id, out ignored);
    }

    internal void Stop()
    {
        if (stop.IsCancellationRequested) return;
        stop.Cancel();
        foreach (var pipe in openPipes.Values) pipe.Dispose();
        if (listener != null)
        {
            try { listener.Wait(5000); }
            catch (AggregateException) { }
        }
        var pending = new List<Task>(sessions.Values);
        if (pending.Count > 0)
        {
            try { Task.WaitAll(pending.ToArray(), 5000); }
            catch (AggregateException) { }
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0) return;
        Stop();
        stop.Dispose();
    }
}
