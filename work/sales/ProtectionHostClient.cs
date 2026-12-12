using System;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

internal sealed class ProtectionHostClient : IClaudeProcessLease
{
    private const int ConnectTimeoutMilliseconds = 10000;
    private const int MessageTimeoutMilliseconds = 15000;
    private readonly object writeLock = new object();
    private readonly NamedPipeClientStream pipe;
    private readonly byte[] runToken;
    private readonly CancellationTokenSource stop = new CancellationTokenSource();
    private Task heartbeat;
    private string failure;
    private int disposed;

    public int ProcessId { get; private set; }
    public bool HasExited { get { return Volatile.Read(ref disposed) != 0 || Volatile.Read(ref failure) != null || !pipe.IsConnected; } }
    public int ExitCode { get { return Volatile.Read(ref failure) == null ? 0 : -1; } }

    private ProtectionHostClient(NamedPipeClientStream pipe, byte[] runToken, int processId)
    {
        this.pipe = pipe;
        this.runToken = runToken;
        ProcessId = processId;
    }

    internal static ProtectionHostClient Start(string executable, string workingDirectory, string claudeConfigDirectory,
        int relayPort, Action<Action> authorizeResume)
    {
        return Start(executable, workingDirectory, claudeConfigDirectory, relayPort, authorizeResume,
            ProtectionServiceDeployment.RequireRunningProcess());
    }

    private static ProtectionHostClient Start(string executable, string workingDirectory, string claudeConfigDirectory,
        int relayPort, Action<Action> authorizeResume, int serviceProcessId)
    {
        if (authorizeResume == null) throw new ArgumentNullException("authorizeResume");
        var token = new byte[ProtectionPipeAuthenticator.RunTokenLength];
        using (var random = System.Security.Cryptography.RandomNumberGenerator.Create()) random.GetBytes(token);

        NamedPipeClientStream bootstrap = null;
        NamedPipeClientStream session = null;
        ProtectionHostClient client = null;
        var resumeSent = false;
        try
        {
            bootstrap = new NamedPipeClientStream(".", ProtectionPipeServer.BootstrapPipeName,
                PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
            bootstrap.Connect(ConnectTimeoutMilliseconds);
            RequireServicePeer(bootstrap, serviceProcessId);
            ProtectionHostMessage.Write(bootstrap, ProtectionHostMessage.CreateOpenSession(token));
            var ready = ReadWithTimeout(bootstrap);
            RequireToken(ready, token);
            if (ready.Command == "Error") throw new IOException(ready.Message);
            if (ready.Command != "SessionReady" || String.IsNullOrEmpty(ready.PipeName))
                throw new InvalidDataException("The ClaudeEnv service returned an invalid session response.");

            session = new NamedPipeClientStream(".", ready.PipeName,
                PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
            session.Connect(ConnectTimeoutMilliseconds);
            RequireServicePeer(session, serviceProcessId);
            ProtectionHostMessage.Write(session, ProtectionHostMessage.CreateStart(token, executable,
                workingDirectory, claudeConfigDirectory, relayPort));
            var prepared = ReadWithTimeout(session);
            RequireToken(prepared, token);
            if (prepared.Command == "Error") throw new IOException(prepared.Message);
            if (prepared.Command != "Prepared" || prepared.ClaudeProcessId <= 0 || prepared.AdapterProcessId <= 0 ||
                prepared.AdapterPort < 1 || prepared.PolicyIds.Length == 0)
                throw new InvalidDataException("The ClaudeEnv service did not prepare a protected process session.");

            client = new ProtectionHostClient(session, token, prepared.ClaudeProcessId);
            session = null;
            authorizeResume(() =>
            {
                client.Send("Resume");
                resumeSent = true;
                var running = ReadWithTimeout(client.pipe);
                RequireToken(running, token);
                if (running.Command != "Running" || running.ClaudeProcessId != prepared.ClaudeProcessId)
                    throw new InvalidDataException("The ClaudeEnv service did not confirm the protected Claude process is running.");
            });
            if (!resumeSent) throw new InvalidOperationException("The protected route did not authorize Claude to resume.");
            client.StartHeartbeat();
            return client;
        }
        catch
        {
            try
            {
                if (client != null)
                    client.Dispose();
                else if (session != null && session.IsConnected)
                    ProtectionHostMessage.Write(session, ProtectionHostMessage.CreateCommand("Stop", token));
            }
            catch (IOException) { }
            finally
            {
                if (session != null) session.Dispose();
                if (bootstrap != null) bootstrap.Dispose();
                Array.Clear(token, 0, token.Length);
            }
            throw;
        }
        finally
        {
            if (bootstrap != null) bootstrap.Dispose();
        }
    }

    internal static void RequireServicePeer(NamedPipeClientStream pipe, int serviceProcessId)
    {
        int peerProcessId;
        if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out peerProcessId) || peerProcessId != serviceProcessId)
        {
            pipe.Dispose();
            throw new UnauthorizedAccessException("ClaudeEnv 控制管道未连接到已验证的保护服务。");
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out int processId);

    private void StartHeartbeat()
    {
        if (heartbeat != null) throw new InvalidOperationException("The protected session heartbeat is already running.");
        heartbeat = Task.Run((Func<Task>)HeartbeatLoop);
    }

    private async Task HeartbeatLoop()
    {
        try
        {
            while (!stop.IsCancellationRequested)
            {
                await Task.Delay(2000, stop.Token).ConfigureAwait(false);
                if (stop.IsCancellationRequested) break;
                Send("Heartbeat");
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception error)
        {
            failure = error.GetType().Name;
            try { pipe.Dispose(); }
            catch (IOException) { }
        }
    }

    private void Send(string command)
    {
        lock (writeLock)
        {
            if (Volatile.Read(ref disposed) != 0) throw new ObjectDisposedException("ProtectionHostClient");
            ProtectionHostMessage.Write(pipe, ProtectionHostMessage.CreateCommand(command, runToken));
        }
    }

    private static ProtectionHostMessage ReadWithTimeout(Stream stream)
    {
        var read = Task.Run(() => ProtectionHostMessage.Read(stream));
        if (!read.Wait(MessageTimeoutMilliseconds))
            throw new TimeoutException("The ClaudeEnv protected session response timed out.");
        var message = read.GetAwaiter().GetResult();
        if (message == null) throw new EndOfStreamException("The ClaudeEnv protected session pipe closed.");
        return message;
    }

    private static void RequireToken(ProtectionHostMessage message, byte[] expected)
    {
        if (message == null || message.RunToken == null) throw new InvalidDataException("The service response omitted its run token.");
        byte[] presented;
        try { presented = Convert.FromBase64String(message.RunToken); }
        catch (FormatException) { throw new InvalidDataException("The service response run token is invalid."); }
        if (presented.Length != expected.Length) throw new UnauthorizedAccessException("The service response run token did not match this session.");
        var difference = 0;
        for (var index = 0; index < expected.Length; index++) difference |= presented[index] ^ expected[index];
        Array.Clear(presented, 0, presented.Length);
        if (difference != 0) throw new UnauthorizedAccessException("The service response run token did not match this session.");
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0) return;
        stop.Cancel();
        try
        {
            if (pipe.IsConnected)
                lock (writeLock) ProtectionHostMessage.Write(pipe, ProtectionHostMessage.CreateCommand("Stop", runToken));
        }
        catch (IOException) { }
        finally
        {
            pipe.Dispose();
            stop.Dispose();
            Array.Clear(runToken, 0, runToken.Length);
        }
    }
}
