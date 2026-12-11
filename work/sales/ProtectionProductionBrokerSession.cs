using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

internal sealed class ProtectionProductionBrokerSession : IProtectionBrokerSession
{
    private readonly object sync = new object();
    private readonly IProtectionBrokerProcess broker;
    private readonly NamedPipeServerStream pipe;
    private readonly byte[] runToken;
    private readonly WindowsWfpPolicySession policy;
    private readonly ProtectionAppContainerProfile profile;
    private readonly ProtectionSessionJournalStore journals;
    private readonly WindowsWfpPolicyIdentity identity;
    private bool stopped;
    private bool dynamicClosed;
    private bool persistentRemoved;
    private bool disposed;

    private ProtectionProductionBrokerSession(IProtectionBrokerProcess broker, NamedPipeServerStream pipe,
        byte[] runToken, WindowsWfpPolicySession policy, ProtectionAppContainerProfile profile,
        ProtectionSessionJournalStore journals, WindowsWfpPolicyIdentity identity,
        string appContainerSid, int adapterProcessId, int claudeProcessId, int adapterPort, string[] policyIds)
    {
        this.broker = broker;
        this.pipe = pipe;
        this.runToken = runToken;
        this.policy = policy;
        this.profile = profile;
        this.journals = journals;
        this.identity = identity;
        AppContainerSid = appContainerSid;
        AdapterProcessId = adapterProcessId;
        ClaudeProcessId = claudeProcessId;
        AdapterPort = adapterPort;
        PolicyIds = (string[])policyIds.Clone();
    }

    public string AppContainerSid { get; private set; }
    public int AdapterProcessId { get; private set; }
    public int ClaudeProcessId { get; private set; }
    public int AdapterPort { get; private set; }
    public string[] PolicyIds { get; private set; }
    public bool HasExited { get { return broker.HasExited || !pipe.IsConnected; } }

    internal static IProtectionBrokerSession Create(ProtectionHostMessage start,
        ProtectionPipePeerIdentity peer, CancellationToken stop)
    {
        if (start == null || start.Command != "Start")
            throw new InvalidDataException("The protected session requires a validated Start request.");
        if (peer == null) throw new UnauthorizedAccessException("The protected session has no authenticated UI peer.");
        stop.ThrowIfCancellationRequested();

        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (String.IsNullOrWhiteSpace(programFiles)) throw new InvalidOperationException("Windows Program Files is unavailable.");
        var root = Path.Combine(programFiles, "ClaudeEnv");
        var brokerPath = Path.Combine(root, "ClaudeEnvBroker.exe");
        var adapterPath = Path.Combine(root, "ClaudeEnvAdapter.exe");
        try { ProtectionRuntimePackage.ValidateInstalled(root); }
        catch (InvalidDataException error) { throw new InvalidOperationException("The signed ClaudeEnv broker package is unavailable.", error); }
        if (!File.Exists(start.Executable) || !String.Equals(Path.GetFileName(start.Executable), "claude.exe", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("The selected Claude executable is unavailable.");

        var adapterPort = ReserveLoopbackPort();
        var profileName = "ClaudeEnv." + Guid.NewGuid().ToString("N");
        IntPtr userToken = IntPtr.Zero;
        ProtectionAppContainerProfile profile = null;
        WindowsWfpPolicySession policy = null;
        ProtectionSessionJournalStore journals = null;
        WindowsWfpPolicyIdentity identity = null;
        IProtectionBrokerProcess broker = null;
        NamedPipeServerStream pipe = null;
        byte[] runToken = NewRunToken();
        try
        {
            userToken = new WindowsProtectionBrokerUserTokenProvider().Query(peer.SessionId);
            profile = ProtectionAppContainerProfile.Create(profileName, peer.UserSid, userToken);
            identity = WindowsWfpPolicySession.Prepare(profile.AppContainerSid, adapterPort);
            journals = ProtectionSessionJournalStore.CreateProduction();
            journals.Write(identity, profile.Name, profile.UserSid);
            policy = WindowsWfpPolicySession.Create(identity);
            policy.Install();

            var pipeName = ProtectionPipeServer.CreateBrokerPipeName();
            pipe = ProtectionPipeServer.CreateBrokerPipeServer(pipeName, peer.LogonSid);
            var launch = ProtectionBrokerLaunchRequest.CreateForBroker(brokerPath, root,
                profile.AppContainerSid, adapterPort, start.RelayPort,
                peer.SessionId, userToken, "--pipe \"" + pipeName + "\"");
            broker = new WindowsProtectionBrokerProcessLauncher(new WindowsProtectionBrokerUserTokenProvider()).Launch(launch);
            broker.Resume();
            WaitForConnection(pipe, stop);
            var brokerPeer = ProtectionPipePeerIdentity.Inspect(pipe);
            ProtectionPipeAuthenticator.AuthorizeBrokerPeer(brokerPeer, brokerPeer, broker.ProcessId, peer);
            ProtectedHostProtocol.WriteMessage(pipe, ProtectionBrokerMessage.CreateStart(runToken,
                profile.AppContainerSid, adapterPath, start.Executable, start.WorkingDirectory,
                start.ClaudeConfigDirectory, adapterPort, start.RelayPort, BuildPolicyIds(identity)));
            var prepared = ReadBrokerMessage(pipe, stop);
            if (prepared.Command != "Prepared" || !String.Equals(prepared.AppContainerSid, profile.AppContainerSid, StringComparison.Ordinal) ||
                prepared.AdapterPort != adapterPort || prepared.AdapterProcessId < 1 || prepared.ClaudeProcessId < 1)
                throw new InvalidDataException("The broker returned invalid preparation metadata.");

            if (userToken != IntPtr.Zero) { CloseHandle(userToken); userToken = IntPtr.Zero; }
            return new ProtectionProductionBrokerSession(broker, pipe, runToken, policy, profile, journals,
                identity, prepared.AppContainerSid, prepared.AdapterProcessId, prepared.ClaudeProcessId,
                prepared.AdapterPort, prepared.PolicyIds);
        }
        catch (Exception failure)
        {
            if (userToken != IntPtr.Zero) CloseHandle(userToken);
            Exception cleanup = null;
            try { if (broker != null) broker.StopAndWait(); } catch (Exception error) { cleanup = error; }
            try { if (pipe != null) pipe.Dispose(); } catch (Exception error) { cleanup = cleanup == null ? error : new AggregateException(cleanup, error); }
            try { if (policy != null) policy.Dispose(); } catch (Exception error) { cleanup = cleanup == null ? error : new AggregateException(cleanup, error); }
            try
            {
                if (profile != null && !WindowsAppContainerProfileRecovery.TryDelete(profile.UserSid, profile.Name))
                    throw new InvalidOperationException("The AppContainer profile could not be removed during rollback.");
            }
            catch (Exception error) { cleanup = cleanup == null ? error : new AggregateException(cleanup, error); }
            try { if (journals != null && identity != null && profile != null) journals.Delete(identity, profile.Name, profile.UserSid); }
            catch (Exception error) { cleanup = cleanup == null ? error : new AggregateException(cleanup, error); }
            if (cleanup != null) throw new AggregateException("Protected broker startup and cleanup both failed.", failure, cleanup);
            throw;
        }
    }

    public void Resume()
    {
        lock (sync)
        {
            if (disposed || stopped) throw new ObjectDisposedException("ProtectionProductionBrokerSession");
            ProtectedHostProtocol.WriteMessage(pipe, ProtectionBrokerMessage.CreateCommand("Resume", runToken));
            var response = ReadBrokerMessage(pipe, CancellationToken.None);
            if (response.Command != "Running" || response.ClaudeProcessId != ClaudeProcessId)
                throw new InvalidDataException("The broker did not confirm Claude is running.");
        }
    }

    public void StopAndWait()
    {
        lock (sync)
        {
            if (stopped) return;
            stopped = true;
            try
            {
                if (pipe.IsConnected) ProtectedHostProtocol.WriteMessage(pipe, ProtectionBrokerMessage.CreateCommand("Stop", runToken));
            }
            catch (IOException) { }
            try { broker.StopAndWait(); }
            finally { try { pipe.Dispose(); } catch (IOException) { } }
        }
    }

    public void CloseDynamicPermit()
    {
        lock (sync)
        {
            if (dynamicClosed) return;
            policy.CloseDynamicPermit();
            dynamicClosed = true;
        }
    }

    public void RemovePersistentState()
    {
        lock (sync)
        {
            if (persistentRemoved) return;
            policy.RemovePersistentState();
            if (!WindowsAppContainerProfileRecovery.TryDelete(profile.UserSid, profile.Name))
                throw new InvalidOperationException("The protected AppContainer profile remains active.");
            journals.Delete(identity, profile.Name, profile.UserSid);
            persistentRemoved = true;
        }
    }

    public void Dispose()
    {
        lock (sync)
        {
            if (disposed) return;
            disposed = true;
            try { StopAndWait(); } catch { }
            try { pipe.Dispose(); } catch { }
            Array.Clear(runToken, 0, runToken.Length);
        }
    }

    private static int ReserveLoopbackPort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.ExclusiveAddressUse = true;
        listener.Start();
        try { return ((IPEndPoint)listener.LocalEndpoint).Port; }
        finally { listener.Stop(); }
    }

    private static byte[] NewRunToken()
    {
        var token = new byte[ProtectionPipeAuthenticator.RunTokenLength];
        using (var random = System.Security.Cryptography.RandomNumberGenerator.Create()) random.GetBytes(token);
        return token;
    }

    private static string[] BuildPolicyIds(WindowsWfpPolicyIdentity identity)
    {
        var ids = new List<string> { identity.DynamicPermitFilterKey.ToString("D") };
        foreach (var value in identity.PersistentFilterKeys) ids.Add(value.ToString("D"));
        return ids.ToArray();
    }

    private static void WaitForConnection(NamedPipeServerStream pipe, CancellationToken stop)
    {
        var task = pipe.WaitForConnectionAsync();
        if (Task.WaitAny(new[] { task, Task.Delay(Timeout.Infinite, stop) }, 10000) < 0)
            throw new TimeoutException("The broker did not connect to its authenticated control pipe.");
        task.GetAwaiter().GetResult();
    }

    private static ProtectionBrokerMessage ReadBrokerMessage(Stream pipe, CancellationToken stop)
    {
        var read = Task.Run(() => ProtectedHostProtocol.ReadMessage(pipe));
        if (Task.WaitAny(new[] { read, Task.Delay(Timeout.Infinite, stop) }, 15000) < 0)
            throw new TimeoutException("The broker control response timed out.");
        var json = read.GetAwaiter().GetResult();
        if (json == null) throw new EndOfStreamException("The broker control pipe closed.");
        return ProtectionBrokerMessage.Parse(json);
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);
}
