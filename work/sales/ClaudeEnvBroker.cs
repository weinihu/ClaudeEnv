using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

internal static class ClaudeEnvBrokerExecutable
{
    private const int ConnectTimeoutMilliseconds = 10000;

    private sealed class PipeAwareLauncher : IProtectionAppContainerChildLauncher
    {
        private readonly IProtectionAppContainerChildLauncher inner;
        private readonly AnonymousPipeServerStream adapterInput;
        private readonly AnonymousPipeServerStream adapterOutput;

        internal PipeAwareLauncher(IProtectionAppContainerChildLauncher inner,
            AnonymousPipeServerStream adapterInput, AnonymousPipeServerStream adapterOutput)
        { this.inner = inner; this.adapterInput = adapterInput; this.adapterOutput = adapterOutput; }

        public IProtectionBrokerProcess Launch(ProtectionAppContainerChildRequest request)
        {
            var process = inner.Launch(request);
            if (request.Kind == ProtectionAppContainerChildKind.Adapter)
            {
                adapterInput.DisposeLocalCopyOfClientHandle();
                adapterOutput.DisposeLocalCopyOfClientHandle();
            }
            return process;
        }
    }

    private sealed class AdapterReadiness : IProtectionAdapterReadiness
    {
        public void WaitForReady(ProtectionAppContainerChildRequest request, IProtectionBrokerProcess adapter,
            CancellationToken stop)
        {
            var deadline = DateTime.UtcNow.AddSeconds(10);
            while (!stop.IsCancellationRequested && DateTime.UtcNow < deadline)
            {
                if (adapter.HasExited) throw new IOException("The ClaudeEnv adapter exited before it was ready.");
                using (var client = new TcpClient())
                {
                    try
                    {
                        var connect = client.ConnectAsync(IPAddress.Loopback, requestAdapterPort(request));
                        if (connect.Wait(250) && client.Connected) return;
                    }
                    catch (AggregateException) { }
                    catch (SocketException) { }
                }
                stop.ThrowIfCancellationRequested();
            }
            throw new TimeoutException("The ClaudeEnv adapter did not become ready.");
        }

        private static int requestAdapterPort(ProtectionAppContainerChildRequest request)
        {
            // The broker child request carries the port in the command-line contract.
            // Read it from the validated adapter argument string so the launcher and
            // readiness probe use the same immutable value.
            var parts = (request.Arguments ?? String.Empty).Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
            for (var i = 0; i + 1 < parts.Length; i++)
                if (parts[i] == "--port")
                {
                    int port;
                    if (Int32.TryParse(parts[i + 1], NumberStyles.None, CultureInfo.InvariantCulture, out port)) return port;
                }
            throw new InvalidDataException("The adapter readiness port is missing.");
        }
    }

    private static int Main(string[] args)
    {
        try { Run(args).GetAwaiter().GetResult(); return 0; }
        catch (Exception error)
        {
            try { Console.Error.WriteLine("ClaudeEnv broker stopped: " + error.GetType().Name); } catch { }
            return 1;
        }
    }

    private static Task Run(string[] args)
    {
        var values = ParseArguments(args);
        var pipeName = values["pipe"];
        using (var control = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut,
            PipeOptions.Asynchronous, System.Security.Principal.TokenImpersonationLevel.Identification))
        using (var stop = new CancellationTokenSource())
        {
            control.Connect(ConnectTimeoutMilliseconds);
            var startJson = ProtectedHostProtocol.ReadMessage(control);
            if (startJson == null) throw new EndOfStreamException("The broker control pipe closed before Start.");
            var start = ProtectionBrokerMessage.Parse(startJson);
            if (start.Command != "Start") throw new InvalidDataException("The broker control pipe requires Start.");
            byte[] token = Convert.FromBase64String(start.RunToken);

            using (var adapterInput = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.Inheritable))
            using (var adapterOutput = new AnonymousPipeServerStream(PipeDirection.In, HandleInheritability.Inheritable))
            using (var job = ProtectionBrokerJob.Create())
            using (var relayChannel = new ProtectionDuplexStream(adapterOutput, adapterInput))
            {
                var adapterReadHandleText = adapterInput.GetClientHandleAsString();
                var adapterWriteHandleText = adapterOutput.GetClientHandleAsString();
                IntPtr adapterReadHandle;
                IntPtr adapterWriteHandle;
                long adapterReadValue;
                long adapterWriteValue;
                if (!Int64.TryParse(adapterReadHandleText, NumberStyles.Integer, CultureInfo.InvariantCulture, out adapterReadValue) ||
                    !Int64.TryParse(adapterWriteHandleText, NumberStyles.Integer, CultureInfo.InvariantCulture, out adapterWriteValue))
                    throw new InvalidDataException("The adapter pipe handles are invalid.");
                adapterReadHandle = new IntPtr(adapterReadValue);
                adapterWriteHandle = new IntPtr(adapterWriteValue);
                var adapterArguments = "--port " + start.AdapterPort.ToString(CultureInfo.InvariantCulture) +
                    " --read " + adapterReadValue.ToString(CultureInfo.InvariantCulture) +
                    " --write " + adapterWriteValue.ToString(CultureInfo.InvariantCulture);
                var proxy = "http://127.0.0.1:" + start.AdapterPort.ToString(CultureInfo.InvariantCulture);
                var settings = new JavaScriptSerializer().Serialize(new {
                    env = new Dictionary<string, string> {
                        { "HTTP_PROXY", proxy }, { "http_proxy", proxy },
                        { "HTTPS_PROXY", proxy }, { "https_proxy", proxy },
                        { "NO_PROXY", "localhost,127.0.0.1,::1" }, { "no_proxy", "localhost,127.0.0.1,::1" },
                        { "ALL_PROXY", "" }, { "all_proxy", "" }
                    }
                });
                var claudeArguments = "--settings \"" + settings.Replace("\"", "\\\"") + "\"";
                var request = ProtectionBrokerChildRequest.Create(start.AdapterPath, start.ClaudePath,
                    start.WorkingDirectory, start.AppContainerSid, job.Handle, start.AdapterPort,
                    new[] { adapterReadHandle, adapterWriteHandle },
                    adapterArguments, claudeArguments, true);
                var orchestration = ProtectionBrokerChildOrchestration.Create(request,
                    new PipeAwareLauncher(new WindowsProtectionAppContainerChildLauncher(), adapterInput, adapterOutput),
                    new AdapterReadiness());
                var relay = ProtectionRelayTunnel.Run(relayChannel, start.RelayPort, stop.Token);
                try
                {
                    orchestration.Prepare(stop.Token);
                    ProtectedHostProtocol.WriteMessage(control, ProtectionBrokerMessage.CreatePrepared(token,
                        orchestration.AppContainerSid, orchestration.AdapterProcessId, orchestration.ClaudeProcessId,
                        orchestration.AdapterPort, start.PolicyIds));
                    var resumed = false;
                    while (!stop.IsCancellationRequested)
                    {
                        if (relay.IsFaulted) throw new IOException("The protected relay tunnel failed.", relay.Exception);
                        var commandJson = ProtectedHostProtocol.ReadMessage(control);
                        if (commandJson == null) break;
                        var command = ProtectionBrokerMessage.Parse(commandJson);
                        if (!String.Equals(command.RunToken, start.RunToken, StringComparison.Ordinal))
                            throw new UnauthorizedAccessException("The broker control token did not match.");
                        if (command.Command == "Resume")
                        {
                            if (resumed) throw new InvalidDataException("The broker received a duplicate Resume command.");
                            orchestration.Resume();
                            resumed = true;
                            ProtectedHostProtocol.WriteMessage(control, ProtectionBrokerMessage.CreateRunning(token, orchestration.ClaudeProcessId));
                        }
                        else if (command.Command == "Heartbeat")
                        {
                            if (!resumed) throw new InvalidDataException("The broker received Heartbeat before Resume.");
                        }
                        else if (command.Command == "Stop") break;
                        else throw new InvalidDataException("The broker received an unexpected command.");
                    }
                }
                finally
                {
                    stop.Cancel();
                    try { orchestration.Dispose(); } catch { }
                    try { relay.GetAwaiter().GetResult(); } catch { }
                    Array.Clear(token, 0, token.Length);
                }
            }
        }
        return Task.FromResult(0);
    }

    private static Dictionary<string, string> ParseArguments(string[] args)
    {
        if (args == null || args.Length != 2 || args[0] != "--pipe" || String.IsNullOrWhiteSpace(args[1]))
            throw new InvalidDataException("The broker arguments are invalid.");
        return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { { "pipe", args[1] } };
    }
}
