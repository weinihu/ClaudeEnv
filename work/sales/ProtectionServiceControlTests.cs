using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Reflection;
using System.Runtime.ExceptionServices;
using System.Security.Principal;
using System.Threading;
using System.Threading.Tasks;

internal static class ProtectionServiceControlTests
{
    internal static void Run()
    {
        var assembly = Assembly.GetExecutingAssembly();
        var serverType = assembly.GetType("ProtectionServiceControlServer", false);
        Check(serverType != null, "production API missing: ProtectionServiceControlServer");
        var handlerType = typeof(Func<Stream, ProtectionPipePeerIdentity, byte[], ProtectionHostMessage, CancellationToken, Task>);
        var createServer = RequireMethod(serverType, "CreateFixture", serverType, handlerType);
        var start = RequireMethod(serverType, "Start", typeof(void));
        var stop = RequireMethod(serverType, "Stop", typeof(void));
        var messageType = assembly.GetType("ProtectionHostMessage", false);
        Check(messageType != null, "production API missing: ProtectionHostMessage");
        var createOpen = RequireMethod(messageType, "CreateOpenSession", typeof(string), typeof(byte[]));
        var createStart = RequireMethod(messageType, "CreateStart", typeof(string), typeof(byte[]),
            typeof(string), typeof(string), typeof(string), typeof(int));
        var write = RequireMethod(messageType, "Write", typeof(void), typeof(Stream), typeof(string));
        var read = RequireMethod(messageType, "Read", messageType, typeof(Stream));

        var runToken = new byte[ProtectionPipeAuthenticator.RunTokenLength];
        using (var random = System.Security.Cryptography.RandomNumberGenerator.Create()) random.GetBytes(runToken);
        var runTokenText = Convert.ToBase64String(runToken);
        var accepted = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        var handler = new Func<Stream, ProtectionPipePeerIdentity, byte[], ProtectionHostMessage, CancellationToken, Task>(
            (stream, peer, token, request, cancellation) =>
            {
                try
                {
                    Check(peer.SessionId == Process.GetCurrentProcess().SessionId &&
                        peer.UserSid == WindowsIdentity.GetCurrent().User.Value,
                        "private session pipe retains the authenticated user and session");
                    Check(BytesEqual(runToken, token), "run token binds the private pipe to the bootstrap challenge");
                    Check(request.Command == "Start" && request.RunToken == runTokenText,
                        "the private pipe receives a matching validated Start request");
                    accepted.TrySetResult(peer.UserSid);
                }
                catch (Exception error) { accepted.TrySetException(error); }
                return Task.FromResult(0);
            });

        var server = Invoke(createServer, null, handler);
        try
        {
            Invoke(start, server);
            using (var bootstrap = new NamedPipeClientStream(".", "ClaudeEnv-Control-v1", PipeDirection.InOut,
                PipeOptions.Asynchronous, TokenImpersonationLevel.Identification))
            {
                bootstrap.Connect(5000);
                try { Invoke(write, null, bootstrap, Invoke(createOpen, null, runToken)); }
                catch (IOException error)
                {
                    var failure = serverType.GetProperty("LastFailureType", BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public);
                    throw new InvalidOperationException("Bootstrap was closed before the request. Service failure=" +
                        (failure == null ? "unavailable" : failure.GetValue(server, null)) + ".", error);
                }
                var response = (ProtectionHostMessage)Invoke(read, null, bootstrap);
                Check(response.Command == "SessionReady", "authenticated bootstrap receives SessionReady");
                Check(response.RunToken == runTokenText, "SessionReady carries the exact run token");
                Check(System.Text.RegularExpressions.Regex.IsMatch(response.PipeName, @"\AClaudeEnv-UI-[0-9a-f]{64}\z"),
                    "SessionReady returns a random per-user UI pipe name");

                using (var session = new NamedPipeClientStream(".", response.PipeName, PipeDirection.InOut,
                    PipeOptions.Asynchronous, TokenImpersonationLevel.Identification))
                {
                    session.Connect(5000);
                    var request = Invoke(createStart, null, runToken, @"C:\fixture\claude.exe", @"C:\fixture",
                        @"C:\Users\fixture\.claude", 51234);
                    Invoke(write, null, session, request);
                    Check(accepted.Task.Wait(5000), "service accepts the authenticated private session pipe");
                    Check(accepted.Task.Result == WindowsIdentity.GetCurrent().User.Value,
                        "service fixture observes the same verified Windows user");
                }
            }
        }
        finally { Invoke(stop, server); }

        var retryAccepted = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var retryHandler = new Func<Stream, ProtectionPipePeerIdentity, byte[], ProtectionHostMessage, CancellationToken, Task>(
            (stream, peer, token, request, cancellation) =>
            {
                retryAccepted.TrySetResult(request.Command == "Start");
                return Task.FromResult(0);
            });
        var malformedServer = Invoke(createServer, null, retryHandler);
        try
        {
            Invoke(start, malformedServer);
            using (var malformed = new NamedPipeClientStream(".", "ClaudeEnv-Control-v1", PipeDirection.InOut))
            {
                malformed.Connect(5000);
                try { ProtectedHostProtocol.WriteMessage(malformed, "{} "); }
                catch (IOException) { }
                Check(WaitForDisconnect(malformed, 5000),
                    "bootstrap rejects a malformed message without creating a private session");
            }

            using (var retry = new NamedPipeClientStream(".", "ClaudeEnv-Control-v1", PipeDirection.InOut,
                PipeOptions.Asynchronous, TokenImpersonationLevel.Identification))
            {
                retry.Connect(5000);
                Invoke(write, null, retry, Invoke(createOpen, null, runToken));
                var response = (ProtectionHostMessage)Invoke(read, null, retry);
                Check(response.Command == "SessionReady", "a malformed first client does not stop the service listener");
                using (var session = new NamedPipeClientStream(".", response.PipeName, PipeDirection.InOut,
                    PipeOptions.Asynchronous, TokenImpersonationLevel.Identification))
                {
                    session.Connect(5000);
                    Invoke(write, null, session, Invoke(createStart, null, runToken, @"C:\fixture\claude.exe",
                        @"C:\fixture", @"C:\Users\fixture\.claude", 51234));
                    Check(retryAccepted.Task.Wait(5000) && retryAccepted.Task.Result,
                        "a new authenticated client can start after the malformed attempt is rejected");
                }
            }
        }
        finally { Invoke(stop, malformedServer); }

        TestBootstrapPipeSquatting(createServer, start, stop, handler);

        TestHostClientLease(assembly, serverType, handlerType, createServer, start, stop, messageType);
        TestHostClientResumeFailureClosesPipe(assembly, serverType, handlerType, createServer, start, stop, messageType);
        TestHostClientRunningCallbackFailureClosesPipe(assembly, serverType, handlerType, createServer, start, stop, messageType);
    }

    private static void TestBootstrapPipeSquatting(MethodInfo createServer, MethodInfo start, MethodInfo stop,
        Func<Stream, ProtectionPipePeerIdentity, byte[], ProtectionHostMessage, CancellationToken, Task> handler)
    {
        using (var squatter = new NamedPipeServerStream("ClaudeEnv-Control-v1", PipeDirection.InOut, 1,
            PipeTransmissionMode.Byte, PipeOptions.Asynchronous))
        {
            var service = Invoke(createServer, null, handler);
            var rejected = false;
            try { Invoke(start, service); }
            catch (InvalidOperationException) { rejected = true; }
            finally
            {
                Invoke(stop, service);
                ((IDisposable)service).Dispose();
            }
            Check(rejected, "the service refuses to start when an untrusted process owns the bootstrap pipe name");
        }
    }

    private static void TestHostClientLease(Assembly assembly, Type serverType, Type handlerType,
        MethodInfo createServer, MethodInfo start, MethodInfo stop, Type messageType)
    {
        var hostClientType = assembly.GetType("ProtectionHostClient", false);
        Check(hostClientType != null, "production API missing: ProtectionHostClient");
        var startClient = RequireMethod(hostClientType, "Start", hostClientType,
            typeof(string), typeof(string), typeof(string), typeof(int), typeof(Action<Action>), typeof(int));
        var dispose = RequireMethod(hostClientType, "Dispose", typeof(void));
        var processId = hostClientType.GetProperty("ProcessId");
        var hasExited = hostClientType.GetProperty("HasExited");
        Check(processId != null && hasExited != null, "host client exposes the protected process lease state");

        var createPrepared = RequireMethod(messageType, "CreatePrepared", typeof(string), typeof(byte[]),
            typeof(string), typeof(int), typeof(int), typeof(int), typeof(string[]));
        var createRunning = RequireMethod(messageType, "CreateRunning", typeof(string), typeof(byte[]), typeof(int));
        var write = RequireMethod(messageType, "Write", typeof(void), typeof(Stream), typeof(string));
        var read = RequireMethod(messageType, "Read", messageType, typeof(Stream));
        var completed = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        var expectedProcessId = Process.GetCurrentProcess().Id;
        var runToken = new byte[ProtectionPipeAuthenticator.RunTokenLength];
        var handler = new Func<Stream, ProtectionPipePeerIdentity, byte[], ProtectionHostMessage, CancellationToken, Task>(
            (stream, peer, token, request, cancellation) =>
            {
                try
                {
                    Invoke(write, null, stream, Invoke(createPrepared, null, token, "S-1-15-2-1",
                        41001, expectedProcessId, 43123, new[] { Guid.NewGuid().ToString("D") }));
                    var resume = (ProtectionHostMessage)Invoke(read, null, stream);
                    Check(resume.Command == "Resume", "host client requests resume only after Prepared");
                    Invoke(write, null, stream, Invoke(createRunning, null, token, expectedProcessId));
                    var command = (ProtectionHostMessage)Invoke(read, null, stream);
                    var sawHeartbeat = false;
                    while (command.Command == "Heartbeat")
                    {
                        sawHeartbeat = true;
                        command = (ProtectionHostMessage)Invoke(read, null, stream);
                    }
                    Check(command.Command == "Stop", "disposing the process lease sends Stop to the service");
                    completed.TrySetResult(sawHeartbeat ? "Heartbeat+Stop" : command.Command);
                }
                catch (Exception error) { completed.TrySetException(error); }
                return Task.FromResult(0);
            });

        var server = Invoke(createServer, null, handler);
        object lease = null;
        try
        {
            Invoke(start, server);
            var authorizeResume = new Action<Action>(resume =>
            {
                Thread.Sleep(2500);
                resume();
            });
            lease = Invoke(startClient, null, @"C:\fixture\claude.exe", @"C:\fixture",
                @"C:\Users\fixture\.claude", 43123, authorizeResume, expectedProcessId);
            Thread.Sleep(2500);
            Check((int)processId.GetValue(lease, null) == expectedProcessId,
                "host client returns the service-owned Claude PID");
            Check(!(bool)hasExited.GetValue(lease, null), "host client reports a running protected process lease");
        }
        finally
        {
            if (lease != null) Invoke(dispose, lease);
            Invoke(stop, server);
        }

        Check(completed.Task.Wait(5000) && completed.Task.Result == "Heartbeat+Stop",
            "the running host-client renews its lease and disposal reaches the service session");
    }

    private static void TestHostClientResumeFailureClosesPipe(Assembly assembly, Type serverType, Type handlerType,
        MethodInfo createServer, MethodInfo start, MethodInfo stop, Type messageType)
    {
        var hostClientType = assembly.GetType("ProtectionHostClient", false);
        Check(hostClientType != null, "production API missing: ProtectionHostClient");
        var startClient = RequireMethod(hostClientType, "Start", hostClientType,
            typeof(string), typeof(string), typeof(string), typeof(int), typeof(Action<Action>), typeof(int));
        var createPrepared = RequireMethod(messageType, "CreatePrepared", typeof(string), typeof(byte[]),
            typeof(string), typeof(int), typeof(int), typeof(int), typeof(string[]));
        var write = RequireMethod(messageType, "Write", typeof(void), typeof(Stream), typeof(string));
        var read = RequireMethod(messageType, "Read", messageType, typeof(Stream));
        var observedStop = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var handler = new Func<Stream, ProtectionPipePeerIdentity, byte[], ProtectionHostMessage, CancellationToken, Task>(
            (stream, peer, token, request, cancellation) =>
            {
                try
                {
                    Invoke(write, null, stream, Invoke(createPrepared, null, token, "S-1-15-2-1",
                        41002, Process.GetCurrentProcess().Id, 43124, new[] { Guid.NewGuid().ToString("D") }));
                    var command = (ProtectionHostMessage)Invoke(read, null, stream);
                    observedStop.TrySetResult(command.Command == "Stop");
                }
                catch (IOException) { observedStop.TrySetResult(false); }
                catch (Exception error) { observedStop.TrySetException(error); }
                return Task.FromResult(0);
            });
        var server = Invoke(createServer, null, handler);
        try
        {
            Invoke(start, server);
            var failed = false;
            try
            {
                Invoke(startClient, null, @"C:\fixture\claude.exe", @"C:\fixture",
                    @"C:\Users\fixture\.claude", 43124, new Action<Action>(resume =>
                    {
                        throw new IOException("The route health check failed before Claude resumed.");
                    }), Process.GetCurrentProcess().Id);
            }
            catch (IOException) { failed = true; }
            Check(failed, "a failed route authorization prevents a host-client lease from returning");
        }
        finally { Invoke(stop, server); }

        Check(observedStop.Task.Wait(5000) && observedStop.Task.Result,
            "failed route authorization closes the prepared service session with Stop");
    }

    private static void TestHostClientRunningCallbackFailureClosesPipe(Assembly assembly, Type serverType,
        Type handlerType, MethodInfo createServer, MethodInfo start, MethodInfo stop, Type messageType)
    {
        var hostClientType = assembly.GetType("ProtectionHostClient", false);
        Check(hostClientType != null, "production API missing: ProtectionHostClient");
        var startClient = RequireMethod(hostClientType, "Start", hostClientType,
            typeof(string), typeof(string), typeof(string), typeof(int), typeof(Action<Action>), typeof(int));
        var createPrepared = RequireMethod(messageType, "CreatePrepared", typeof(string), typeof(byte[]),
            typeof(string), typeof(int), typeof(int), typeof(int), typeof(string[]));
        var createRunning = RequireMethod(messageType, "CreateRunning", typeof(string), typeof(byte[]), typeof(int));
        var write = RequireMethod(messageType, "Write", typeof(void), typeof(Stream), typeof(string));
        var read = RequireMethod(messageType, "Read", messageType, typeof(Stream));
        var observedStop = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var processId = Process.GetCurrentProcess().Id;
        var handler = new Func<Stream, ProtectionPipePeerIdentity, byte[], ProtectionHostMessage, CancellationToken, Task>(
            (stream, peer, token, request, cancellation) =>
            {
                try
                {
                    Invoke(write, null, stream, Invoke(createPrepared, null, token, "S-1-15-2-1",
                        41003, processId, 43125, new[] { Guid.NewGuid().ToString("D") }));
                    var resume = (ProtectionHostMessage)Invoke(read, null, stream);
                    Check(resume.Command == "Resume", "service receives Resume before confirming Running");
                    Invoke(write, null, stream, Invoke(createRunning, null, token, processId));
                    var stopCommand = (ProtectionHostMessage)Invoke(read, null, stream);
                    observedStop.TrySetResult(stopCommand.Command == "Stop");
                }
                catch (Exception error) { observedStop.TrySetException(error); }
                return Task.FromResult(0);
            });
        var server = Invoke(createServer, null, handler);
        try
        {
            Invoke(start, server);
            var failed = false;
            try
            {
                Invoke(startClient, null, @"C:\fixture\claude.exe", @"C:\fixture",
                    @"C:\Users\fixture\.claude", 43125, new Action<Action>(resume =>
                    {
                        resume();
                        throw new IOException("The route authorization expired after Claude resumed.");
                    }), processId);
            }
            catch (IOException) { failed = true; }
            Check(failed, "a route authorization failure after Running prevents returning a lease");
        }
        finally { Invoke(stop, server); }

        Check(observedStop.Task.Wait(5000) && observedStop.Task.Result,
            "a post-resume authorization failure stops the service-owned process session");
    }

    private static bool WaitForDisconnect(Stream pipe, int timeoutMilliseconds)
    {
        var read = Task.Run(() => pipe.ReadByte());
        return read.Wait(timeoutMilliseconds) && read.Result < 0;
    }

    private static MethodInfo RequireMethod(Type type, string name, Type result, params Type[] parameters)
    {
        var method = type.GetMethod(name, BindingFlags.Static | BindingFlags.Instance |
            BindingFlags.Public | BindingFlags.NonPublic, null, parameters, null);
        Check(method != null && method.ReturnType == result, "required service control API is missing: " + name);
        return method;
    }

    private static object Invoke(MethodInfo method, object target, params object[] arguments)
    {
        try { return method.Invoke(target, arguments); }
        catch (TargetInvocationException error)
        {
            ExceptionDispatchInfo.Capture(error.InnerException).Throw();
            throw;
        }
    }

    private static bool BytesEqual(byte[] left, byte[] right)
    {
        if (left == null || right == null || left.Length != right.Length) return false;
        var difference = 0;
        for (var index = 0; index < left.Length; index++) difference |= left[index] ^ right[index];
        return difference == 0;
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
