using System;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Linq.Expressions;
using System.Reflection;
using System.Runtime.ExceptionServices;
using System.Runtime.Remoting.Messaging;
using System.Runtime.Remoting.Proxies;
using System.Security.Principal;
using System.Threading;
using System.Threading.Tasks;

internal static class ProtectionServiceRunTests
{
    private sealed class BrokerFake : RealProxy
    {
        private readonly object owner;
        private readonly Type interfaceType;

        internal BrokerFake(Type interfaceType, object owner) : base(interfaceType)
        {
            this.interfaceType = interfaceType;
            this.owner = owner;
        }

        public override IMessage Invoke(IMessage message)
        {
            var call = (IMethodCallMessage)message;
            if (call.MethodName == "get_AppContainerSid") return Return("S-1-15-2-1", call);
            if (call.MethodName == "get_AdapterProcessId") return Return(4101, call);
            if (call.MethodName == "get_ClaudeProcessId") return Return(4102, call);
            if (call.MethodName == "get_AdapterPort") return Return(43123, call);
            if (call.MethodName == "get_PolicyIds") return Return(new[] { Guid.NewGuid().ToString("D") }, call);
            if (call.MethodName == "get_HasExited") return Return(((FakeState)owner).HasExited, call);
            if (call.MethodName == "Resume") { InvokeOwner("Resume"); return Return(null, call); }
            if (call.MethodName == "StopAndWait") { InvokeOwner("StopAndWait"); return Return(null, call); }
            if (call.MethodName == "CloseDynamicPermit") { InvokeOwner("CloseDynamicPermit"); return Return(null, call); }
            if (call.MethodName == "RemovePersistentState") { InvokeOwner("RemovePersistentState"); return Return(null, call); }
            if (call.MethodName == "Dispose") { InvokeOwner("Dispose"); return Return(null, call); }
            throw new MissingMethodException(interfaceType.FullName, call.MethodName);
        }

        private void InvokeOwner(string methodName)
        {
            owner.GetType().GetMethod(methodName, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)
                .Invoke(owner, null);
        }

        private static IMessage Return(object value, IMethodCallMessage call)
        {
            return new ReturnMessage(value, null, 0, call.LogicalCallContext, call);
        }
    }

    private sealed class FakeState
    {
        internal readonly System.Collections.Generic.List<string> Calls = new System.Collections.Generic.List<string>();
        internal volatile bool HasExited;
        internal void Resume() { Calls.Add("resume"); }
        internal void StopAndWait() { Calls.Add("broker-stopped"); }
        internal void CloseDynamicPermit() { Calls.Add("dynamic-closed"); }
        internal void RemovePersistentState() { Calls.Add("persistent-removed"); }
        internal void Dispose() { Calls.Add("disposed"); }
    }

    private static Type messageType;
    private static MethodInfo read;
    private static MethodInfo write;

    internal static void Run()
    {
        var assembly = Assembly.GetExecutingAssembly();
        var handlerType = assembly.GetType("ProtectionServiceRunHandler", false);
        Check(handlerType != null, "production API missing: ProtectionServiceRunHandler");
        var brokerType = assembly.GetType("IProtectionBrokerSession", false);
        Check(brokerType != null, "production API missing: IProtectionBrokerSession");
        messageType = assembly.GetType("ProtectionHostMessage", true);
        read = RequireMethod(messageType, "Read", messageType, typeof(Stream));
        write = RequireMethod(messageType, "Write", typeof(void), typeof(Stream), typeof(string));
        var startMethod = RequireMethod(messageType, "CreateStart", typeof(string), typeof(byte[]),
            typeof(string), typeof(string), typeof(string), typeof(int));
        var commandMethod = RequireMethod(messageType, "CreateCommand", typeof(string), typeof(string), typeof(byte[]));
        var handle = RequireMethod(handlerType, "Handle", typeof(Task), typeof(Stream), typeof(byte[]),
            messageType, typeof(Func<,>).MakeGenericType(messageType, brokerType), typeof(TimeSpan), typeof(CancellationToken));

        TestPreparedResumeHeartbeatAndStop(handle, brokerType, startMethod, commandMethod);
        TestDisconnectCleansBeforeReturning(handle, brokerType, startMethod);
        TestHealthLeaseExpiryCleansRun(handle, brokerType, startMethod);
        TestHeartbeatRenewsHealthLease(handle, brokerType, startMethod);
        TestBrokerExitCleansRun(handle, brokerType, startMethod, commandMethod);
        TestStartupFailureReturnsSafeError(handle, brokerType, startMethod);
    }

    private static void TestPreparedResumeHeartbeatAndStop(MethodInfo handle, Type brokerType,
        MethodInfo startMethod, MethodInfo commandMethod)
    {
        var state = new FakeState();
        using (var connection = CreateConnection())
        using (var cancellation = new CancellationTokenSource())
        {
            var token = NewToken();
            var start = (ProtectionHostMessage)Parse(Invoke(startMethod, null, token, @"C:\fixture\claude.exe",
                @"C:\fixture", @"C:\Users\fixture\.claude", 43123));
            var task = (Task)StartHandler(handle, brokerType, connection.Server, token, start, state,
                TimeSpan.FromSeconds(2), cancellation.Token);

            var prepared = ReadClient(connection.Client, task);
            Check(prepared.Command == "Prepared" && prepared.ClaudeProcessId == 4102 && prepared.AdapterPort == 43123,
                "service reports Prepared only after broker preparation completes");
            Check(state.Calls.Count == 0, "Claude remains suspended until Resume is received");

            WriteClient(connection.Client, Invoke(commandMethod, null, "Resume", token));
            var running = ReadClient(connection.Client, task);
            Check(running.Command == "Running" && running.ClaudeProcessId == 4102,
                "service reports Running only after broker resume succeeds");
            Check(state.Calls.SequenceEqual(new[] { "resume" }), "broker resumes Claude after the authenticated Resume command");

            WriteClient(connection.Client, Invoke(commandMethod, null, "Heartbeat", token));
            Thread.Sleep(50);
            WriteClient(connection.Client, Invoke(commandMethod, null, "Stop", token));
            Check(task.Wait(3000), "Stop completes protected-session cleanup");
            Check(state.Calls.SequenceEqual(new[] { "resume", "broker-stopped", "dynamic-closed", "persistent-removed", "disposed" }),
                "Stop terminates the broker job before removing WFP state");
        }
    }

    private static void TestDisconnectCleansBeforeReturning(MethodInfo handle, Type brokerType, MethodInfo startMethod)
    {
        var state = new FakeState();
        using (var connection = CreateConnection())
        using (var cancellation = new CancellationTokenSource())
        {
            var token = NewToken();
            var start = (ProtectionHostMessage)Parse(Invoke(startMethod, null, token, @"C:\fixture\claude.exe",
                @"C:\fixture", @"C:\Users\fixture\.claude", 43123));
            var task = (Task)StartHandler(handle, brokerType, connection.Server, token, start, state,
                TimeSpan.FromSeconds(2), cancellation.Token);
            Check(ReadClient(connection.Client, task).Command == "Prepared", "disconnect fixture receives Prepared");
            WriteClient(connection.Client, ProtectionHostMessageText("Resume", token));
            Check(ReadClient(connection.Client, task).Command == "Running", "disconnect fixture reaches Running");
            connection.Client.Dispose();
            Check(task.Wait(3000), "UI disconnect completes protected-session cleanup");
            Check(state.Calls.SequenceEqual(new[] { "resume", "broker-stopped", "dynamic-closed", "persistent-removed", "disposed" }),
                "UI disconnect terminates the broker job before removing WFP state");
        }
    }

    private static void TestHealthLeaseExpiryCleansRun(MethodInfo handle, Type brokerType, MethodInfo startMethod)
    {
        var state = new FakeState();
        using (var connection = CreateConnection())
        using (var cancellation = new CancellationTokenSource())
        {
            var token = NewToken();
            var start = (ProtectionHostMessage)Parse(Invoke(startMethod, null, token, @"C:\fixture\claude.exe",
                @"C:\fixture", @"C:\Users\fixture\.claude", 43123));
            var task = (Task)StartHandler(handle, brokerType, connection.Server, token, start, state,
                TimeSpan.FromMilliseconds(250), cancellation.Token);
            Check(ReadClient(connection.Client, task).Command == "Prepared", "health fixture receives Prepared");
            WriteClient(connection.Client, ProtectionHostMessageText("Resume", token));
            Check(ReadClient(connection.Client, task).Command == "Running", "health fixture reaches Running");
            Check(task.Wait(3000), "health lease expiry stops the protected session");
            Check(state.Calls.SequenceEqual(new[] { "resume", "broker-stopped", "dynamic-closed", "persistent-removed", "disposed" }),
                "health lease expiry terminates the broker job before removing WFP state");
        }
    }

    private static void TestHeartbeatRenewsHealthLease(MethodInfo handle, Type brokerType, MethodInfo startMethod)
    {
        var state = new FakeState();
        using (var connection = CreateConnection())
        using (var cancellation = new CancellationTokenSource())
        {
            var token = NewToken();
            var start = (ProtectionHostMessage)Parse(Invoke(startMethod, null, token, @"C:\fixture\claude.exe",
                @"C:\fixture", @"C:\Users\fixture\.claude", 43123));
            var task = (Task)StartHandler(handle, brokerType, connection.Server, token, start, state,
                TimeSpan.FromMilliseconds(300), cancellation.Token);
            Check(ReadClient(connection.Client, task).Command == "Prepared", "heartbeat fixture receives Prepared");
            WriteClient(connection.Client, ProtectionHostMessageText("Resume", token));
            Check(ReadClient(connection.Client, task).Command == "Running", "heartbeat fixture reaches Running");

            for (var index = 0; index < 6; index++)
            {
                Thread.Sleep(120);
                Check(!task.IsCompleted, "the active health lease remains alive while heartbeat is renewed");
                WriteClient(connection.Client, ProtectionHostMessageText("Heartbeat", token));
            }

            WriteClient(connection.Client, ProtectionHostMessageText("Stop", token));
            Check(task.Wait(3000), "a heartbeat-renewed run still stops through the normal cleanup path");
            Check(state.Calls.SequenceEqual(new[] { "resume", "broker-stopped", "dynamic-closed", "persistent-removed", "disposed" }),
                "heartbeat renewal preserves broker-first WFP cleanup order");
        }
    }

    private static void TestBrokerExitCleansRun(MethodInfo handle, Type brokerType,
        MethodInfo startMethod, MethodInfo commandMethod)
    {
        var state = new FakeState();
        using (var connection = CreateConnection())
        using (var cancellation = new CancellationTokenSource())
        {
            var token = NewToken();
            var start = (ProtectionHostMessage)Parse(Invoke(startMethod, null, token, @"C:\fixture\claude.exe",
                @"C:\fixture", @"C:\Users\fixture\.claude", 43123));
            var task = (Task)StartHandler(handle, brokerType, connection.Server, token, start, state,
                TimeSpan.FromSeconds(2), cancellation.Token);
            Check(ReadClient(connection.Client, task).Command == "Prepared", "broker-exit fixture receives Prepared");
            WriteClient(connection.Client, ProtectionHostMessageText("Resume", token));
            Check(ReadClient(connection.Client, task).Command == "Running", "broker-exit fixture reaches Running");
            state.HasExited = true;
            Check(task.Wait(3000), "broker process exit stops the protected session");
            Check(state.Calls.SequenceEqual(new[] { "resume", "broker-stopped", "dynamic-closed", "persistent-removed", "disposed" }),
                "broker process exit terminates the job before removing WFP state");
        }
    }

    private static void TestStartupFailureReturnsSafeError(MethodInfo handle, Type brokerType, MethodInfo startMethod)
    {
        using (var connection = CreateConnection())
        using (var cancellation = new CancellationTokenSource())
        {
            var token = NewToken();
            var start = (ProtectionHostMessage)Parse(Invoke(startMethod, null, token, @"C:\fixture\claude.exe",
                @"C:\fixture", @"C:\Users\fixture\.claude", 43123));
            var factoryType = typeof(Func<,>).MakeGenericType(messageType, brokerType);
            var request = Expression.Parameter(messageType, "request");
            var throwMethod = typeof(ProtectionServiceRunTests).GetMethod("ThrowStartupFailure",
                BindingFlags.Static | BindingFlags.NonPublic);
            var failure = Expression.Call(throwMethod, Expression.Constant(brokerType));
            var factory = Expression.Lambda(factoryType, Expression.Convert(failure, brokerType), request).Compile();
            var task = (Task)Invoke(handle, null, connection.Server, token, start, factory,
                TimeSpan.FromSeconds(1), cancellation.Token);
            var response = ReadClient(connection.Client, task);
            Check(response.Command == "Error" && response.ErrorCode == "SESSION_START_FAILED",
                "startup failure returns a fixed safe error response");
            Check(response.Message == "The protected Claude session could not be started.",
                "startup errors do not expose process, proxy, token, or user data");
            try { task.Wait(3000); }
            catch (AggregateException) { }
            Check(task.IsCompleted, "startup failure closes the protected control channel");
        }
    }

    private static object ThrowStartupFailure(Type brokerType)
    {
        throw new IOException("fixture startup failure");
    }

    private static object StartHandler(MethodInfo handle, Type brokerType, Stream server, byte[] token,
        ProtectionHostMessage start, FakeState state, TimeSpan lease, CancellationToken cancellation)
    {
        var factoryType = typeof(Func<,>).MakeGenericType(messageType, brokerType);
        var request = Expression.Parameter(messageType, "request");
        var create = typeof(ProtectionServiceRunTests).GetMethod("CreateBrokerProxy",
            BindingFlags.Static | BindingFlags.NonPublic);
        var call = Expression.Call(create, Expression.Constant(brokerType), Expression.Constant(state));
        var factory = Expression.Lambda(factoryType, Expression.Convert(call, brokerType), request).Compile();
        return Invoke(handle, null, server, token, start, factory, lease, cancellation);
    }

    private static object CreateBrokerProxy(Type brokerType, FakeState state)
    {
        return new BrokerFake(brokerType, state).GetTransparentProxy();
    }

    private sealed class Connection : IDisposable
    {
        internal Stream Server;
        internal Stream Client;
        public void Dispose() { if (Server != null) Server.Dispose(); if (Client != null) Client.Dispose(); }
    }

    private static Connection CreateConnection()
    {
        var name = "ClaudeEnv-RunFixture-" + Guid.NewGuid().ToString("N");
        var server = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous);
        var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous,
            TokenImpersonationLevel.Identification);
        var connect = client.ConnectAsync();
        server.WaitForConnection();
        connect.GetAwaiter().GetResult();
        return new Connection { Server = server, Client = client };
    }

    private static byte[] NewToken()
    {
        var token = new byte[ProtectionPipeAuthenticator.RunTokenLength];
        using (var random = System.Security.Cryptography.RandomNumberGenerator.Create()) random.GetBytes(token);
        return token;
    }

    private static object Parse(object json)
    {
        return messageType.GetMethod("Parse", BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public)
            .Invoke(null, new[] { json });
    }

    private static string ProtectionHostMessageText(string command, byte[] token)
    {
        return (string)Invoke(messageType.GetMethod("CreateCommand", BindingFlags.Static | BindingFlags.NonPublic),
            null, command, token);
    }

    private static ProtectionHostMessage ReadClient(Stream client, Task serverTask)
    {
        var readTask = Task.Run(() => Invoke(read, null, client));
        if (!readTask.Wait(3000))
        {
            if (serverTask.IsFaulted) serverTask.GetAwaiter().GetResult();
            throw new TimeoutException("The service did not send the expected protected-session response.");
        }
        return (ProtectionHostMessage)readTask.GetAwaiter().GetResult();
    }

    private static void WriteClient(Stream client, object json)
    {
        Invoke(write, null, client, json);
    }

    private static MethodInfo RequireMethod(Type type, string name, Type result, params Type[] parameters)
    {
        var method = type.GetMethod(name, BindingFlags.Static | BindingFlags.Instance |
            BindingFlags.Public | BindingFlags.NonPublic, null, parameters, null);
        Check(method != null && method.ReturnType == result, "required protected-session API is missing: " + name);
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

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
