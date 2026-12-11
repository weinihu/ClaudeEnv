using System;
using System.IO;
using System.IO.Pipes;
using System.Threading;
using System.Threading.Tasks;

internal static class ProtectionServiceRuntimeTests
{
    private sealed class Broker : IProtectionBrokerSession
    {
        internal bool Resumed;
        internal bool Stopped;

        public string AppContainerSid { get { return "S-1-15-2-1"; } }
        public int AdapterProcessId { get { return 4101; } }
        public int ClaudeProcessId { get { return 4102; } }
        public int AdapterPort { get { return 43123; } }
        public string[] PolicyIds { get { return new[] { Guid.NewGuid().ToString("D") }; } }
        public bool HasExited { get { return false; } }
        public void Resume() { Resumed = true; }
        public void StopAndWait() { Stopped = true; }
        public void CloseDynamicPermit() { }
        public void RemovePersistentState() { }
        public void Dispose() { }
    }

    internal static void Run()
    {
        var broker = new Broker();
        var runtime = new WindowsProtectionServiceRuntime(message => broker, TimeSpan.FromSeconds(2));
        var handler = runtime.CreateSessionHandler();
        Check(handler != null, "runtime creates a protected-session handler from its broker factory");

        var token = NewToken();
        var connection = CreateConnection();
        try
        {
            var start = ProtectionHostMessage.Parse(ProtectionHostMessage.CreateStart(token,
                @"C:\fixture\claude.exe", @"C:\fixture", @"C:\Users\fixture\.claude", 43123));
            var task = handler(connection.Server, null, token, start, CancellationToken.None);
            Check(Read(connection.Client).Command == "Prepared", "runtime handler prepares a deterministic broker session");
            ProtectionHostMessage.Write(connection.Client, ProtectionHostMessage.CreateCommand("Resume", token));
            Check(Read(connection.Client).Command == "Running" && broker.Resumed,
                "runtime handler resumes the deterministic broker session");
            ProtectionHostMessage.Write(connection.Client, ProtectionHostMessage.CreateCommand("Stop", token));
            Check(task.Wait(3000) && broker.Stopped,
                "runtime handler stops the deterministic broker session through cleanup");
        }
        finally
        {
            connection.Dispose();
            Array.Clear(token, 0, token.Length);
        }

        TestBrokerFactoryReceivesServiceCancellation();
    }

    private static void TestBrokerFactoryReceivesServiceCancellation()
    {
        var broker = new Broker();
        CancellationToken received = CancellationToken.None;
        var runtime = new WindowsProtectionServiceRuntime((message, stop) =>
        {
            received = stop;
            return broker;
        }, TimeSpan.FromSeconds(2));
        var handler = runtime.CreateSessionHandler();
        using (var cancellation = new CancellationTokenSource())
        {
            var token = NewToken();
            var connection = CreateConnection();
            try
            {
                var start = ProtectionHostMessage.Parse(ProtectionHostMessage.CreateStart(token,
                    @"C:\fixture\claude.exe", @"C:\fixture", @"C:\Users\fixture\.claude", 43123));
                var task = handler(connection.Server, null, token, start, cancellation.Token);
                Check(Read(connection.Client).Command == "Prepared", "the cancellation fixture reaches Prepared");
                cancellation.Cancel();
                Check(task.Wait(3000), "service cancellation stops the protected session");
                Check(received.CanBeCanceled && received.IsCancellationRequested,
                    "the broker factory receives the service stop token");
            }
            finally
            {
                connection.Dispose();
                Array.Clear(token, 0, token.Length);
            }
        }
    }

    private sealed class Connection : IDisposable
    {
        internal Stream Server;
        internal Stream Client;
        public void Dispose() { Server.Dispose(); Client.Dispose(); }
    }

    private static Connection CreateConnection()
    {
        var name = "ClaudeEnv-RuntimeFixture-" + Guid.NewGuid().ToString("N");
        var server = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous);
        var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
        client.Connect(3000);
        server.WaitForConnection();
        return new Connection { Server = server, Client = client };
    }

    private static ProtectionHostMessage Read(Stream stream)
    {
        var message = ProtectionHostMessage.Read(stream);
        if (message == null) throw new InvalidDataException("The runtime fixture received EOF.");
        return message;
    }

    private static byte[] NewToken()
    {
        var token = new byte[ProtectionPipeAuthenticator.RunTokenLength];
        using (var random = System.Security.Cryptography.RandomNumberGenerator.Create()) random.GetBytes(token);
        return token;
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
