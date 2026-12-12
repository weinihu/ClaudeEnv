using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;

internal static class ProtectionServiceDeploymentTests
{
    internal static void Run()
    {
        var root = Path.Combine(Path.GetTempPath(), "claudeenv-deployment-fixture");
        var bytes = new byte[] { 1, 2, 3 };
        var digest = ProtectionServicePackage.HashImage(bytes);
        var package = ProtectionServicePackage.CreateFixture("ClaudeEnvFixture", root, "service.exe", bytes, digest);
        var running = new ProtectionServiceRegistration(package.ServiceName, package.ImagePath,
            ProtectionServicePackage.Account, ProtectionServicePackage.StartMode, digest, true, 42);
        if (ProtectionServiceDeployment.RequireRunningProcess(package, running) != 42)
            throw new InvalidOperationException("The installed service identity was not returned.");

        Reject(package, null);
        Reject(package, new ProtectionServiceRegistration(package.ServiceName, package.ImagePath,
            ProtectionServicePackage.Account, ProtectionServicePackage.StartMode, digest, false));
        Reject(package, new ProtectionServiceRegistration(package.ServiceName, package.ImagePath,
            ProtectionServicePackage.Account, ProtectionServicePackage.StartMode, digest, true));
        Reject(package, new ProtectionServiceRegistration(package.ServiceName, package.ImagePath,
            ProtectionServicePackage.Account, ProtectionServicePackage.StartMode, "wrong-digest", true, 42));
        Reject(package, new ProtectionServiceRegistration(package.ServiceName, package.ImagePath + ".other",
            ProtectionServicePackage.Account, ProtectionServicePackage.StartMode, digest, true, 42));
        VerifyPipePeer();
    }

    private static void VerifyPipePeer()
    {
        var name = "ClaudeEnvServicePeerFixture-" + Guid.NewGuid().ToString("N");
        using (var server = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous))
        using (var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous))
        using (var process = Process.GetCurrentProcess())
        {
            var waiting = server.WaitForConnectionAsync();
            client.Connect(1000);
            if (!waiting.Wait(1000)) throw new InvalidOperationException("The service pipe fixture did not connect.");
            ProtectionHostClient.RequireServicePeer(client, process.Id);
            try { ProtectionHostClient.RequireServicePeer(client, process.Id + 1); }
            catch (UnauthorizedAccessException) { return; }
            throw new InvalidOperationException("The client accepted a pipe from a different process.");
        }
    }

    private static void Reject(ProtectionServicePackage package, ProtectionServiceRegistration registration)
    {
        try { ProtectionServiceDeployment.RequireRunningProcess(package, registration); }
        catch (InvalidOperationException) { return; }
        throw new InvalidOperationException("An unavailable or mismatched installed service was accepted.");
    }
}
