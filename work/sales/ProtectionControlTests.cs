using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Reflection;
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Web.Script.Serialization;
using Microsoft.Win32.SafeHandles;

internal static class ProtectionControlTests
{
    internal const string Mode = "--protected-control-pipe";
    internal const string ClientMode = "--protected-control-pipe-fixture-client";
    private const int TimeoutMilliseconds = 10000;

    internal static void Run()
    {
        var runToken = new byte[32];
        using (var random = RandomNumberGenerator.Create()) random.GetBytes(runToken);

        TestPeerAuthentication(runToken);
        TestHostMessages(runToken);
        TestDisconnectCleanup();
        Console.WriteLine("PROTECTED_CONTROL_PIPE=PASS");
    }

    internal static void RunPipeClient(string pipeName)
    {
        using (var client = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut,
            PipeOptions.None, TokenImpersonationLevel.Impersonation))
        {
            client.Connect(TimeoutMilliseconds);
            client.WriteByte(1);
            client.Flush();
            Check(client.ReadByte() == -1, "fixture client stays connected until the server closes");
        }
    }

    private static void TestPeerAuthentication(byte[] runToken)
    {
        var pipeName = "ClaudeEnv-ProtectionTests-" + Guid.NewGuid().ToString("N");
        using (var identity = WindowsIdentity.GetCurrent())
        using (var server = new NamedPipeServerStream(pipeName, PipeDirection.InOut,
            1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous))
        using (var child = Process.Start(new ProcessStartInfo(Assembly.GetExecutingAssembly().Location,
            ClientMode + " " + pipeName) { UseShellExecute = false, CreateNoWindow = true }))
        {
            try
            {
                var connection = server.WaitForConnectionAsync();
                Check(connection.Wait(TimeoutMilliseconds), "current-user fixture client connects to the local pipe");
                var signal = new byte[1];
                var read = server.ReadAsync(signal, 0, signal.Length);
                Check(read.Wait(TimeoutMilliseconds) && read.Result == 1 && signal[0] == 1,
                    "current-user fixture client writes before pipe impersonation");

                int pipePid;
                if (!GetNamedPipeClientProcessId(server.SafePipeHandle, out pipePid)) throw new Win32Exception();
                var retainedPid = GetProcessId(child.Handle);
                if (retainedPid == 0) throw new Win32Exception();
                Check(pipePid == child.Id && pipePid == retainedPid,
                    "the kernel pipe PID identifies the child held by the fixture");
                var userSid = identity.User.Value;
                var logonSid = ReadLogonSid(identity);
                int sessionId;
                if (!ProcessIdToSessionId(child.Id, out sessionId)) throw new Win32Exception();
                Console.WriteLine("PROTECTED_PIPE_FIXTURE_EVIDENCE=PASS");

                var peerType = RequireType("ProtectionPipePeerIdentity");
                var inspect = RequireMethod(peerType, "Inspect", true, peerType, typeof(NamedPipeServerStream));
                var livePeer = Invoke(inspect, null, server);
                Check((int)ReadProperty(livePeer, "PipeClientProcessId") == pipePid,
                    "inspection returns the kernel-reported client PID");
                Check((int)ReadProperty(livePeer, "OpenedProcessId") == retainedPid,
                    "inspection reads back the client PID from the opened process handle");
                Check((string)ReadProperty(livePeer, "UserSid") == userSid,
                    "inspection returns the current user's SID");
                Check((string)ReadProperty(livePeer, "LogonSid") == logonSid,
                    "inspection returns the current logon SID");
                Check((int)ReadProperty(livePeer, "SessionId") == sessionId,
                    "inspection returns the current Windows session");

                var createPeer = RequireConstructor(peerType,
                    typeof(int), typeof(int), typeof(string), typeof(string), typeof(int));
                var authenticatorType = RequireType("ProtectionPipeAuthenticator");
                var createAuthenticator = RequireConstructor(authenticatorType,
                    typeof(string), typeof(string), typeof(int), typeof(byte[]));
                var authorizeUi = RequireMethod(authenticatorType, "AuthorizeUiPeer", false,
                    typeof(void), peerType, typeof(byte[]));
                var authorizeBroker = RequireMethod(authenticatorType, "AuthorizeBrokerPeer", true,
                    typeof(void), peerType, peerType, typeof(int));

                var expectedBroker = createPeer.Invoke(new object[] { pipePid, retainedPid, userSid, logonSid, sessionId });
                var wrongUser = createPeer.Invoke(new object[] { pipePid, retainedPid, "S-1-5-7", logonSid, sessionId });
                var wrongLogon = createPeer.Invoke(new object[] { pipePid, retainedPid, userSid, "S-1-5-5-0-0", sessionId });
                var wrongSession = createPeer.Invoke(new object[] { pipePid, retainedPid, userSid, logonSid, sessionId + 1 });
                var wrongPipePid = createPeer.Invoke(new object[] { pipePid + 1, retainedPid, userSid, logonSid, sessionId });
                var wrongOpenedPid = createPeer.Invoke(new object[] { pipePid, retainedPid + 1, userSid, logonSid, sessionId });
                var wrongToken = (byte[])runToken.Clone();
                wrongToken[wrongToken.Length - 1] ^= 1;
                var authenticator = createAuthenticator.Invoke(new object[] { userSid, logonSid, sessionId, runToken });

                Expect<UnauthorizedAccessException>(() => Invoke(authorizeUi, authenticator, wrongUser, runToken),
                    "UI authorization rejects a different user SID");
                Expect<UnauthorizedAccessException>(() => Invoke(authorizeUi, authenticator, wrongLogon, runToken),
                    "UI authorization rejects a different logon SID");
                Expect<UnauthorizedAccessException>(() => Invoke(authorizeUi, authenticator, wrongSession, runToken),
                    "UI authorization rejects a different Windows session");
                Expect<UnauthorizedAccessException>(() => Invoke(authorizeUi, authenticator, livePeer, wrongToken),
                    "UI authorization rejects a different run token");
                Invoke(authorizeUi, authenticator, livePeer, (byte[])runToken.Clone());
                var secondClient = createPeer.Invoke(new object[] {
                    pipePid + 1, retainedPid + 1, userSid, logonSid, sessionId
                });
                Expect<UnauthorizedAccessException>(() => Invoke(authorizeUi, authenticator, secondClient, runToken),
                    "UI authorization rejects a second otherwise valid client for the run");

                Invoke(authorizeBroker, null, expectedBroker, livePeer, retainedPid);
                Expect<UnauthorizedAccessException>(() => Invoke(authorizeBroker, null, expectedBroker, wrongPipePid, retainedPid),
                    "broker authorization rejects a different kernel pipe PID");
                Expect<UnauthorizedAccessException>(() => Invoke(authorizeBroker, null, expectedBroker, wrongOpenedPid, retainedPid),
                    "broker authorization rejects a different opened process PID");
                Expect<UnauthorizedAccessException>(() => Invoke(authorizeBroker, null, expectedBroker, livePeer, retainedPid + 1),
                    "broker authorization rejects a different retained process PID");
                Expect<UnauthorizedAccessException>(() => Invoke(authorizeBroker, null, expectedBroker, wrongLogon, retainedPid),
                    "broker authorization rejects a different logon SID");
                Expect<UnauthorizedAccessException>(() => Invoke(authorizeBroker, null, expectedBroker, wrongSession, retainedPid),
                    "broker authorization rejects a different Windows session");
            }
            finally
            {
                server.Dispose();
                if (!child.WaitForExit(TimeoutMilliseconds))
                {
                    child.Kill();
                    Check(child.WaitForExit(TimeoutMilliseconds), "fixture client exits after termination");
                }
            }
            Check(child.ExitCode == 0, "fixture client exits after the server closes its pipe");
        }
    }

    private static void TestHostMessages(byte[] runToken)
    {
        var messageType = RequireType("ProtectionHostMessage");
        var parse = RequireMethod(messageType, "Parse", true, messageType, typeof(string));
        var token = Convert.ToBase64String(runToken);
        var json = new JavaScriptSerializer();
        var messages = new[] {
            new Dictionary<string, object> {
                { "command", "Start" }, { "runToken", token }, { "executable", @"C:\fixture\claude.exe" },
                { "workingDirectory", @"C:\fixture\project" }, { "claudeConfigDirectory", @"C:\fixture\.claude" },
                { "relayPort", 48731 }
            },
            new Dictionary<string, object> {
                { "command", "Prepared" }, { "runToken", token }, { "appContainerSid", "S-1-15-2-1-2-3-4-5-6-7" },
                { "adapterProcessId", 4321 }, { "claudeProcessId", 4322 }, { "adapterPort", 48732 },
                { "policyIds", new[] { "c91a44a6-352b-46b2-9360-ac5915a13867" } }
            },
            new Dictionary<string, object> { { "command", "Resume" }, { "runToken", token } },
            new Dictionary<string, object> { { "command", "Running" }, { "runToken", token }, { "claudeProcessId", 4322 } },
            new Dictionary<string, object> { { "command", "Heartbeat" }, { "runToken", token } },
            new Dictionary<string, object> { { "command", "Stop" }, { "runToken", token } }
        };

        foreach (var fields in messages)
        {
            var command = (string)fields["command"];
            var parsed = Invoke(parse, null, json.Serialize(fields));
            Check(ReadProperty(parsed, "Command").ToString() == command, command + " parses with its allowed fields");
            foreach (var field in fields.Keys)
            {
                var missing = new Dictionary<string, object>(fields);
                missing.Remove(field);
                Expect<InvalidDataException>(() => Invoke(parse, null, json.Serialize(missing)),
                    command + " rejects a missing " + field + " field");
            }
            var extra = new Dictionary<string, object>(fields);
            var extraField = command == "Start" ? "claudeProcessId" : "executable";
            extra.Add(extraField, command == "Start" ? (object)4322 : @"C:\fixture\claude.exe");
            Expect<InvalidDataException>(() => Invoke(parse, null, json.Serialize(extra)),
                command + " rejects a field reserved for a different command");
        }

        foreach (var test in new[] {
            new { Message = messages[0], Field = "executable", Value = (object)"" },
            new { Message = messages[0], Field = "workingDirectory", Value = (object)null },
            new { Message = messages[0], Field = "claudeConfigDirectory", Value = (object)1 },
            new { Message = messages[0], Field = "relayPort", Value = (object)0 },
            new { Message = messages[0], Field = "relayPort", Value = (object)65536 },
            new { Message = messages[0], Field = "relayPort", Value = (object)"48731" },
            new { Message = messages[1], Field = "appContainerSid", Value = (object)"" },
            new { Message = messages[1], Field = "adapterProcessId", Value = (object)0 },
            new { Message = messages[1], Field = "adapterPort", Value = (object)0 },
            new { Message = messages[1], Field = "adapterPort", Value = (object)65536 },
            new { Message = messages[1], Field = "policyIds", Value = (object)new string[0] },
            new { Message = messages[1], Field = "policyIds", Value = (object)new[] { "not-a-guid" } },
            new { Message = messages[1], Field = "policyIds", Value = (object)new[] { "{c91a44a6-352b-46b2-9360-ac5915a13867}" } },
            new { Message = messages[3], Field = "claudeProcessId", Value = (object)(-1) }
        })
        {
            var invalid = new Dictionary<string, object>(test.Message);
            invalid[test.Field] = test.Value;
            Expect<InvalidDataException>(() => Invoke(parse, null, json.Serialize(invalid)),
                test.Message["command"] + " rejects invalid " + test.Field + " values");
        }

        var invalidToken = new Dictionary<string, object>(messages[0]);
        invalidToken["runToken"] = "invalid-base64";
        Expect<InvalidDataException>(() => Invoke(parse, null, json.Serialize(invalidToken)),
            "host message rejects an invalid Base64 run token");
        invalidToken["runToken"] = Convert.ToBase64String(runToken.Take(31).ToArray());
        Expect<InvalidDataException>(() => Invoke(parse, null, json.Serialize(invalidToken)),
            "host message rejects a decoded run token shorter than 32 bytes");
        invalidToken["runToken"] = Convert.ToBase64String(runToken.Concat(new byte[] { 1 }).ToArray());
        Expect<InvalidDataException>(() => Invoke(parse, null, json.Serialize(invalidToken)),
            "host message rejects a decoded run token longer than 32 bytes");
        Expect<InvalidDataException>(() => Invoke(parse, null, "{\"command\":"),
            "host message rejects malformed JSON");
        Expect<InvalidDataException>(() => Invoke(parse, null,
            json.Serialize(new { command = "Restart", runToken = token })),
            "host message rejects an unknown command");
    }

    private static void TestDisconnectCleanup()
    {
        var coordinator = RequireType("ProtectionDisconnectCoordinator");
        var brokerDisconnect = RequireMethod(coordinator, "OnBrokerDisconnected", true, typeof(void),
            typeof(Action), typeof(Action), typeof(Action));
        var serviceDisconnect = RequireMethod(coordinator, "OnServiceDisconnected", true, typeof(void), typeof(Action));
        var actions = new List<string>();
        Action terminateAndWait = () => actions.Add("job terminated and waited");
        Action closeDynamicPermit = () => actions.Add("dynamic permit closed");
        Action removePersistentState = () => actions.Add("persistent state removed");

        Invoke(brokerDisconnect, null, terminateAndWait, closeDynamicPermit, removePersistentState);
        Check(actions.SequenceEqual(new[] { "job terminated and waited", "dynamic permit closed", "persistent state removed" }),
            "broker disconnect terminates and waits for the job before closing the dynamic permit and removing persistent state");

        actions.Clear();
        var failure = new IOException("fixture job termination/wait error");
        Action failedWait = () => { actions.Add("job termination/wait attempted"); throw failure; };
        var brokerError = Expect<IOException>(
            () => Invoke(brokerDisconnect, null, failedWait, closeDynamicPermit, removePersistentState),
            "broker disconnect propagates job termination/wait failure");
        Check(ReferenceEquals(brokerError, failure), "broker disconnect returns the original cleanup error");
        Check(actions.SequenceEqual(new[] { "job termination/wait attempted" }),
            "broker disconnect skips both WFP callbacks when job termination/wait fails");

        actions.Clear();
        Invoke(serviceDisconnect, null, terminateAndWait);
        Check(actions.SequenceEqual(new[] { "job terminated and waited" }),
            "service disconnect terminates and waits for the broker job");
        var serviceError = Expect<IOException>(() => Invoke(serviceDisconnect, null, failedWait),
            "service disconnect propagates job termination/wait failure");
        Check(ReferenceEquals(serviceError, failure), "service disconnect returns the original cleanup error");
    }

    private static string ReadLogonSid(WindowsIdentity identity)
    {
        const int TokenLogonSid = 28;
        const int ErrorInsufficientBuffer = 122;
        int size;
        if (GetTokenInformation(identity.Token, TokenLogonSid, IntPtr.Zero, 0, out size) ||
            Marshal.GetLastWin32Error() != ErrorInsufficientBuffer) throw new Win32Exception();

        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (!GetTokenInformation(identity.Token, TokenLogonSid, buffer, size, out size)) throw new Win32Exception();
            Check(Marshal.ReadInt32(buffer) == 1, "current Windows token contains one logon SID");
            // TOKEN_GROUPS aligns the first SID_AND_ATTRIBUTES pointer after the DWORD count.
            return new SecurityIdentifier(Marshal.ReadIntPtr(buffer, IntPtr.Size)).Value;
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    // This fixture binds late so the test-first commit can run before the production APIs exist.
    private static Type RequireType(string name)
    {
        var type = typeof(SalesTests).Assembly.GetType(name);
        Check(type != null, "required production API is missing: " + name);
        return type;
    }

    private static ConstructorInfo RequireConstructor(Type type, params Type[] parameters)
    {
        var constructor = type.GetConstructor(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance,
            null, parameters, null);
        Check(constructor != null, "required production constructor is missing: " + type.Name);
        return constructor;
    }

    private static MethodInfo RequireMethod(Type type, string name, bool isStatic, Type result, params Type[] parameters)
    {
        var binding = BindingFlags.Public | BindingFlags.NonPublic |
            (isStatic ? BindingFlags.Static : BindingFlags.Instance);
        var method = type.GetMethod(name, binding, null, parameters, null);
        Check(method != null && method.ReturnType == result, "required production method is missing: " + type.Name + "." + name);
        return method;
    }

    private static object ReadProperty(object target, string name)
    {
        Check(target != null, "production API returns an object before reading " + name);
        var property = target.GetType().GetProperty(name, BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance);
        Check(property != null && property.GetGetMethod(true) != null &&
            (property.GetSetMethod(true) == null || property.GetSetMethod(true).IsPrivate),
            "required read-only production property is missing: " + target.GetType().Name + "." + name);
        return property.GetValue(target, null);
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

    private static T Expect<T>(Action action, string message) where T : Exception
    {
        try { action(); }
        catch (T error) { return error; }
        throw new InvalidOperationException(message);
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out int processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern int GetProcessId(IntPtr process);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ProcessIdToSessionId(int processId, out int sessionId);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(IntPtr token, int informationClass, IntPtr buffer, int bufferSize, out int size);
}
