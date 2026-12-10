using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Runtime.Remoting.Messaging;
using System.Runtime.Remoting.Proxies;
using System.Security.Cryptography;

internal static class ProtectionServiceInstallTests
{
    private sealed class RuntimeFake : RealProxy
    {
        private readonly Dictionary<string, object> registrations = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, byte[]> files = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase);
        internal readonly List<string> Calls = new List<string>();
        internal RuntimeFake(Type interfaceType) : base(interfaceType) { }
        internal void SeedFile(string path, byte[] bytes) { files[path] = (byte[])bytes.Clone(); }
        internal byte[] GetFile(string path) { byte[] b; return files.TryGetValue(path, out b) ? (byte[])b.Clone() : null; }
        internal object GetService(string name) { object value; return registrations.TryGetValue(name, out value) ? value : null; }
        internal void SeedService(string name, object registration) { registrations[name] = registration; }
        public override IMessage Invoke(IMessage message)
        {
            var call = (IMethodCallMessage)message;
            var args = call.Args;
            object result = null;
            Calls.Add(call.MethodName);
            if (call.MethodName == "Query") result = GetService((string)args[0]);
            else if (call.MethodName == "Install")
            {
                var r = args[0]; registrations[(string)Property(r, "ServiceName")] = r;
            }
            else if (call.MethodName == "Start" || call.MethodName == "Stop")
            {
                var name = (string)args[0]; var old = GetService(name);
                if (old != null) registrations[name] = Registration(old, call.MethodName == "Start");
            }
            else if (call.MethodName == "Remove") registrations.Remove((string)args[0]);
            else if (call.MethodName == "Read") result = GetFile((string)args[0]);
            else if (call.MethodName == "WriteAtomic") files[(string)args[0]] = (byte[])((byte[])args[1]).Clone();
            else if (call.MethodName == "DeleteOwnedFile") files.Remove((string)args[0]);
            return new ReturnMessage(result, null, 0, call.LogicalCallContext, call);
        }
    }

    internal static void Run()
    {
        var a = Assembly.GetExecutingAssembly();
        var request = a.GetType("ProtectionServiceInstallRequest", false);
        var package = a.GetType("ProtectionServicePackage", false);
        var installer = a.GetType("ProtectionServiceInstaller", false);
        Assert(request != null, "Production API missing: ProtectionServiceInstallRequest");
        Assert(package != null && installer != null, "Production API missing: package or installer");
        var registration = a.GetType("ProtectionServiceRegistration", false);
        var scmType = a.GetType("IProtectionServiceOperations", false);
        var fileType = a.GetType("IProtectionServiceFileStore", false);
        Assert(registration != null && scmType != null && fileType != null, "Production API missing: registration or fixture interfaces");
        Exercise(request, package, installer, registration, scmType, fileType);
    }

    private static void Exercise(Type requestType, Type packageType, Type installerType, Type registrationType, Type scmType, Type fileType)
    {
        var root = Path.Combine(Path.GetTempPath(), "claude-protection-service-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            var bytes = new byte[] { 9, 2, 7, 1, 4 };
            var hash = Hash(bytes);
            var image = "protection-host.exe";
            var path = Path.Combine(root, image);
            var package = packageType.GetMethod("CreateFixture").Invoke(null, new object[] { "ClaudeProtectionFixture", root, image, bytes, hash });
            var scm = new RuntimeFake(scmType); var files = new RuntimeFake(fileType);
            var scmProxy = scm.GetTransparentProxy(); var fileProxy = files.GetTransparentProxy();
            var parse = requestType.GetMethod("Parse"); var execute = installerType.GetMethod("Execute");

            ExpectFailure(delegate { parse.Invoke(null, new object[] { new string[0] }); }, "missing action accepted");
            ExpectFailure(delegate { parse.Invoke(null, new object[] { new[] { "bad-action" } }); }, "unknown action accepted");
            ExpectFailure(delegate { parse.Invoke(null, new object[] { new[] { "install-protection-service", "extra" } }); }, "extra argument accepted");
            foreach (var arg in new[] { "other-service", root, hash })
                ExpectFailure(delegate { parse.Invoke(null, new object[] { new[] { "install-protection-service", arg } }); }, "caller-selected manifest field accepted");
            Assert(scm.Calls.Count == 0 && files.Calls.Count == 0, "argument rejection reached operations");

            var badPath = packageType.GetMethod("CreateFixture").Invoke(null, new object[] { "ClaudeProtectionFixture", Path.GetTempPath(), image, bytes, hash });
            ExpectExecute(execute, parse, packageType, badPath, scmProxy, fileProxy, "install-protection-service", "outside path accepted");
            var badHash = packageType.GetMethod("CreateFixture").Invoke(null, new object[] { "ClaudeProtectionFixture", root, image, bytes, "bad" });
            ExpectExecute(execute, parse, packageType, badHash, scmProxy, fileProxy, "install-protection-service", "malformed digest accepted");
            var wrongBytes = new byte[] { 1, 1 };
            var wrongPackage = packageType.GetMethod("CreateFixture").Invoke(null, new object[] { "ClaudeProtectionFixture", root, image, wrongBytes, hash });
            ExpectExecute(execute, parse, packageType, wrongPackage, scmProxy, fileProxy, "install-protection-service", "source digest mismatch accepted");
            Assert(scm.Calls.Count == 0 && files.Calls.Count == 0, "invalid package caused side effects");

            var install = parse.Invoke(null, new object[] { new[] { "install-protection-service" } });
            execute.Invoke(null, new[] { install, package, scmProxy, fileProxy });
            Assert(BytesEqual(bytes, files.GetFile(path)), "installed bytes differ from package bytes");
            var installed = scm.GetService("ClaudeProtectionFixture");
            Assert(installed != null && (string)Property(installed, "ImagePath") == path && (string)Property(installed, "AccountName") == "LocalSystem" && (string)Property(installed, "StartType") == "Automatic", "registration identity or settings differ");
            var callsAfterInstall = scm.Calls.Count + files.Calls.Count;
            execute.Invoke(null, new[] { install, package, scmProxy, fileProxy });
            Assert(callsAfterInstall == scm.Calls.Count + files.Calls.Count, "repeat install mutated matching service or image");

            foreach (var conflict in new[] { Registration(registrationType, "ClaudeProtectionFixture", path + ".other", "LocalSystem", "Automatic", hash, false), Registration(registrationType, "ClaudeProtectionFixture", path, "Other", "Automatic", hash, false), Registration(registrationType, "ClaudeProtectionFixture", path, "LocalSystem", "Automatic", Hash(new byte[] { 3 }), false) })
            {
                scm.SeedService("ClaudeProtectionFixture", conflict); files.SeedFile(path, bytes);
                var before = scm.Calls.Count + files.Calls.Count;
                ExpectFailure(delegate { execute.Invoke(null, new[] { install, package, scmProxy, fileProxy }); }, "conflicting registration accepted");
                Assert(before == scm.Calls.Count + files.Calls.Count && Object.ReferenceEquals(conflict, scm.GetService("ClaudeProtectionFixture")), "conflict changed existing state");
                scm.SeedService("ClaudeProtectionFixture", installed);
            }

            var unrelatedPath = Path.Combine(root, "other.exe"); files.SeedFile(unrelatedPath, new byte[] { 8 });
            scm.SeedService("OtherFixture", Registration(registrationType, "OtherFixture", unrelatedPath, "LocalSystem", "Automatic", Hash(new byte[] { 8 }), true));
            files.SeedFile(path, new byte[] { 0 });
            var remove = parse.Invoke(null, new object[] { new[] { "remove-protection-service" } });
            var beforeRestore = scm.Calls.Count + files.Calls.Count;
            ExpectFailure(delegate { execute.Invoke(null, new[] { remove, package, scmProxy, fileProxy }); }, "installed digest mismatch accepted on restore");
            Assert(beforeRestore == scm.Calls.Count + files.Calls.Count, "hash mismatch reached stop/remove/delete");
            files.SeedFile(path, bytes);
            execute.Invoke(null, new[] { remove, package, scmProxy, fileProxy });
            Assert(scm.GetService("ClaudeProtectionFixture") == null && files.GetFile(path) == null, "matching service or image survived restore");
            Assert(scm.GetService("OtherFixture") != null && BytesEqual(new byte[] { 8 }, files.GetFile(unrelatedPath)), "unrelated fixture was removed");
        }
        finally { Directory.Delete(root, true); }
    }

    private static object Registration(Type type, string name, string path, string account, string start, string hash, bool running)
    { return Activator.CreateInstance(type, new object[] { name, path, account, start, hash, running }); }
    private static object Registration(object old, bool running)
    { return Registration(old.GetType(), (string)Property(old, "ServiceName"), (string)Property(old, "ImagePath"), (string)Property(old, "AccountName"), (string)Property(old, "StartType"), (string)Property(old, "ImageSha256"), running); }
    private static object Property(object target, string name) { return target.GetType().GetProperty(name).GetValue(target, null); }
    private static void ExpectExecute(MethodInfo execute, MethodInfo parse, Type packageType, object package, object scm, object files, string action, string message)
    { var req = parse.Invoke(null, new object[] { new[] { action } }); ExpectFailure(delegate { execute.Invoke(null, new[] { req, package, scm, files }); }, message); }
    private static void ExpectFailure(Action action, string message)
    { try { action(); } catch (TargetInvocationException) { return; } catch (InvalidDataException) { return; } throw new InvalidOperationException(message); }
    private static string Hash(byte[] bytes) { using (var sha = SHA256.Create()) { var b = sha.ComputeHash(bytes); return BitConverter.ToString(b).Replace("-", "").ToLowerInvariant(); } }
    private static bool BytesEqual(byte[] a, byte[] b) { if (a == null || b == null || a.Length != b.Length) return false; for (int i = 0; i < a.Length; i++) if (a[i] != b[i]) return false; return true; }
    private static void Assert(bool condition, string message) { if (!condition) throw new InvalidOperationException(message); }
}
