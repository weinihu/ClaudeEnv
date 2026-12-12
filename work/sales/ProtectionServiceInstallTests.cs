using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Runtime.Remoting.Messaging;
using System.Runtime.Remoting.Proxies;
using System.Security.AccessControl;
using System.Security.Cryptography;

internal static class ProtectionServiceInstallTests
{
    private sealed class RuntimeFake : RealProxy
    {
        private readonly Dictionary<string, object> registrations = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, byte[]> files = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> pendingCleanup = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        internal readonly List<string> Calls = new List<string>();
        internal int Mutations;
        internal List<string> Order;
        internal string FailBefore;
        internal string FailAfter;
        internal RuntimeFake(Type interfaceType, List<string> order) : base(interfaceType) { Order = order; }
        internal void SeedFile(string path, byte[] bytes) { files[path] = (byte[])bytes.Clone(); pendingCleanup.Remove(path); }
        internal byte[] GetFile(string path) { byte[] b; return files.TryGetValue(path, out b) ? (byte[])b.Clone() : null; }
        internal object GetService(string name) { object value; return registrations.TryGetValue(name, out value) ? value : null; }
        internal void SeedService(string name, object registration) { registrations[name] = registration; }
        public override IMessage Invoke(IMessage message)
        {
            var call = (IMethodCallMessage)message;
            var args = call.Args;
            object result = null;
            Calls.Add(call.MethodName);
            Order.Add(call.MethodName);
            if (call.MethodName == FailBefore)
                return new ReturnMessage(new IOException("Injected " + call.MethodName + " failure."), call);
            if (call.MethodName == "Query") result = GetService((string)args[0]);
            else if (call.MethodName == "Install")
            {
                var r = args[0]; registrations[(string)Property(r, "ServiceName")] = r; Mutations++;
            }
            else if (call.MethodName == "Start" || call.MethodName == "Stop")
            {
                var name = (string)args[0]; var old = GetService(name);
                if (old != null) registrations[name] = Registration(old, call.MethodName == "Start");
                if (old != null) Mutations++;
            }
            else if (call.MethodName == "Remove") { registrations.Remove((string)args[0]); Mutations++; }
            else if (call.MethodName == "Read") result = GetFile((string)args[0]);
            else if (call.MethodName == "WriteAtomic") { SeedFile((string)args[0], (byte[])args[1]); pendingCleanup.Add((string)args[0]); Mutations++; }
            else if (call.MethodName == "RecordPendingCleanup") { pendingCleanup.Add((string)args[0]); Mutations++; }
            else if (call.MethodName == "HasPendingCleanup") result = pendingCleanup.Contains((string)args[0]);
            else if (call.MethodName == "DeleteOwnedFile") { files.Remove((string)args[0]); pendingCleanup.Remove((string)args[0]); Mutations++; }
            else throw new MissingMethodException("Unexpected fake interface call: " + call.MethodName);
            if (call.MethodName == FailAfter)
                return new ReturnMessage(new IOException("Injected " + call.MethodName + " failure."), call);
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
        ExerciseWindowsOwnership();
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
            Assert((string)Property(package, "ServiceName") == "ClaudeProtectionFixture" && (string)Property(package, "InstallRoot") == root && (string)Property(package, "ExecutableName") == image && (string)Property(package, "Sha256") == hash && BytesEqual(bytes, (byte[])Property(package, "ImageBytes")), "fixture package fields differ");
            foreach (var property in packageType.GetProperties()) Assert(!property.CanWrite, "mutable package property " + property.Name);
            var order = new List<string>();
            var scm = new RuntimeFake(scmType, order); var files = new RuntimeFake(fileType, order);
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
            order.Clear();
            execute.Invoke(null, new[] { install, package, scmProxy, fileProxy });
            AssertOrder(order, "Query", "Read", "WriteAtomic", "Install", "Start");
            Assert(BytesEqual(bytes, files.GetFile(path)), "installed bytes differ from package bytes");
            var installed = scm.GetService("ClaudeProtectionFixture");
            Assert(installed != null && (string)Property(installed, "ImagePath") == path && (string)Property(installed, "AccountName") == "LocalSystem" && (string)Property(installed, "StartType") == "Automatic", "registration identity or settings differ");
            var mutationsAfterInstall = scm.Mutations + files.Mutations; order.Clear();
            execute.Invoke(null, new[] { install, package, scmProxy, fileProxy });
            AssertOrder(order, "Query", "Read");
            Assert(mutationsAfterInstall == scm.Mutations + files.Mutations, "repeat install mutated matching service or image");

            scm.SeedService("ClaudeProtectionFixture", Registration(installed, false));
            order.Clear();
            execute.Invoke(null, new[] { install, package, scmProxy, fileProxy });
            AssertOrder(order, "Query", "Read", "Start");

            foreach (var conflict in new[] { Registration(registrationType, "ClaudeProtectionFixture", path + ".other", "LocalSystem", "Automatic", hash, false), Registration(registrationType, "ClaudeProtectionFixture", path, "Other", "Automatic", hash, false), Registration(registrationType, "ClaudeProtectionFixture", path, "LocalSystem", "Automatic", Hash(new byte[] { 3 }), false) })
            {
                scm.SeedService("ClaudeProtectionFixture", conflict); files.SeedFile(path, bytes);
                var before = scm.Mutations + files.Mutations;
                ExpectFailure(delegate { execute.Invoke(null, new[] { install, package, scmProxy, fileProxy }); }, typeof(InvalidOperationException), "conflicting registration accepted");
                Assert(before == scm.Mutations + files.Mutations && Object.ReferenceEquals(conflict, scm.GetService("ClaudeProtectionFixture")), "conflict changed existing state");
                scm.SeedService("ClaudeProtectionFixture", installed);
            }

            var alternateCase = Registration(registrationType, "ClaudeProtectionFixture", Path.Combine(root, image.ToUpperInvariant()), "LocalSystem", "Automatic", hash, false);
            scm.SeedService("ClaudeProtectionFixture", alternateCase);
            order.Clear();
            ExpectFailure(delegate { execute.Invoke(null, new[] { install, package, scmProxy, fileProxy }); }, typeof(InvalidOperationException), "differently cased executable path accepted");
            AssertOrder(order, "Query", "Read");

            scm.SeedService("ClaudeProtectionFixture", installed); files.SeedFile(path, new byte[] { 3 });
            var badImageMutations = scm.Mutations + files.Mutations;
            ExpectFailure(delegate { execute.Invoke(null, new[] { install, package, scmProxy, fileProxy }); }, typeof(InvalidOperationException), "mismatched installed image accepted");
            Assert(badImageMutations == scm.Mutations + files.Mutations && Object.ReferenceEquals(installed, scm.GetService("ClaudeProtectionFixture")) && BytesEqual(new byte[] { 3 }, files.GetFile(path)), "mismatched installed image was changed");

            var unrelatedPath = Path.Combine(root, "other.exe"); files.SeedFile(unrelatedPath, new byte[] { 8 });
            scm.SeedService("OtherFixture", Registration(registrationType, "OtherFixture", unrelatedPath, "LocalSystem", "Automatic", Hash(new byte[] { 8 }), true));
            files.SeedFile(path, new byte[] { 0 });
            var remove = parse.Invoke(null, new object[] { new[] { "remove-protection-service" } });
            var beforeRestore = scm.Mutations + files.Mutations; order.Clear();
            ExpectFailure(delegate { execute.Invoke(null, new[] { remove, package, scmProxy, fileProxy }); }, typeof(InvalidOperationException), "installed digest mismatch accepted on restore");
            Assert(beforeRestore == scm.Mutations + files.Mutations && String.Join(",", order.ToArray()) == "Query,Read", "hash mismatch reached mutation operations");
            files.SeedFile(path, bytes);
            var wrongIdentity = Registration(registrationType, "ClaudeProtectionFixture", path + ".different", "LocalSystem", "Automatic", hash, true);
            scm.SeedService("ClaudeProtectionFixture", wrongIdentity);
            var wrongIdentityMutations = scm.Mutations + files.Mutations;
            order.Clear();
            ExpectFailure(delegate { execute.Invoke(null, new[] { remove, package, scmProxy, fileProxy }); }, typeof(InvalidOperationException), "mismatched restore registration accepted");
            Assert(wrongIdentityMutations == scm.Mutations + files.Mutations && String.Join(",", order.ToArray()) == "Query,Read" && Object.ReferenceEquals(wrongIdentity, scm.GetService("ClaudeProtectionFixture")) && BytesEqual(bytes, files.GetFile(path)), "mismatched restore registration changed state");
            scm.SeedService("ClaudeProtectionFixture", installed);
            order.Clear();
            files.FailBefore = "RecordPendingCleanup";
            ExpectFailure(delegate { execute.Invoke(null, new[] { remove, package, scmProxy, fileProxy }); }, typeof(IOException), "cleanup receipt failure was swallowed");
            AssertOrder(order, "Query", "Read", "RecordPendingCleanup");
            Assert(Object.ReferenceEquals(installed, scm.GetService("ClaudeProtectionFixture")) && BytesEqual(bytes, files.GetFile(path)), "receipt failure changed the installed service or image");
            order.Clear();
            files.FailBefore = "DeleteOwnedFile";
            ExpectFailure(delegate { execute.Invoke(null, new[] { remove, package, scmProxy, fileProxy }); }, typeof(IOException), "restore deletion failure was swallowed");
            AssertOrder(order, "Query", "Read", "RecordPendingCleanup", "Stop", "Remove", "DeleteOwnedFile");
            Assert(scm.GetService("ClaudeProtectionFixture") == null && BytesEqual(bytes, files.GetFile(path)), "failed deletion lost the retryable image");
            files.FailBefore = null;
            order.Clear();
            execute.Invoke(null, new[] { remove, package, scmProxy, fileProxy });
            AssertOrder(order, "Query", "Read", "HasPendingCleanup", "DeleteOwnedFile");
            Assert(scm.GetService("ClaudeProtectionFixture") == null && files.GetFile(path) == null, "matching service or image survived restore");
            Assert(scm.GetService("OtherFixture") != null && BytesEqual(new byte[] { 8 }, files.GetFile(unrelatedPath)), "unrelated fixture was removed");

            order.Clear();
            execute.Invoke(null, new[] { remove, package, scmProxy, fileProxy });
            AssertOrder(order, "Query", "Read");
            files.SeedFile(path, bytes);
            foreach (var request in new[] { install, remove })
            {
                order.Clear();
                ExpectFailure(delegate { execute.Invoke(null, new[] { request, package, scmProxy, fileProxy }); }, typeof(InvalidOperationException), "orphan image accepted");
                AssertOrder(order, "Query", "Read", "HasPendingCleanup");
                Assert(BytesEqual(bytes, files.GetFile(path)), "orphan image changed");
            }
            scm.SeedService("ClaudeProtectionFixture", Registration(installed, false));
            order.Clear();
            execute.Invoke(null, new[] { remove, package, scmProxy, fileProxy });
            AssertOrder(order, "Query", "Read", "RecordPendingCleanup", "Remove", "DeleteOwnedFile");

            files.SeedFile(path, bytes);
            fileType.GetMethod("RecordPendingCleanup").Invoke(fileProxy, new object[] { path });
            files.FailBefore = "WriteAtomic";
            order.Clear();
            ExpectFailure(delegate { execute.Invoke(null, new[] { install, package, scmProxy, fileProxy }); }, typeof(IOException), "staging failure after orphan cleanup was swallowed");
            AssertOrder(order, "Query", "Read", "HasPendingCleanup", "DeleteOwnedFile", "WriteAtomic");
            Assert(scm.GetService("ClaudeProtectionFixture") == null && files.GetFile(path) == null,
                "failed install after stale-image cleanup left partial state");
            files.FailBefore = null;
            order.Clear();
            execute.Invoke(null, new[] { install, package, scmProxy, fileProxy });
            AssertOrder(order, "Query", "Read", "WriteAtomic", "Install", "Start");
            Assert(scm.GetService("ClaudeProtectionFixture") != null && BytesEqual(bytes, files.GetFile(path)),
                "retry after stale-image cleanup and staging failure did not recover");
            order.Clear();
            execute.Invoke(null, new[] { remove, package, scmProxy, fileProxy });
            AssertOrder(order, "Query", "Read", "RecordPendingCleanup", "Stop", "Remove", "DeleteOwnedFile");

            scm.FailBefore = "Install";
            order.Clear();
            ExpectFailure(delegate { execute.Invoke(null, new[] { install, package, scmProxy, fileProxy }); }, typeof(IOException), "install failure was swallowed");
            Assert(!order.Contains("Stop") && !order.Contains("Remove"), "failed create attempted to remove a service");
            Assert(scm.GetService("ClaudeProtectionFixture") == null && files.GetFile(path) == null, "failed create left staged state behind");
            scm.FailBefore = null;

            scm.FailAfter = "Start";
            order.Clear();
            ExpectFailure(delegate { execute.Invoke(null, new[] { install, package, scmProxy, fileProxy }); }, typeof(IOException), "start failure was swallowed");
            Assert(order.IndexOf("Stop") > order.IndexOf("Start") && order.IndexOf("Remove") > order.IndexOf("Stop") &&
                order.IndexOf("DeleteOwnedFile") > order.IndexOf("Remove"), "failed start cleanup did not stop and remove the service before deleting the image");
            Assert(scm.GetService("ClaudeProtectionFixture") == null && files.GetFile(path) == null, "failed start left installed state behind");
            Assert(scm.GetService("OtherFixture") != null && BytesEqual(new byte[] { 8 }, files.GetFile(unrelatedPath)), "install rollback removed unrelated fixture state");

            files.FailBefore = "DeleteOwnedFile";
            ExpectFailure(delegate { execute.Invoke(null, new[] { install, package, scmProxy, fileProxy }); }, typeof(AggregateException), "rollback deletion failure was swallowed");
            Assert(scm.GetService("ClaudeProtectionFixture") == null && BytesEqual(bytes, files.GetFile(path)), "failed rollback lost the retryable image");
            scm.FailAfter = null;
            files.FailBefore = null;
            order.Clear();
            execute.Invoke(null, new[] { install, package, scmProxy, fileProxy });
            Assert(order.IndexOf("DeleteOwnedFile") >= 0 && order.IndexOf("DeleteOwnedFile") < order.IndexOf("WriteAtomic"), "install retry did not clear the owned image before reinstalling");
            Assert(scm.GetService("ClaudeProtectionFixture") != null && BytesEqual(bytes, files.GetFile(path)), "install retry did not recover");
        }
        finally { Directory.Delete(root, true); }
    }

    private static void ExerciseWindowsOwnership()
    {
        var file = Path.GetTempFileName();
        var moved = file + ".moved";
        try
        {
            var openForDeletion = typeof(ProtectionServiceFileStore).GetMethod("OpenImageForDeletion", BindingFlags.NonPublic | BindingFlags.Static);
            var deleteOpenImage = typeof(ProtectionServiceFileStore).GetMethod("DeleteOpenImage", BindingFlags.NonPublic | BindingFlags.Static);
            Assert(openForDeletion != null && deleteOpenImage != null, "verified deletion handle API is missing");
            File.WriteAllBytes(file, new byte[] { 4, 5, 6 });
            using (var image = (FileStream)openForDeletion.Invoke(null, new object[] { file }))
            {
                File.WriteAllBytes(moved, new byte[] { 9, 9, 9 });
                try
                {
                    File.Move(file, file + ".replaced");
                    throw new InvalidOperationException("open deletion handle allowed the verified image path to be replaced");
                }
                catch (IOException) { }
                var lockedBytes = new byte[3];
                image.Position = 0;
                Assert(image.Read(lockedBytes, 0, lockedBytes.Length) == lockedBytes.Length &&
                    BytesEqual(new byte[] { 4, 5, 6 }, lockedBytes), "verified image changed while deletion handle was open");
                deleteOpenImage.Invoke(null, new object[] { image });
            }
            Assert(!File.Exists(file), "handle-based deletion did not remove the verified image");
            File.Delete(moved);

            var command = "\"" + file + "\"";
            Assert(WindowsProtectionServiceOperations.MatchesImageCommand(command, file), "exact quoted SCM command rejected");
            foreach (var invalid in new[] { file, command + " --extra", "\"" + file.ToUpperInvariant() + "\"" })
                Assert(!WindowsProtectionServiceOperations.MatchesImageCommand(invalid, file), "noncanonical SCM command accepted");

            var bytes = new byte[] { 1, 2, 3 };
            var digest = Hash(bytes);
            File.WriteAllBytes(file, bytes);
            Assert(!ProtectionServiceFileStore.MatchesCleanupReceipt(file, digest), "unmarked image has a cleanup receipt");
            using (File.Open(file, FileMode.Open, FileAccess.Read, FileShare.Read))
                ProtectionServiceFileStore.WriteCleanupReceipt(file, digest);
            Assert(BytesEqual(bytes, File.ReadAllBytes(file)), "cleanup receipt changed the image");
            Assert(!ProtectionServiceFileStore.MatchesCleanupReceipt(file, Hash(new byte[] { 1 })), "mismatched cleanup digest accepted");
            File.Move(file, moved);
            Assert(ProtectionServiceFileStore.MatchesCleanupReceipt(moved, digest), "cleanup receipt lost during staging rename");
            using (var image = ProtectionServiceFileStore.OpenImageForDeletion(moved))
            {
                Assert(ProtectionServiceFileStore.MatchesCleanupReceipt(moved, digest),
                    "the deletion handle must allow checking the image cleanup receipt");
                ProtectionServiceFileStore.DeleteOpenImage(image);
            }
            Assert(!File.Exists(moved), "the verified image and its receipt were not removed");
            File.WriteAllBytes(moved, bytes);
            Assert(!ProtectionServiceFileStore.MatchesCleanupReceipt(moved, digest), "replacement image inherited cleanup receipt");

            var programFiles = new DirectoryInfo(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
            for (var parent = programFiles; parent != null; parent = parent.Parent)
            {
                var security = parent.GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
                ProtectionServiceFileStore.AssertProtectedAncestor(new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0));
            }
            ExpectFailure(delegate { ProtectionServiceFileStore.AssertProtectedAncestor(new RawSecurityDescriptor("O:BAD:(A;;0x40;;;BU)")); },
                typeof(InvalidOperationException), "untrusted delete-child on Program Files ancestor accepted");
        }
        finally
        {
            File.Delete(file);
            File.Delete(moved);
        }
    }

    private static object Registration(Type type, string name, string path, string account, string start, string hash, bool running)
    { return Activator.CreateInstance(type, new object[] { name, path, account, start, hash, running }); }
    private static object Registration(object old, bool running)
    { return Registration(old.GetType(), (string)Property(old, "ServiceName"), (string)Property(old, "ImagePath"), (string)Property(old, "AccountName"), (string)Property(old, "StartType"), (string)Property(old, "ImageSha256"), running); }
    private static object Property(object target, string name) { return target.GetType().GetProperty(name).GetValue(target, null); }
    private static void ExpectExecute(MethodInfo execute, MethodInfo parse, Type packageType, object package, object scm, object files, string action, string message)
    { var req = parse.Invoke(null, new object[] { new[] { action } }); ExpectFailure(delegate { execute.Invoke(null, new[] { req, package, scm, files }); }, typeof(InvalidDataException), message); }
    private static void ExpectFailure(Action action, string message) { ExpectFailure(action, typeof(InvalidDataException), message); }
    private static void ExpectFailure(Action action, Type expected, string message)
    {
        try { action(); }
        catch (TargetInvocationException error) { if (expected.IsInstanceOfType(error.InnerException)) return; throw new InvalidOperationException(message + ": wrong inner exception " + (error.InnerException == null ? "null" : error.InnerException.GetType().FullName)); }
        catch (Exception error) { if (expected.IsInstanceOfType(error)) return; throw new InvalidOperationException(message + ": wrong exception " + error.GetType().FullName); }
        throw new InvalidOperationException(message);
    }
    private static string Hash(byte[] bytes) { using (var sha = SHA256.Create()) { var b = sha.ComputeHash(bytes); return BitConverter.ToString(b).Replace("-", "").ToLowerInvariant(); } }
    private static bool BytesEqual(byte[] a, byte[] b) { if (a == null || b == null || a.Length != b.Length) return false; for (int i = 0; i < a.Length; i++) if (a[i] != b[i]) return false; return true; }
    private static void AssertOrder(List<string> actual, params string[] expected) { Assert(actual.Count == expected.Length && String.Join(",", actual.ToArray()) == String.Join(",", expected), "unexpected operation sequence: " + String.Join(",", actual.ToArray())); }
    private static void Assert(bool condition, string message) { if (!condition) throw new InvalidOperationException(message); }
}
