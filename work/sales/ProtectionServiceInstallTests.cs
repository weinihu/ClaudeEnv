using System;
using System.IO;
using System.Reflection;

internal static class ProtectionServiceInstallTests
{
    private sealed class ServiceRecord
    {
        internal string Path;
        internal string Account;
        internal byte[] Image;
        internal bool Running;
    }

    private sealed class FakeScm
    {
        private readonly System.Collections.Generic.Dictionary<string, ServiceRecord> services =
            new System.Collections.Generic.Dictionary<string, ServiceRecord>(StringComparer.OrdinalIgnoreCase);
        internal int Mutations;
        internal ServiceRecord Query(string name) { ServiceRecord value; return services.TryGetValue(name, out value) ? value : null; }
        internal void Put(string name, ServiceRecord value) { services[name] = value; Mutations++; }
        internal void Remove(string name) { services.Remove(name); Mutations++; }
    }

    private sealed class FakeFileStore
    {
        private readonly System.Collections.Generic.Dictionary<string, byte[]> files =
            new System.Collections.Generic.Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase);
        internal int Mutations;
        internal byte[] Read(string path) { byte[] value; return files.TryGetValue(path, out value) ? (byte[])value.Clone() : null; }
        internal void WriteAtomic(string path, byte[] bytes) { files[path] = (byte[])bytes.Clone(); Mutations++; }
        internal void DeleteOwnedFile(string path) { files.Remove(path); Mutations++; }
    }

    internal static void Run()
    {
        var assembly = Assembly.GetExecutingAssembly();
        var requestType = assembly.GetType("ProtectionServiceInstallRequest", false);
        var installerType = assembly.GetType("ProtectionServiceInstaller", false);
        Assert(requestType != null, "Production API missing: ProtectionServiceInstallRequest");
        Assert(installerType != null, "Production API missing: ProtectionServiceInstaller");
        TestFixtureRoot(new FakeScm(), new FakeFileStore());
    }

    private static void TestFixtureRoot(FakeScm scm, FakeFileStore fileStore)
    {
        var root = Path.Combine(Path.GetTempPath(), "claude-protection-service-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            Assert(Directory.Exists(root), "fixture install root was not created");
            Assert(scm.Mutations == 0 && fileStore.Mutations == 0, "fixture setup mutated fake SCM or files");
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
