using System;
using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

internal sealed class ProtectionRuntimePackage
{
    internal const string BrokerName = "ClaudeEnvBroker.exe";
    internal const string AdapterName = "ClaudeEnvAdapter.exe";
    private readonly byte[] broker;
    private readonly byte[] adapter;
    private readonly string brokerHash;
    private readonly string adapterHash;
    private readonly string root;

    private ProtectionRuntimePackage(byte[] broker, byte[] adapter, string brokerHash, string adapterHash, string root)
    {
        this.broker = broker;
        this.adapter = adapter;
        this.brokerHash = brokerHash;
        this.adapterHash = adapterHash;
        this.root = root;
    }

    internal string BrokerPath { get { return Path.Combine(root, BrokerName); } }
    internal string AdapterPath { get { return Path.Combine(root, AdapterName); } }
    internal string BrokerDigestPath { get { return Path.Combine(root, "ClaudeEnvBroker.sha256"); } }
    internal string AdapterDigestPath { get { return Path.Combine(root, "ClaudeEnvAdapter.sha256"); } }

    internal static ProtectionRuntimePackage CreateEmbedded()
    {
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (String.IsNullOrWhiteSpace(programFiles)) throw new InvalidDataException("Windows Program Files is unavailable.");
        var assembly = typeof(ProtectionRuntimePackage).Assembly;
        using (var brokerStream = assembly.GetManifestResourceStream("broker-runtime.exe"))
        using (var adapterStream = assembly.GetManifestResourceStream("adapter-runtime.exe"))
        using (var brokerDigestStream = assembly.GetManifestResourceStream("broker-runtime.sha256"))
        using (var adapterDigestStream = assembly.GetManifestResourceStream("adapter-runtime.sha256"))
        {
            if (brokerStream == null || adapterStream == null || brokerDigestStream == null || adapterDigestStream == null)
                throw new InvalidDataException("The signed ClaudeEnv broker and adapter package is unavailable.");
            var broker = ReadBytes(brokerStream);
            var adapter = ReadBytes(adapterStream);
            var brokerHash = ReadDigest(brokerDigestStream);
            var adapterHash = ReadDigest(adapterDigestStream);
            if (!Matches(broker, brokerHash) || !Matches(adapter, adapterHash))
                throw new InvalidDataException("The broker or adapter package digest is invalid.");
            return new ProtectionRuntimePackage(broker, adapter, brokerHash, adapterHash,
                Path.Combine(programFiles, "ClaudeEnv"));
        }
    }

    internal ProtectionRuntimeInstall Install()
    {
        EnsureRoot();
        var createdBroker = !File.Exists(BrokerPath);
        var createdAdapter = !File.Exists(AdapterPath);
        WriteExact(BrokerPath, broker, brokerHash);
        try { WriteExact(AdapterPath, adapter, adapterHash); }
        catch
        {
            if (createdBroker && File.Exists(BrokerPath)) File.Delete(BrokerPath);
            throw;
        }
        var createdBrokerDigest = !File.Exists(BrokerDigestPath);
        var createdAdapterDigest = !File.Exists(AdapterDigestPath);
        try
        {
            WriteDigest(BrokerDigestPath, brokerHash);
            WriteDigest(AdapterDigestPath, adapterHash);
        }
        catch
        {
            if (createdBrokerDigest && File.Exists(BrokerDigestPath)) File.Delete(BrokerDigestPath);
            if (createdAdapterDigest && File.Exists(AdapterDigestPath)) File.Delete(AdapterDigestPath);
            if (createdBroker && File.Exists(BrokerPath)) File.Delete(BrokerPath);
            if (createdAdapter && File.Exists(AdapterPath)) File.Delete(AdapterPath);
            throw;
        }
        return new ProtectionRuntimeInstall(this, createdBroker, createdAdapter, createdBrokerDigest, createdAdapterDigest);
    }

    internal void Remove()
    {
        DeleteExact(BrokerPath, brokerHash);
        DeleteExact(AdapterPath, adapterHash);
        DeleteDigest(BrokerDigestPath, brokerHash);
        DeleteDigest(AdapterDigestPath, adapterHash);
    }

    internal void ValidateInstalled()
    {
        ValidateFile(BrokerPath, brokerHash);
        ValidateFile(AdapterPath, adapterHash);
    }

    internal static void ValidateInstalled(string root)
    {
        if (String.IsNullOrWhiteSpace(root)) throw new InvalidDataException("The ClaudeEnv runtime root is unavailable.");
        var broker = Path.Combine(root, BrokerName);
        var adapter = Path.Combine(root, AdapterName);
        var brokerDigest = ReadDigestFile(Path.Combine(root, "ClaudeEnvBroker.sha256"));
        var adapterDigest = ReadDigestFile(Path.Combine(root, "ClaudeEnvAdapter.sha256"));
        ValidateFile(broker, brokerDigest);
        ValidateFile(adapter, adapterDigest);
    }

    internal sealed class ProtectionRuntimeInstall
    {
        private readonly ProtectionRuntimePackage package;
        private readonly bool createdBroker;
        private readonly bool createdAdapter;
        private readonly bool createdBrokerDigest;
        private readonly bool createdAdapterDigest;

        internal ProtectionRuntimeInstall(ProtectionRuntimePackage package, bool createdBroker, bool createdAdapter,
            bool createdBrokerDigest, bool createdAdapterDigest)
        {
            this.package = package;
            this.createdBroker = createdBroker;
            this.createdAdapter = createdAdapter;
            this.createdBrokerDigest = createdBrokerDigest;
            this.createdAdapterDigest = createdAdapterDigest;
        }

        internal void Rollback()
        {
            if (createdBroker) DeleteExact(package.BrokerPath, package.brokerHash);
            if (createdAdapter) DeleteExact(package.AdapterPath, package.adapterHash);
            if (createdBrokerDigest) DeleteDigest(package.BrokerDigestPath, package.brokerHash);
            if (createdAdapterDigest) DeleteDigest(package.AdapterDigestPath, package.adapterHash);
        }
    }

    private void EnsureRoot()
    {
        if (!Directory.Exists(root))
        {
            var security = new DirectorySecurity();
            var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            security.SetOwner(administrators);
            security.SetAccessRuleProtection(true, false);
            security.AddAccessRule(new FileSystemAccessRule(administrators, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(system, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                FileSystemRights.ReadAndExecute, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));
            Directory.CreateDirectory(root, security);
        }
    }

    private static void WriteExact(string path, byte[] bytes, string digest)
    {
        if (File.Exists(path))
        {
            ValidateFile(path, digest);
            return;
        }
        var temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllBytes(temporary, bytes);
            File.Move(temporary, path);
            var security = File.GetAccessControl(path);
            var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            security.SetOwner(administrators);
            security.SetAccessRuleProtection(true, false);
            security.AddAccessRule(new FileSystemAccessRule(administrators, FileSystemRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(system, FileSystemRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                FileSystemRights.ReadAndExecute, AccessControlType.Allow));
            File.SetAccessControl(path, security);
            ValidateFile(path, digest);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }

    private static void WriteDigest(string path, string digest)
    {
        if (File.Exists(path))
        {
            if (!String.Equals(ReadDigestFile(path), digest, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("The installed ClaudeEnv runtime manifest differs from the signed package.");
            return;
        }
        File.WriteAllText(path, digest + Environment.NewLine, Encoding.ASCII);
    }

    private static void DeleteExact(string path, string digest)
    {
        if (!File.Exists(path)) return;
        ValidateFile(path, digest);
        File.Delete(path);
    }

    private static void DeleteDigest(string path, string digest)
    {
        if (!File.Exists(path)) return;
        if (!String.Equals(ReadDigestFile(path), digest, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("The installed ClaudeEnv runtime manifest differs from the signed package.");
        File.Delete(path);
    }

    private static void ValidateFile(string path, string digest)
    {
        if (!File.Exists(path) || !Matches(File.ReadAllBytes(path), digest))
            throw new InvalidDataException("The installed ClaudeEnv broker or adapter differs from the signed package.");
    }

    private static string ReadDigestFile(string path)
    {
        if (!File.Exists(path)) throw new InvalidDataException("The installed ClaudeEnv runtime manifest is unavailable.");
        var digest = File.ReadAllText(path, Encoding.ASCII).Trim();
        if (!System.Text.RegularExpressions.Regex.IsMatch(digest, "\\A[0-9a-fA-F]{64}\\z"))
            throw new InvalidDataException("The installed ClaudeEnv runtime manifest is invalid.");
        return digest;
    }

    private static byte[] ReadBytes(Stream source)
    {
        using (var memory = new MemoryStream()) { source.CopyTo(memory); return memory.ToArray(); }
    }

    private static string ReadDigest(Stream source)
    {
        using (var reader = new StreamReader(source, Encoding.ASCII, false)) return reader.ReadToEnd().Trim();
    }

    private static bool Matches(byte[] bytes, string expected)
    {
        using (var hash = SHA256.Create())
            return String.Equals(BitConverter.ToString(hash.ComputeHash(bytes)).Replace("-", "").ToLowerInvariant(), expected, StringComparison.OrdinalIgnoreCase);
    }
}
