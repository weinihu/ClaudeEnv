using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

internal sealed class ProtectionServicePackage
{
    internal const string ProductionServiceName = "ClaudeEnvProtection";
    internal const string ProductionExecutableName = "ClaudeEnvProtection.exe";
    internal const string Account = "LocalSystem";
    internal const string StartMode = "Automatic";
    internal const string ImageResource = "protection-service.exe";
    internal const string DigestResource = "protection-service.sha256";

    private readonly string serviceName;
    private readonly string installRoot;
    private readonly string executableName;
    private readonly byte[] imageBytes;
    private readonly string sha256;
#if PROTECTION_SERVICE_INSTALL_TESTS
    private readonly bool fixture;

    private ProtectionServicePackage(string serviceName, string installRoot, string executableName, byte[] imageBytes, string sha256, bool fixture)
        : this(serviceName, installRoot, executableName, imageBytes, sha256)
    {
        this.fixture = fixture;
    }
#endif

    private ProtectionServicePackage(string serviceName, string installRoot, string executableName, byte[] imageBytes, string sha256)
    {
        this.serviceName = serviceName;
        this.installRoot = installRoot;
        this.executableName = executableName;
        this.imageBytes = imageBytes == null ? null : (byte[])imageBytes.Clone();
        this.sha256 = sha256;
    }

    public string ServiceName { get { return serviceName; } }
    public string InstallRoot { get { return installRoot; } }
    public string ExecutableName { get { return executableName; } }
    public byte[] ImageBytes { get { return imageBytes == null ? null : (byte[])imageBytes.Clone(); } }
    public string Sha256 { get { return sha256; } }

    internal string ImagePath { get { return Path.Combine(InstallRoot, ExecutableName); } }

    private static string ProductionRoot()
    {
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (String.IsNullOrEmpty(programFiles))
            throw new InvalidDataException("The Windows Program Files directory is unavailable.");
        return Path.Combine(programFiles, "ClaudeEnv");
    }

    public static ProtectionServicePackage CreateEmbedded()
    {
        var assembly = typeof(ProtectionServicePackage).Assembly;
        using (var image = assembly.GetManifestResourceStream(ImageResource))
        using (var digest = assembly.GetManifestResourceStream(DigestResource))
        {
            if (image == null || digest == null)
                throw new InvalidDataException("The signed ClaudeEnv protection service package is unavailable. Build and package the signed service before running setup.");

            using (var bytes = new MemoryStream())
            using (var manifest = new StreamReader(digest, Encoding.ASCII))
            {
                image.CopyTo(bytes);
                var package = new ProtectionServicePackage(ProductionServiceName, ProductionRoot(), ProductionExecutableName,
                    bytes.ToArray(), manifest.ReadToEnd().Trim());
                package.Validate();
                return package;
            }
        }
    }

#if PROTECTION_SERVICE_INSTALL_TESTS
    public static ProtectionServicePackage CreateFixture(string serviceName, string installRoot, string executableName, byte[] imageBytes, string expectedSha256)
    {
        return new ProtectionServicePackage(serviceName, installRoot, executableName, imageBytes, expectedSha256, true);
    }
#endif

    internal void Validate()
    {
#if PROTECTION_SERVICE_INSTALL_TESTS
        if (fixture)
            ValidateFixtureIdentity();
        else
#endif
            ValidateProductionIdentity();

        if (imageBytes == null || imageBytes.Length == 0 || Sha256 == null ||
            !Regex.IsMatch(Sha256, @"\A[0-9a-fA-F]{64}\z") || !MatchesImage(imageBytes))
            throw new InvalidDataException("The protection service image SHA-256 does not match the package manifest.");
    }

    internal void ValidateProductionIdentity()
    {
        if (ServiceName != ProductionServiceName || ExecutableName != ProductionExecutableName ||
            !String.Equals(InstallRoot, ProductionRoot(), StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Invalid protection service package identity.");
    }

#if PROTECTION_SERVICE_INSTALL_TESTS
    private void ValidateFixtureIdentity()
    {
        var tempRoot = Path.GetFullPath(Path.GetTempPath()).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        if (InstallRoot == null || !InstallRoot.StartsWith(tempRoot + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) ||
            !Regex.IsMatch(InstallRoot.Substring(tempRoot.Length + 1), @"\A[A-Za-z0-9_-]+\z") ||
            ServiceName == null || !Regex.IsMatch(ServiceName, @"\A[A-Za-z0-9_-]+\z") ||
            String.Equals(ServiceName, ProductionServiceName, StringComparison.OrdinalIgnoreCase) ||
            ExecutableName == null || !Regex.IsMatch(ExecutableName, @"\A[A-Za-z0-9_-]+\.exe\z", RegexOptions.IgnoreCase))
            throw new InvalidDataException("Invalid protection service fixture identity.");
    }
#endif

    internal bool MatchesImage(byte[] bytes)
    {
        return bytes != null && String.Equals(HashImage(bytes), Sha256, StringComparison.OrdinalIgnoreCase);
    }

    internal static string HashImage(byte[] bytes)
    {
        using (var stream = new MemoryStream(bytes, false))
            return HashImage(stream);
    }

    internal static string HashImage(Stream image)
    {
        using (var hash = SHA256.Create())
            return BitConverter.ToString(hash.ComputeHash(image)).Replace("-", "").ToLowerInvariant();
    }
}
