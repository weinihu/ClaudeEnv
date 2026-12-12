using System;
using System.IO;

internal sealed class ProtectionServiceInstallRequest
{
    internal const string Install = "install-protection-service";
    internal const string Remove = "remove-protection-service";
    private readonly string action;

    private ProtectionServiceInstallRequest(string action)
    {
        this.action = action;
    }

    public string Action { get { return action; } }

    public static ProtectionServiceInstallRequest Parse(string[] args)
    {
        if (args == null || args.Length != 1 || (args[0] != Install && args[0] != Remove))
            throw new InvalidDataException("Specify either install-protection-service or remove-protection-service.");
        return new ProtectionServiceInstallRequest(args[0]);
    }
}

internal sealed class ProtectionServiceRegistration
{
    private readonly string serviceName;
    private readonly string imagePath;
    private readonly string accountName;
    private readonly string startType;
    private readonly string imageSha256;
    private readonly bool running;
    internal int RunningProcessId { get; private set; }

    public ProtectionServiceRegistration(string serviceName, string imagePath, string accountName, string startType, string imageSha256, bool running)
        : this(serviceName, imagePath, accountName, startType, imageSha256, running, 0) { }

    internal ProtectionServiceRegistration(string serviceName, string imagePath, string accountName, string startType,
        string imageSha256, bool running, int runningProcessId)
    {
        this.serviceName = serviceName;
        this.imagePath = imagePath;
        this.accountName = accountName;
        this.startType = startType;
        this.imageSha256 = imageSha256;
        this.running = running;
        RunningProcessId = runningProcessId;
    }

    public string ServiceName { get { return serviceName; } }
    public string ImagePath { get { return imagePath; } }
    public string AccountName { get { return accountName; } }
    public string StartType { get { return startType; } }
    public string ImageSha256 { get { return imageSha256; } }
    public bool Running { get { return running; } }

    internal bool Matches(ProtectionServicePackage package)
    {
        return String.Equals(ServiceName, package.ServiceName, StringComparison.OrdinalIgnoreCase) &&
            String.Equals(ImagePath, package.ImagePath, StringComparison.Ordinal) &&
            String.Equals(AccountName, ProtectionServicePackage.Account, StringComparison.OrdinalIgnoreCase) &&
            String.Equals(StartType, ProtectionServicePackage.StartMode, StringComparison.OrdinalIgnoreCase) &&
            String.Equals(ImageSha256, package.Sha256, StringComparison.OrdinalIgnoreCase);
    }
}

internal interface IProtectionServiceOperations
{
    ProtectionServiceRegistration Query(string serviceName);
    // A failed create leaves no registration owned by this caller.
    void Install(ProtectionServiceRegistration registration);
    void Start(string serviceName);
    void Stop(string serviceName);
    void Remove(string serviceName);
}

internal interface IProtectionServiceFileStore
{
    byte[] Read(string path);
    void WriteAtomic(string path, byte[] bytes);
    void RecordPendingCleanup(string path);
    bool HasPendingCleanup(string path);
    void DeleteOwnedFile(string path);
}

internal static class ProtectionServiceInstaller
{
    public static void Execute(ProtectionServiceInstallRequest request, ProtectionServicePackage package,
        IProtectionServiceOperations serviceOperations, IProtectionServiceFileStore files)
    {
        if (request == null) throw new ArgumentNullException("request");
        if (package == null) throw new ArgumentNullException("package");
        if (serviceOperations == null) throw new ArgumentNullException("serviceOperations");
        if (files == null) throw new ArgumentNullException("files");

        package.Validate();
        var registration = serviceOperations.Query(package.ServiceName);
        var image = files.Read(package.ImagePath);
        if (registration != null)
        {
            if (!registration.Matches(package) || !package.MatchesImage(image))
                throw new InvalidOperationException("The installed protection service or its image differs from the package.");
            if (request.Action == ProtectionServiceInstallRequest.Remove)
                Remove(package, serviceOperations, files, registration);
            else if (!registration.Running)
                serviceOperations.Start(package.ServiceName);
            return;
        }

        if (image != null)
        {
            if (!package.MatchesImage(image) || !files.HasPendingCleanup(package.ImagePath))
                throw new InvalidOperationException("A file already occupies the protection service image path without a matching registration.");
            files.DeleteOwnedFile(package.ImagePath);
        }
        if (request.Action == ProtectionServiceInstallRequest.Install)
            Install(package, serviceOperations, files);
    }

    private static void Install(ProtectionServicePackage package, IProtectionServiceOperations services, IProtectionServiceFileStore files)
    {
        files.WriteAtomic(package.ImagePath, package.ImageBytes);
        var created = false;
        try
        {
            services.Install(new ProtectionServiceRegistration(package.ServiceName, package.ImagePath,
                ProtectionServicePackage.Account, ProtectionServicePackage.StartMode, package.Sha256, false));
            created = true;
            services.Start(package.ServiceName);
        }
        catch (Exception failure)
        {
            try
            {
                if (!created)
                    files.DeleteOwnedFile(package.ImagePath);
                else
                {
                    var installed = services.Query(package.ServiceName);
                    if (installed == null)
                        files.DeleteOwnedFile(package.ImagePath);
                    else if (installed.Matches(package))
                        Remove(package, services, files, installed);
                    else
                        throw new InvalidOperationException("The protection service registration changed during setup.");
                }
            }
            catch (Exception rollbackFailure)
            {
                throw new AggregateException("Protection service setup and cleanup failed.", failure, rollbackFailure);
            }
            throw;
        }
    }

    private static void Remove(ProtectionServicePackage package, IProtectionServiceOperations services,
        IProtectionServiceFileStore files, ProtectionServiceRegistration registration)
    {
        files.RecordPendingCleanup(package.ImagePath);
        if (registration.Running)
            services.Stop(package.ServiceName);
        services.Remove(package.ServiceName);
        files.DeleteOwnedFile(package.ImagePath);
    }
}
