using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

internal sealed class ProtectionServiceFileStore : IProtectionServiceFileStore
{
    private const FileSystemRights ChangeRights = FileSystemRights.WriteData | FileSystemRights.AppendData |
        FileSystemRights.WriteAttributes | FileSystemRights.WriteExtendedAttributes | FileSystemRights.Delete |
        FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
    private const int GenericWriteOrAll = 0x50000000;
    private const string CleanupStream = ":ClaudeEnvProtectionCleanup";
    private const uint GenericRead = 0x80000000, GenericWrite = 0x40000000;
    private const uint OpenExisting = 3, OpenAlways = 4;
    private const int FileNotFound = 2;
    private static readonly SecurityIdentifier Administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier SystemAccount = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier TrustedInstaller = new SecurityIdentifier("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");

    private readonly ProtectionServicePackage package;

    internal ProtectionServiceFileStore(ProtectionServicePackage package)
    {
        package.ValidateProductionIdentity();
        this.package = package;
    }

    public byte[] Read(string path)
    {
        AssertImagePath(path);
        using (var image = OpenImage())
        {
            if (image == null) return null;
            using (var bytes = new MemoryStream())
            {
                image.CopyTo(bytes);
                return bytes.ToArray();
            }
        }
    }

    public void WriteAtomic(string path, byte[] bytes)
    {
        AssertImagePath(path);
        if (!package.MatchesImage(bytes))
            throw new InvalidDataException("The staged service image differs from the package.");

        if (!CheckInstallRoot())
        {
            var security = new DirectorySecurity();
            security.SetOwner(Administrators);
            security.SetAccessRuleProtection(true, false);
            var inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            security.AddAccessRule(new FileSystemAccessRule(Administrators, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(SystemAccount, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
            var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            security.AddAccessRule(new FileSystemAccessRule(users, FileSystemRights.ReadAndExecute, inherit, PropagationFlags.None, AccessControlType.Allow));
            Directory.CreateDirectory(package.InstallRoot, security);
            CheckInstallRoot();
        }

        var temporaryPath = Path.Combine(package.InstallRoot, Guid.NewGuid().ToString("N") + ".tmp");
        var staged = new FileStream(temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        try
        {
            using (staged)
            {
                staged.Write(bytes, 0, bytes.Length);
                staged.Flush(true);
            }
            var security = File.GetAccessControl(temporaryPath, AccessControlSections.Access | AccessControlSections.Owner);
            security.SetOwner(Administrators);
            File.SetAccessControl(temporaryPath, security);
            AssertRestricted(security, false);
            WriteCleanupReceipt(temporaryPath, package.Sha256);
            // This same-directory move fails if a file already occupies the destination.
            File.Move(temporaryPath, package.ImagePath);
        }
        catch
        {
            File.Delete(temporaryPath);
            throw;
        }
    }

    public void DeleteOwnedFile(string path)
    {
        var bytes = Read(path);
        if (bytes == null) return;
        if (!package.MatchesImage(bytes))
            throw new InvalidOperationException("The installed protection service image changed during setup.");
        File.Delete(package.ImagePath);
    }

    public void RecordPendingCleanup(string path)
    {
        AssertImagePath(path);
        using (OpenVerifiedImage())
            WriteCleanupReceipt(package.ImagePath, package.Sha256);
    }

    public bool HasPendingCleanup(string path)
    {
        AssertImagePath(path);
        using (OpenVerifiedImage())
            return MatchesCleanupReceipt(package.ImagePath, package.Sha256);
    }

    // The receipt follows the image through the staging rename and disappears with it.
    internal static void WriteCleanupReceipt(string imagePath, string digest)
    {
        using (var stream = OpenCleanupStream(imagePath, true))
        {
            var bytes = Encoding.ASCII.GetBytes(digest.ToLowerInvariant());
            stream.Write(bytes, 0, bytes.Length);
            stream.SetLength(bytes.Length);
            stream.Flush(true);
        }
    }

    internal static bool MatchesCleanupReceipt(string imagePath, string digest)
    {
        using (var stream = OpenCleanupStream(imagePath, false))
        {
            if (stream == null || stream.Length != digest.Length) return false;
            using (var reader = new StreamReader(stream, Encoding.ASCII, false))
                return String.Equals(reader.ReadToEnd(), digest, StringComparison.OrdinalIgnoreCase);
        }
    }

    private static FileStream OpenCleanupStream(string imagePath, bool write)
    {
        var handle = CreateFile(imagePath + CleanupStream, write ? GenericWrite : GenericRead,
            (uint)FileShare.Read, IntPtr.Zero, write ? OpenAlways : OpenExisting, 0, IntPtr.Zero);
        if (handle.IsInvalid)
        {
            var error = Marshal.GetLastWin32Error();
            handle.Dispose();
            if (!write && error == FileNotFound) return null;
            throw new Win32Exception(error, "Open the protection service image cleanup receipt.");
        }
        try { return new FileStream(handle, write ? FileAccess.Write : FileAccess.Read); }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    internal FileStream OpenVerifiedImage()
    {
        var image = OpenImage();
        if (image == null)
            throw new InvalidOperationException("The installed protection service image is missing.");

        try
        {
            var hash = ProtectionServicePackage.HashImage(image);
            if (!String.Equals(hash, package.Sha256, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("The installed protection service image differs from the package.");
            return image;
        }
        catch
        {
            image.Dispose();
            throw;
        }
    }

    private FileStream OpenImage()
    {
        if (!CheckInstallRoot() || !CheckPath(package.ImagePath, false))
            return null;
        AssertRestricted(File.GetAccessControl(package.ImagePath, AccessControlSections.Access | AccessControlSections.Owner), false);
        return new FileStream(package.ImagePath, FileMode.Open, FileAccess.Read, FileShare.Read);
    }

    private bool CheckInstallRoot()
    {
        for (var parent = Directory.GetParent(package.InstallRoot); parent != null; parent = parent.Parent)
        {
            if (!CheckPath(parent.FullName, true))
                throw new InvalidOperationException("The Windows Program Files path is unavailable.");
            var security = parent.GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
            AssertProtectedAncestor(new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0));
        }
        if (!CheckPath(package.InstallRoot, true))
            return false;
        AssertRestricted(Directory.GetAccessControl(package.InstallRoot, AccessControlSections.Access | AccessControlSections.Owner), true);
        return true;
    }

    internal static void AssertProtectedAncestor(RawSecurityDescriptor descriptor)
    {
        if (descriptor.DiscretionaryAcl == null || (!TrustedOwner(descriptor.Owner) && !TrustedInstaller.Equals(descriptor.Owner)))
            throw new InvalidOperationException("The Windows Program Files path has an untrusted owner or access control list.");
        const FileSystemRights replaceRights = FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles |
            FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership | FileSystemRights.WriteAttributes |
            FileSystemRights.WriteExtendedAttributes;
        foreach (GenericAce entry in descriptor.DiscretionaryAcl)
        {
            var rule = entry as QualifiedAce;
            if (rule != null && rule.AceQualifier == AceQualifier.AccessAllowed && (rule.AceFlags & AceFlags.InheritOnly) == 0 &&
                !TrustedOwner(rule.SecurityIdentifier) && !TrustedInstaller.Equals(rule.SecurityIdentifier) &&
                (rule.AccessMask & ((int)replaceRights | GenericWriteOrAll)) != 0)
                throw new InvalidOperationException("The Windows Program Files path permits untrusted replacement of the service directory.");
        }
    }

    private static void AssertRestricted(FileSystemSecurity security, bool directory)
    {
        var descriptor = new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0);
        if (descriptor.DiscretionaryAcl == null || !TrustedOwner(descriptor.Owner))
            throw new InvalidOperationException("The protection service directory or image is writable by an untrusted account.");
        foreach (GenericAce entry in descriptor.DiscretionaryAcl)
        {
            var rule = entry as QualifiedAce;
            if (rule == null || rule.AceQualifier != AceQualifier.AccessAllowed ||
                TrustedOwner(rule.SecurityIdentifier) || (rule.AccessMask & ((int)ChangeRights | GenericWriteOrAll)) == 0)
                continue;
            if ((rule.AceFlags & AceFlags.InheritOnly) == 0)
                throw new InvalidOperationException("The protection service directory or image is writable by an untrusted account.");
            // Inherited write access to an image or temporary file is equally unsafe.
            if (directory && (rule.AceFlags & AceFlags.ObjectInherit) != 0 && !rule.SecurityIdentifier.IsWellKnown(WellKnownSidType.CreatorOwnerSid))
                throw new InvalidOperationException("The protection service directory permits untrusted writes to child files.");
        }
    }

    private static bool TrustedOwner(SecurityIdentifier sid)
    {
        return Administrators.Equals(sid) || SystemAccount.Equals(sid);
    }

    private void AssertImagePath(string path)
    {
        if (!String.Equals(path, package.ImagePath, StringComparison.Ordinal))
            throw new InvalidOperationException("Unexpected protection service image path.");
    }

    private static bool CheckPath(string path, bool directory)
    {
        FileAttributes attributes;
        try { attributes = File.GetAttributes(path); }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }

        if ((attributes & FileAttributes.ReparsePoint) != 0 || ((attributes & FileAttributes.Directory) != 0) != directory)
            throw new InvalidOperationException("The protection service image or directory has an unexpected filesystem type.");
        return true;
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(string path, uint access, uint share, IntPtr security,
        uint disposition, uint flags, IntPtr template);
}
