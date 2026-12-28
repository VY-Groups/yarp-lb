using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using GatewayCore.Gslb.Contracts;

// Staging is deliberately separate from service registration, activation and
// upgrade. Run only the independently authenticated verifier/installer, never
// a candidate executable, with an operator-protected extraction directory.
internal static class PackageStage
{
    private const int MaxEntries = 80000;
    private const long MaxBytes = 16L * 1024 * 1024 * 1024;
    private const UnixFileMode PrivateDirectory = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
    private const UnixFileMode PrivateFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;

    internal static void Publish(string source, string parent, string commit, Action<string> verify,
        bool installedSource = false)
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException();
        source = Path.TrimEndingDirectorySeparator(Path.GetFullPath(source));
        parent = Path.TrimEndingDirectorySeparator(Path.GetFullPath(parent));
        if (installedSource) VerifyInstalledSource();
        else RequirePrivateDirectory(source, false);
        RequirePrivateDirectory(parent, true);

        void VerifyInstalledSource()
        {
            if (OperatingSystem.IsWindows())
            {
                var fixedRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "GatewayCore", "ADC");
                if (!string.Equals(source, fixedRoot, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("Unexpected installed backup source.");
                using var identity = WindowsIdentity.GetCurrent();
                if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                    throw new UnauthorizedAccessException("Elevated package backup required.");
                VerifyInstalledWindowsTree(source);
            }
            else if (OperatingSystem.IsLinux())
            {
                if (GetEffectiveUid() != 0 || source != LinuxInstallRoot)
                    throw new UnauthorizedAccessException("Fixed root-owned installed backup source required.");
                VerifyInstalledLinuxTree(source);
            }
            else throw new PlatformNotSupportedException();
            verify(source);
        }
        var relative = Path.GetRelativePath(source, parent);
        if (!Path.IsPathFullyQualified(relative) && relative != ".." &&
            !relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            throw new InvalidDataException("Staging parent must be outside the input payload.");
        var destination = Path.Combine(parent, "candidate-" + commit);
        if (Path.Exists(destination) || new FileInfo(destination).LinkTarget is not null)
            throw new InvalidDataException("Existing candidate refused.");
        var temporary = Path.Combine(parent, ".adc-stage-" + Guid.NewGuid().ToString("N"));
        var created = false;
        try
        {
            CreateDirectory(temporary);
            created = true;
            RequirePrivateDirectory(temporary, false);
            var entries = 0;
            long bytes = 0;
            CopyTree(source, temporary, 0, ref entries, ref bytes, installedSource);
            if (installedSource) VerifyInstalledSource();
            // Recheck both inventories with the same independently pinned
            // trust, including every copied byte, before publishing a name.
            verify(source);
            verify(temporary);
            RequirePrivateDirectory(parent, true);
            VerifyProtectedTree(temporary);
            PackageSelection.FlushDirectory(temporary);
            Directory.Move(temporary, destination); // no overwrite
            PackageSelection.FlushDirectory(parent);
            created = false;
            RequirePrivateDirectory(destination, false);
            verify(destination);
        }
        finally
        {
            // Only the random directory created by this invocation is
            // eligible for cleanup; never delete an existing candidate.
            if (created) Directory.Delete(temporary, recursive: true);
        }
    }

    // Fresh fixed-path publication only. The independently authenticated
    // installer must invoke this before commissioning any native services.
    // No existing installation is replaced, no candidate is executed, and
    // license/customer state is deliberately outside this operation.
    [SupportedOSPlatform("windows")]
    internal static void InstallWindows(string source, Action<string> verify, string? exchangeSlot = null)
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            throw new UnauthorizedAccessException("Elevated package publication required.");
        source = Path.TrimEndingDirectorySeparator(Path.GetFullPath(source));
        RequirePrivateDirectory(source, false);
        VerifyProtectedTree(source);
        verify(source);
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (string.IsNullOrWhiteSpace(programFiles) || !Path.IsPathFullyQualified(programFiles))
            throw new InvalidDataException("Fixed Program Files location required.");
        var parent = Path.Combine(programFiles, "GatewayCore");
        var destination = exchangeSlot ?? Path.Combine(parent, "ADC");
        if (exchangeSlot is not null && (Path.GetDirectoryName(exchangeSlot) != parent ||
            !Path.GetFileName(exchangeSlot).StartsWith(".adc-exchange-", StringComparison.Ordinal)))
            throw new InvalidDataException("Invalid fixed Windows exchange slot.");
        static bool Contains(string outer, string inner)
        {
            var relative = Path.GetRelativePath(outer, inner);
            return !Path.IsPathFullyQualified(relative) && relative != ".." &&
                !relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal);
        }
        if (Contains(parent, source) || Contains(source, parent))
            throw new InvalidDataException("Package extraction must be separate from the installation.");
        if (Path.Exists(destination) || new FileInfo(destination).LinkTarget is not null)
            throw new InvalidDataException("Existing installation requires reviewed upgrade.");
        var acl = new DirectorySecurity();
        acl.SetAccessRuleProtection(true, false);
        acl.SetOwner(new SecurityIdentifier("S-1-5-32-544"));
        foreach (var sid in new[] {"S-1-5-18", "S-1-5-32-544"})
            acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid),
                FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));
        // Package bytes are not customer secrets. Service logons must read
        // and execute them, but must not replace or delete any file.
        foreach (var sid in new[] {"S-1-5-11", "S-1-5-6"})
            acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid),
                FileSystemRights.ReadAndExecute, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));
        if (!Directory.Exists(parent))
        {
            if (new FileInfo(parent).LinkTarget is not null)
                throw new InvalidDataException("Linked installation parent.");
            new DirectoryInfo(parent).Create(acl);
        }
        RequirePrivateDirectory(parent, true, installedWindows: true);
        var temporary = Path.Combine(parent, ".adc-install-" + Guid.NewGuid().ToString("N"));
        var owned = false;
        try
        {
            if (Path.Exists(temporary) || new FileInfo(temporary).LinkTarget is not null)
                throw new InvalidDataException("Existing installation workspace refused.");
            new DirectoryInfo(temporary).Create(acl);
            owned = true;
            RequirePrivateDirectory(temporary, true, installedWindows: true);
            int entries = 0;
            long bytes = 0;
            CopyTree(source, temporary, 0, ref entries, ref bytes);
            VerifyInstalledWindowsTree(temporary);
            verify(source);
            verify(temporary);
            RequirePrivateDirectory(parent, true, installedWindows: true);
            Directory.Move(temporary, destination); // same parent; never overwrite
            owned = false;
            VerifyInstalledWindowsTree(destination);
            verify(destination);
        }
        finally
        {
            if (owned) Directory.Delete(temporary, recursive: true);
        }
    }

    internal const string LinuxInstallRoot = "/opt/gatewaycore/adc";
    private const UnixFileMode PublicDirectory = PrivateDirectory | UnixFileMode.GroupRead |
        UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute;
    private const UnixFileMode PublicFile = PrivateFile | UnixFileMode.GroupRead | UnixFileMode.OtherRead;
    private static bool LinuxAppHost(string root, string file) =>
        Path.GetRelativePath(root, file) is "gateway/GatewayCoreYarp" or "l4/L4Proxy";

    [SupportedOSPlatform("linux")]
    internal static void VerifyInstalledLinuxTree(string directory)
    {
        PrivateKeyFileSecurity.ValidateLinuxTrustedExecutableDirectory(directory, "Installed ADC package");
        var pending = new Stack<(string Path,int Depth)>();
        pending.Push((directory,0));
        int count=0;
        while (pending.Count != 0)
        {
            var (path,depth)=pending.Pop();
            if (depth>32) throw new InvalidDataException("Package nesting exceeds bound.");
            PrivateKeyFileSecurity.ValidateLinuxTrustedExecutableDirectory(path,"Installed ADC package");
            if (File.GetUnixFileMode(path)!=PublicDirectory)
                throw new InvalidDataException("Installed package directory mode differs.");
            foreach (var child in Directory.EnumerateFileSystemEntries(path))
            {
                if (++count>MaxEntries) throw new InvalidDataException("Package inventory exceeds bound.");
                var attr=File.GetAttributes(child);
                if ((attr & (FileAttributes.ReparsePoint | FileAttributes.Device))!=0)
                    throw new InvalidDataException("Linked package entry.");
                if ((attr & FileAttributes.Directory)!=0) pending.Push((child,depth+1));
                else PrivateKeyFileSecurity.VerifyRootOwnedLinuxPackageFile(child,LinuxAppHost(directory,child));
            }
        }
    }

    [SupportedOSPlatform("linux")]
    internal static void InstallLinux(string source, Action<string> verify, string? exchangeSlot = null)
    {
        if (GetEffectiveUid()!=0) throw new UnauthorizedAccessException("Root package publication required.");
        source=Path.TrimEndingDirectorySeparator(Path.GetFullPath(source));
        LinuxPhase("private-input",()=>{RequirePrivateDirectory(source,false);VerifyProtectedTree(source);});
        LinuxPhase("signed-input",()=>verify(source));
        var parent=Path.GetDirectoryName(LinuxInstallRoot)!;
        var destination=exchangeSlot??LinuxInstallRoot;
        if(exchangeSlot is not null&&(Path.GetDirectoryName(exchangeSlot)!=parent||
            !Path.GetFileName(exchangeSlot).StartsWith(".adc-exchange-",StringComparison.Ordinal)))
            throw new InvalidDataException("Invalid fixed exchange slot.");
        static bool Contains(string outer,string inner)
        {
            var relative=Path.GetRelativePath(outer,inner);
            return !Path.IsPathFullyQualified(relative) && relative!=".." &&
                !relative.StartsWith(".." + Path.DirectorySeparatorChar,StringComparison.Ordinal);
        }
        if (Contains(parent,source)||Contains(source,parent))
            throw new InvalidDataException("Package extraction must be separate from installation.");
        if (Path.Exists(destination)||new FileInfo(destination).LinkTarget is not null)
            throw new InvalidDataException("Existing installation or exchange slot refused.");
        if(exchangeSlot is not null)VerifyInstalledLinuxTree(LinuxInstallRoot);
        LinuxPhase("fixed-parent",()=>PrivateKeyFileSecurity.ValidateLinuxTrustedExecutableDirectory("/opt","ADC installation parent"));
        if (!Directory.Exists(parent))
        {
            if (new FileInfo(parent).LinkTarget is not null) throw new InvalidDataException("Linked parent.");
            Directory.CreateDirectory(parent,PrivateDirectory);
            File.SetUnixFileMode(parent,PublicDirectory);
        }
        LinuxPhase("protected-parent",()=>{
            PrivateKeyFileSecurity.ValidateLinuxTrustedExecutableDirectory(parent,"ADC installation parent");
            if (File.GetUnixFileMode(parent)!=PublicDirectory) throw new InvalidDataException("Installation parent mode differs.");
        });
        var temporary=Path.Combine(parent,".adc-install-"+Guid.NewGuid().ToString("N"));
        bool owned=false;
        try
        {
            CreateDirectory(temporary);
            owned=true;
            int entries=0;
            long bytes=0;
            LinuxPhase("private-copy",()=>CopyTree(source,temporary,0,ref entries,ref bytes));
            LinuxPhase("signed-copy",()=>verify(temporary));
            // Copied files are still private, owned by root and free of
            // links. Only the fixed native entry points get execute bits.
            foreach (var file in Directory.EnumerateFiles(temporary,"*",SearchOption.AllDirectories))
                File.SetUnixFileMode(file,LinuxAppHost(temporary,file)?PublicDirectory:PublicFile);
            foreach (var dir in Directory.EnumerateDirectories(temporary,"*",SearchOption.AllDirectories))
                File.SetUnixFileMode(dir,PublicDirectory);
            File.SetUnixFileMode(temporary,PublicDirectory);
            LinuxPhase("runtime-protection",()=>VerifyInstalledLinuxTree(temporary));
            LinuxPhase("signed-runtime",()=>verify(temporary));
            foreach (var dir in Directory.EnumerateDirectories(temporary,"*",SearchOption.AllDirectories))
                PackageSelection.FlushDirectory(dir);
            PackageSelection.FlushDirectory(temporary);
            Directory.Move(temporary,destination);
            owned=false;
            PackageSelection.FlushDirectory(parent);
            LinuxPhase("published-protection",()=>VerifyInstalledLinuxTree(destination));
            LinuxPhase("published-signature",()=>verify(destination));
        }
        finally { if (owned) Directory.Delete(temporary,recursive:true); }
    }

    private static void LinuxPhase(string phase,Action operation)
    {
        try { operation(); }
        catch (Exception error) when (error is InvalidDataException or IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
        {
            Console.Error.WriteLine("ADC_LINUX_PUBLICATION_REFUSED phase="+phase+" type="+error.GetType().Name);
            throw;
        }
    }

    [System.Runtime.InteropServices.DllImport("libc", EntryPoint="geteuid")]
    private static extern uint GetEffectiveUid();

    private static void CopyTree(string source, string destination, int depth,
        ref int entries, ref long bytes, bool installedSource = false)
    {
        if (depth > 32) throw new InvalidDataException("Package directory nesting exceeds bound.");
        if (OperatingSystem.IsLinux())
            PrivateKeyFileSecurity.ValidateLinuxTrustedExecutableDirectory(source, "ADC source package");
        else if (OperatingSystem.IsWindows())
            CheckWindowsAcl(new DirectoryInfo(source), false, installedSource);
        foreach (var item in Directory.EnumerateFileSystemEntries(source))
        {
            if (++entries > MaxEntries) throw new InvalidDataException("Package entry bound exceeded.");
            var name = Path.GetFileName(item);
            if (name.Length is < 1 or > 120 || name is "." or ".." || name.EndsWith('.') ||
                name.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('.' or '-' or '_' or '+')))
                throw new InvalidDataException("Invalid package filename.");
            var target = Path.Combine(destination, name);
            var attributes = File.GetAttributes(item);
            if ((attributes & (FileAttributes.ReparsePoint | FileAttributes.Device)) != 0)
                throw new InvalidDataException("Linked or device package entry.");
            if ((attributes & FileAttributes.Directory) != 0)
            {
                CreateDirectory(target);
                CopyTree(item, target, depth + 1, ref entries, ref bytes, installedSource);
                continue;
            }
            if (OperatingSystem.IsWindows()) CheckWindowsAcl(new FileInfo(item), false, installedSource);
            // Installed package executables have an exact public execute
            // mode. Extracted packages keep the original private-file checks.
            using var input = installedSource && OperatingSystem.IsLinux()
                ? PrivateKeyFileSecurity.OpenRootOwnedLinuxPackageFile(item, depth == 1 &&
                    ((Path.GetFileName(source) == "gateway" && name == "GatewayCoreYarp") ||
                     (Path.GetFileName(source) == "l4" && name == "L4Proxy")))
                : PrivateKeyFileSecurity.OpenPrivateFileRead(item,
                    "ADC extracted package file", allowGroupOrOtherRead: true, requireSingleLink: true);
            var length = input.Length;
            if (length < 0 || length > 2L * 1024 * 1024 * 1024 || length > MaxBytes - bytes)
                throw new InvalidDataException("Package byte bound exceeded.");
            var options = new FileStreamOptions { Mode=FileMode.CreateNew, Access=FileAccess.Write, Share=FileShare.None };
            if (OperatingSystem.IsLinux())
            {
                var engine = depth == 1 && (name == "GatewayCoreYarp" || name == "L4Proxy");
                options.UnixCreateMode = PrivateFile | (engine ? UnixFileMode.UserExecute : 0);
            }
            using var output = new FileStream(target, options);
            var remaining = length;
            var buffer = new byte[65536];
            while (remaining != 0)
            {
                var count = input.Read(buffer, 0, (int)Math.Min(remaining, buffer.Length));
                if (count == 0) throw new EndOfStreamException("Package source shortened.");
                output.Write(buffer, 0, count);
                remaining -= count;
            }
            if (input.ReadByte() != -1) throw new InvalidDataException("Package source grew.");
            output.Flush(true);
            bytes += length;
        }
    }

    private static void CreateDirectory(string path)
    {
        if (Path.Exists(path) || new FileInfo(path).LinkTarget is not null)
            throw new InvalidDataException("Existing stage entry refused.");
        if (OperatingSystem.IsLinux()) Directory.CreateDirectory(path, PrivateDirectory);
        else Directory.CreateDirectory(path);
    }

    internal static void VerifyProtectedTree(string directory, bool installedWindows = false)
    {
        RequirePrivateDirectory(directory, false, installedWindows);
        var pending = new Stack<(string Path, int Depth)>();
        pending.Push((directory, 0));
        var count = 0;
        while (pending.Count != 0)
        {
            var (path, depth) = pending.Pop();
            if (depth > 32) throw new InvalidDataException("Package nesting exceeds bound.");
            RequirePrivateDirectory(path, false, installedWindows);
            foreach (var child in Directory.EnumerateFileSystemEntries(path))
            {
                if (++count > MaxEntries) throw new InvalidDataException("Package entry bound exceeded.");
                var attributes = File.GetAttributes(child);
                if ((attributes & (FileAttributes.ReparsePoint | FileAttributes.Device)) != 0)
                    throw new InvalidDataException("Linked or device package entry.");
                if ((attributes & FileAttributes.Directory) != 0) pending.Push((child, depth + 1));
                else
                {
                    if (OperatingSystem.IsWindows()) CheckWindowsAcl(new FileInfo(child), false, installedWindows);
                    using var verified = PrivateKeyFileSecurity.OpenPrivateFileRead(child,
                        "ADC protected candidate", requireSingleLink: true);
                }
            }
            PackageSelection.FlushDirectory(path);
        }
    }

    internal static void VerifyPrivateFile(string path)
    {
        if (OperatingSystem.IsWindows()) CheckWindowsAcl(new FileInfo(path), false);
        using var verified = PrivateKeyFileSecurity.OpenPrivateFileRead(path,
            "ADC package selection", requireSingleLink: true);
    }

    [SupportedOSPlatform("windows")]
    internal static void VerifyInstalledWindowsTree(string directory)
    {
        // The parent can otherwise rename/delete the complete package tree.
        CheckWindowsAcl(new DirectoryInfo(Path.GetDirectoryName(directory)!), false, true);
        VerifyProtectedTree(directory, installedWindows: true);
    }

    internal static void RequirePrivateDirectory(string path, bool requireProtectedDacl, bool installedWindows = false)
    {
        if (!Directory.Exists(path)) throw new InvalidDataException("Existing private workspace required.");
        if (OperatingSystem.IsLinux())
            PrivateKeyFileSecurity.ValidateLinuxPrivateStateDirectory(path, "ADC package workspace");
        else if (OperatingSystem.IsWindows())
        {
            for (var current = new DirectoryInfo(path); current is not null; current = current.Parent)
                if ((current.Attributes & FileAttributes.ReparsePoint) != 0)
                    throw new InvalidDataException("Linked staging ancestor.");
            CheckWindowsAcl(new DirectoryInfo(path), requireProtectedDacl, installedWindows);
        }
    }

    [SupportedOSPlatform("windows")]
    private static void CheckWindowsAcl(FileSystemInfo path, bool requireProtected, bool allowReadOnly = false)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var ownerSid = identity.User ?? throw new InvalidDataException("Unknown installer identity.");
        var trusted = new HashSet<string>(StringComparer.Ordinal)
            {ownerSid.Value, "S-1-5-18", "S-1-5-32-544"};
        FileSystemSecurity security = path switch
        {
            DirectoryInfo directory => directory.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access),
            FileInfo file => file.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access),
            _ => throw new InvalidDataException("Unknown staging entry.")
        };
        if (security.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner ||
            !trusted.Contains(owner.Value) || (requireProtected && !security.AreAccessRulesProtected))
            throw new InvalidDataException("Unprotected staging ownership or DACL.");
        var rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier));
        if (rules.Count == 0) throw new InvalidDataException("Missing staging DACL.");
        const FileSystemRights readOnly = FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize;
        foreach (FileSystemAccessRule rule in rules)
        {
            if (rule.AccessControlType != AccessControlType.Allow || trusted.Contains(rule.IdentityReference.Value)) continue;
            // Inherited creator-owner templates are not effective on this
            // object; descendants are separately checked against actual ACLs.
            if (allowReadOnly &&
                ((rule.PropagationFlags & PropagationFlags.InheritOnly) != 0 ||
                 (rule.FileSystemRights & ~readOnly) == 0)) continue;
            throw new InvalidDataException("Unexpected package write principal.");
        }
    }
}
