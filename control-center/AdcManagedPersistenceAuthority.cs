using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using GatewayCore.Gslb.Contracts;

// Managed native roles consume only the controller-owned, role-readable
// authority and pin. Neither file is an editable routing object or shared
// fleet credential. An absent pair is opt-out; an incomplete pair is refusal.
internal static class AdcManagedPersistenceAuthority
{
    internal const string SettingsName = "persistence.json";
    internal const string PinName = "persistence.sha256";
    internal const string RedisCredentialName = SettingsName + ".redis-credential";

    // Managed snapshots currently inventory exactly the settings and pin.
    // An unjournaled credential (even a dangling link) is not opt-out and
    // must never be silently ignored or deleted during a signed operation.
    internal static void RequireNoUnjournaledCredential(string directory)
    {
        var comparison=OperatingSystem.IsWindows()?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal;
        if(Directory.EnumerateFileSystemEntries(directory).Any(path=>
            string.Equals(Path.GetFileName(path),RedisCredentialName,comparison)))
            throw new InvalidDataException("Unjournaled managed Redis credential refused.");
    }

    // The currently signed managed lifecycle inventories only the role JSON
    // and pin. Reject a split-credential declaration before any import or
    // signed deployment can publish settings that the engine cannot load.
    // Preserve exact L4 null fields: the existing runtime treats them as
    // absent. Non-null or differently-cased split fields remain unsupported.
    internal static void RequireSupportedSettings(string role, byte[] bytes)
    {
        try
        {
            using var document = JsonDocument.Parse(bytes);
            if (document.RootElement.ValueKind != JsonValueKind.Object ||
                !StrictJsonPropertyNames.HasNoDuplicates(bytes))
                throw new InvalidDataException("Invalid managed persistence settings object.");
            foreach (var property in document.RootElement.EnumerateObject())
            {
                var exactName = property.Name is "redisCredentialSaltBase64" or "redisCredentialVerifierBase64";
                if (!exactName &&
                    !string.Equals(property.Name,"redisCredentialSaltBase64",StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(property.Name,"redisCredentialVerifierBase64",StringComparison.OrdinalIgnoreCase))
                    continue;
                if (role != "l4" || !exactName || property.Value.ValueKind != JsonValueKind.Null)
                    throw new InvalidDataException("Managed split Redis credential requires a signed lifecycle.");
            }
        }
        catch (JsonException)
        {
            // Do not propagate parser diagnostics from protected role data.
            throw new InvalidDataException("Invalid managed persistence settings object.");
        }
    }

    private static string Root => OperatingSystem.IsWindows()
        ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"GatewayCoreADC")
        : "/var/lib/gatewaycore-adc";

    internal static string DirectoryFor(string role) => Path.Combine(Root,role switch
    {
        "gateway" => OperatingSystem.IsWindows()?"gateway":"gateway-gateway",
        "l4" => OperatingSystem.IsWindows()?"l4":"gateway-l4",
        _ => throw new InvalidDataException("Unknown managed persistence role.")
    },"config");

    private static readonly string[] Admins = ["S-1-5-18","S-1-5-32-544"];

    [SupportedOSPlatform("windows")]
    private static string RoleSid(string role) => new NTAccount("NT SERVICE",role switch
    {
        "gateway" => "GatewayCoreYarp",
        "l4" => "GatewayCoreL4",
        _ => throw new InvalidDataException("Unknown managed persistence role.")
    }).Translate(typeof(SecurityIdentifier)).Value;

    [SupportedOSPlatform("windows")]
    private static void CheckWindowsAcl(FileSystemSecurity acl,string[] readers,bool protect)
    {
        if ((protect && !acl.AreAccessRulesProtected) ||
            acl.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner ||
            !Admins.Contains(owner.Value))
            throw new InvalidDataException("Administrator-owned protected persistence ACL required.");
        var observed = new HashSet<string>(StringComparer.Ordinal);
        foreach (FileSystemAccessRule rule in acl.GetAccessRules(true,true,typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType != AccessControlType.Allow)
                throw new InvalidDataException("Unexpected persistence deny rule.");
            var sid = rule.IdentityReference.Value;
            if (Admins.Contains(sid)) continue;
            if (!readers.Contains(sid) ||
                (rule.FileSystemRights & ~(FileSystemRights.ReadAndExecute|FileSystemRights.Synchronize)) != 0 ||
                (rule.FileSystemRights & FileSystemRights.ReadData) == 0 ||
                (rule.PropagationFlags & PropagationFlags.InheritOnly) != 0)
                throw new InvalidDataException("Unexpected or writable persistence reader.");
            observed.Add(sid);
        }
        if (!observed.SetEquals(readers))
            throw new InvalidDataException("Missing persistence role reader.");
    }

    [SupportedOSPlatform("windows")]
    private static void CheckWindowsDirectories(string role)
    {
        var directory = DirectoryFor(role);
        for (string? parent=directory;parent is not null;parent=Path.GetDirectoryName(parent))
            if ((File.GetAttributes(parent)&FileAttributes.ReparsePoint)!=0)
                throw new InvalidDataException("Linked persistence directory.");
        CheckWindowsAcl(new DirectoryInfo(Root).GetAccessControl(AccessControlSections.Access|AccessControlSections.Owner),
            [RoleSid("gateway"),RoleSid("l4")],true);
        foreach(var parent in new[]{Path.GetDirectoryName(directory)!,directory})
            CheckWindowsAcl(new DirectoryInfo(parent).GetAccessControl(AccessControlSections.Access|AccessControlSections.Owner),
                [RoleSid(role)],true);
    }

    // The importer may read back the exact file as administrator; the
    // traffic-engine Resolve entry point separately verifies the current SID.
    [SupportedOSPlatform("windows")]
    internal static FileStream OpenWindowsCommissioned(string role,string path,bool pending=false,bool credential=false)
    {
        var directory = DirectoryFor(role);
        if (!new[]{SettingsName,PinName}.Concat(credential?new[]{RedisCredentialName}:Array.Empty<string>()).Any(n=>string.Equals(Path.Combine(directory,n+(pending?".pair-pending":"")),path,StringComparison.OrdinalIgnoreCase)))
            throw new InvalidDataException("Unexpected fixed persistence file.");
        CheckWindowsDirectories(role);
        if(!credential) RequireNoUnjournaledCredential(directory);
        var stream = PrivateKeyFileSecurity.OpenPrivateFileRead(path,"ADC role persistence authority",requireSingleLink:true);
        try
        {
            CheckWindowsAcl(stream.GetAccessControl(),
                [RoleSid(role)],false);
            return stream;
        }
        catch { stream.Dispose(); throw; }
    }

    internal static (string? Path,string? Pin) Resolve(string role,string? path,string? pin,bool allowCredential=false)
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        if (path is not null || pin is not null)
            throw new InvalidDataException("Managed persistence requires controller-owned fixed inputs.");
        var directory = DirectoryFor(role);
        if (OperatingSystem.IsWindows())
        {
            using var identity = WindowsIdentity.GetCurrent();
            if(identity.User?.Value != RoleSid(role))
                throw new InvalidDataException("Unexpected managed persistence identity.");
            CheckWindowsDirectories(role);
        }
        else
        {
            // Even opt-out must be read from the expected protected role path.
            // An absent pair in an arbitrary or linked directory is not opt-out.
            var account = role == "gateway" ? "gateway-gateway" : "gateway-l4";
            var roleId = new System.Diagnostics.ProcessStartInfo("/usr/bin/id")
            {
                UseShellExecute=false, RedirectStandardOutput=true, RedirectStandardError=true
            };
            roleId.ArgumentList.Add("-u"); roleId.ArgumentList.Add("--"); roleId.ArgumentList.Add(account);
            using (var process = System.Diagnostics.Process.Start(roleId) ?? throw new InvalidDataException())
            {
                var output = process.StandardOutput.ReadToEndAsync();
                var errors = process.StandardError.ReadToEndAsync();
                if (!process.WaitForExit(5000))
                {
                    process.Kill(entireProcessTree:true);
                    throw new InvalidDataException("Managed persistence identity lookup timed out.");
                }
                if (process.ExitCode != 0 || !output.Wait(1000) || !errors.Wait(1000) ||
                    !uint.TryParse(output.Result.Trim(),out var uid) || uid == 0 || uid != EffectiveUser())
                    throw new InvalidDataException("Unexpected managed persistence identity.");
            }
            for(string? parent=directory;parent is not null;parent=Path.GetDirectoryName(parent))
                if((File.GetAttributes(parent)&FileAttributes.ReparsePoint)!=0)
                    throw new InvalidDataException("Linked managed persistence directory.");
        }
        // Enumeration observes dangling symlinks as present and does not
        // interpret an unreadable directory as an unconfigured authority.
        var names = Directory.EnumerateFileSystemEntries(directory)
            .Select(Path.GetFileName).ToHashSet(OperatingSystem.IsWindows()?StringComparer.OrdinalIgnoreCase:StringComparer.Ordinal);
        if(!allowCredential && names.Contains(RedisCredentialName))
            throw new InvalidDataException("Unjournaled managed Redis credential refused.");
        var hasSettings = names.Contains(SettingsName);
        var hasPin = names.Contains(PinName);
        if (!hasSettings && !hasPin)
        {
            RequireNoUnjournaledCredential(directory);
            return (null,null);
        }
        if (!hasSettings || !hasPin)
            throw new InvalidDataException("Incomplete managed persistence authority.");
        var bytes = Read(role,Path.Combine(directory,PinName),64,allowCredential:allowCredential);
        try
        {
            var digest = Encoding.ASCII.GetString(bytes);
            if (digest.Length != 64 || !digest.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'F'))
                throw new InvalidDataException("Invalid managed persistence pin.");
            return (Path.Combine(directory,SettingsName),digest);
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    internal static byte[] Read(string role,string path,int max,bool allowCredential=false)
    {
        // Resolve already proved the dedicated role identity. Linux uses
        // descriptor-based group checks; Windows uses the fixed role DACL.
        if(OperatingSystem.IsLinux()&&!allowCredential)RequireNoUnjournaledCredential(DirectoryFor(role));
        using var stream = OperatingSystem.IsWindows() ? OpenWindowsCommissioned(role,path,credential:allowCredential)
            : PrivateKeyFileSecurity.OpenLinuxManagedConfiguration(path,EffectiveGroup());
        if (stream.Length < 1 || stream.Length > max)
            throw new InvalidDataException("Managed persistence input size refused.");
        var bytes = new byte[checked((int)stream.Length)];
        try
        {
            stream.ReadExactly(bytes);
            if (stream.ReadByte() != -1)
                throw new InvalidDataException("Managed persistence input changed.");
            return bytes;
        }
        catch { CryptographicOperations.ZeroMemory(bytes); throw; }
    }

    // Fixed role path only. Resolve must first establish the dedicated
    // service identity. The caller verifies against the pinned settings.
    internal static byte[] ReadCredential(string role)
    {
        var path=Path.Combine(DirectoryFor(role),RedisCredentialName);
        using var stream=OperatingSystem.IsWindows()
            ?OpenWindowsCommissioned(role,path,credential:true)
            :PrivateKeyFileSecurity.OpenLinuxManagedConfiguration(path,EffectiveGroup());
        if(stream.Length!=AdcRedisCredentialVerifier.CredentialBytes)
            throw new InvalidDataException("Invalid managed credential size.");
        var bytes=new byte[AdcRedisCredentialVerifier.CredentialBytes];
        try
        {
            stream.ReadExactly(bytes);
            if(stream.ReadByte()!=-1)throw new InvalidDataException("Managed credential changed.");
            return bytes;
        }
        catch { CryptographicOperations.ZeroMemory(bytes); throw; }
    }

    [DllImport("libc",EntryPoint="geteuid")]
    private static extern uint EffectiveUser();

    [DllImport("libc",EntryPoint="getegid")]
    private static extern uint EffectiveGroup();
}
