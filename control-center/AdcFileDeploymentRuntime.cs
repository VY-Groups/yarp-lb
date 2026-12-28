using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;
using GatewayCore.Gslb.Contracts;
using Observation = AdcDeploymentJournal.Observation;

/// <summary>Local fixed-file adapter. Caller provisions three separate existing
/// private regular files and a trusted host authority/service implementation.
/// No remotely supplied paths, shell commands or unverified service names.</summary>
internal interface IAdcHostLifecycle
{
    IDisposable AcquireAuthority();
    void RequireAuthority();
    void ValidateShippingConfigurations(AdcDeploymentBundle bundle);
    string ReadApprovedRevision();
    bool GatewayStopped();
    bool L4Stopped();
    void StopGateway();
    void StopL4();
    void StartL4();
    void StartGateway();
    // Must independently verify process ownership, actual socket binding and
    // application-level HTTP/HTTPS and TCP/UDP traffic on the observed plan.
    (bool GatewayReady,bool L4Ready) Probe(AdcDeploymentBundle observed);
}

internal sealed class AdcFileDeploymentRuntime : IAdcDeploymentRuntime
{
    private readonly IAdcHostLifecycle host;
    private readonly string plan, gateway, l4;
    private readonly string? gatewayListenerSettings;
    private readonly AdcProvisionedActiveStorage? provisioned;
    private readonly AdcPersistenceDeploymentFiles? persistence;
    internal AdcFileDeploymentRuntime(IAdcHostLifecycle host,string plan,string gateway,string l4,string? gatewayListenerSettings=null,
        AdcProvisionedActiveStorage? provisioned=null,AdcPersistenceDeploymentFiles? persistence=null)
    {
        this.host=host;this.provisioned=provisioned;this.persistence=persistence;
        this.plan=Full(plan); this.gateway=Full(gateway); this.l4=Full(l4);
        var comparer=OperatingSystem.IsWindows()?StringComparer.OrdinalIgnoreCase:StringComparer.Ordinal;
        this.gatewayListenerSettings=gatewayListenerSettings is null?null:Full(gatewayListenerSettings);
        var paths=new[]{this.plan,this.gateway,this.l4}.Concat(this.gatewayListenerSettings is null?Array.Empty<string>():new[]{this.gatewayListenerSettings}).ToArray();
        var allPaths=paths.Concat(persistence?.Paths??Array.Empty<string>()).ToArray();
        if (allPaths.Distinct(comparer).Count()!=allPaths.Length)
            throw new InvalidDataException("Deployment files must be distinct.");
        foreach(var path in paths) Check(path);
        persistence?.Check();
    }
    private static string Full(string path) => Path.IsPathFullyQualified(path)
        ? Path.GetFullPath(path) : throw new InvalidDataException("Deployment paths must be absolute.");
    private void Check(string path)
    {
        if(provisioned is not null){provisioned.Check(path);return;}
        var parent=Path.GetDirectoryName(path) ?? throw new InvalidDataException("Missing deployment parent.");
        if (OperatingSystem.IsWindows()) WindowsStateProtection.ValidateOfflineKeyRingDirectory(parent);
        else if (OperatingSystem.IsLinux()) PrivateKeyFileSecurity.ValidateLinuxPrivateStateDirectory(parent,"ADC active config");
        else throw new PlatformNotSupportedException("ADC file runtime requires Windows or Linux.");
        using var checkedFile=PrivateKeyFileSecurity.OpenPrivateFileRead(path,"ADC active config",requireSingleLink:true);
    }

    private byte[] Read(string path,int max)
    {
        if(provisioned is not null)return provisioned.Read(path,max);
        Check(path);
        return PrivateKeyFileSecurity.ReadPrivateFileBytes(path,"ADC active config",max,requireSingleLink:true);
    }

    private void Replace(string path,byte[] bytes)
    {
        Check(path);
        if(provisioned is not null)
        {
            // Preserve the commissioned inode and exact ACL/ownership rather
            // than replacing it with a controller-created temporary file.
            // Both engines are stopped and the durable archive covers partial writes.
            using(var stream=new FileStream(path,FileMode.Open,FileAccess.Write,FileShare.None))
            {
                stream.Position=0;stream.Write(bytes);stream.SetLength(bytes.Length);stream.Flush(true);
            }
            Check(path);
        }
        else if (OperatingSystem.IsWindows())
        {
            var sections=AccessControlSections.Access|AccessControlSections.Owner|AccessControlSections.Group;
            var acl=new FileInfo(path).GetAccessControl(sections);
            var expected=acl.GetSecurityDescriptorSddlForm(sections);
            var tmp=Path.Combine(Path.GetDirectoryName(path)!,".adc-active-"+Guid.NewGuid().ToString("N"));
            try
            {
                using(var stream=new FileStream(tmp,FileMode.CreateNew,FileAccess.Write,FileShare.None))
                {
                    stream.Write(bytes);
                    stream.Flush(flushToDisk:true);
                }
                // ReplaceFile retains destination metadata; do not suppress
                // metadata/ACL errors. The journal covers cross-file partials.
                File.Replace(tmp,path,null,ignoreMetadataErrors:false);
                if (new FileInfo(path).GetAccessControl(sections).GetSecurityDescriptorSddlForm(sections)!=expected)
                    throw new InvalidDataException("Active Windows file security descriptor changed.");
            }
            finally { if(File.Exists(tmp)) File.Delete(tmp); }
        }
        else
        {
            // Keep the existing inode: owner/group, POSIX mode and extended
            // ACLs are not recreated with the coordinator's identity. Both
            // services are stopped and the trusted parent is private. This
            // write is not atomic; persisted intent and backup cover crashes.
            var mode=File.GetUnixFileMode(path);
            using(var stream=new FileStream(path,FileMode.Open,FileAccess.Write,FileShare.None))
            {
                stream.Position=0;
                stream.Write(bytes);
                stream.SetLength(bytes.Length);
                stream.Flush(flushToDisk:true);
            }
            if(File.GetUnixFileMode(path)!=mode)
                throw new InvalidDataException("Active Linux file mode changed.");
        }
        if(!Read(path,262144).AsSpan().SequenceEqual(bytes))
            throw new InvalidDataException("Active file readback differs.");
    }

    private void RequireSettings(AdcDeploymentBundle bundle)
    {
        if((bundle.Identity.GatewayCredentialSha256 is not null)!=(persistence?.IncludesCredentials??false) ||
           (bundle.Identity.L4CredentialSha256 is not null)!=(persistence?.IncludesCredentials??false))
            throw new InvalidDataException("Credential inventory must match the commissioned deployment adapter.");
        if((persistence is not null)!=bundle.Identity.HasPersistence)
            throw new InvalidDataException("Persistence rotation requires an exact paired authority snapshot.");
        if((gatewayListenerSettings is null)!=(bundle.Identity.GatewayListenerSettingsSha256 is null))
            throw new InvalidDataException("Gateway listener settings must be included in the exact deployment snapshot.");
    }
    private AdcDeploymentBundle ReadActual()
    {
        byte[]? gwAuthority=null,l4Authority=null,gwCredential=null,l4Credential=null;
        if(persistence is not null)(gwAuthority,l4Authority)=persistence.Read();
        if(persistence?.IncludesCredentials==true)(gwCredential,l4Credential)=persistence.ReadCredentials();
        try
        {
            return new(Read(plan,65536),Read(gateway,262144),Read(l4,262144),
                host.ReadApprovedRevision(),gatewayListenerSettings is null?null:Read(gatewayListenerSettings,65536),
                gwAuthority,l4Authority,gwCredential,l4Credential);
        }
        finally
        {
            if(gwCredential is not null)CryptographicOperations.ZeroMemory(gwCredential);
            if(l4Credential is not null)CryptographicOperations.ZeroMemory(l4Credential);
            if(gwAuthority is not null)CryptographicOperations.ZeroMemory(gwAuthority);
            if(l4Authority is not null)CryptographicOperations.ZeroMemory(l4Authority);
        }
    }

    public IDisposable AcquireAuthority()=>host.AcquireAuthority();
    public void Validate(AdcDeploymentBundle bundle)
    {
        host.RequireAuthority();
        RequireSettings(bundle);
        host.ValidateShippingConfigurations(bundle);
    }
    public Observation Observe()
    {
        host.RequireAuthority();
        var actual=ReadActual();
        var ready=host.Probe(actual);
        host.RequireAuthority();
        // Probes cannot authorize a later or mixed filesystem snapshot.
        var again=ReadActual();
        if(actual.Identity!=again.Identity) throw new InvalidDataException("Observed configuration changed during probes.");
        return new(actual.Identity,ready.GatewayReady,ready.L4Ready);
    }

    private void RequireStopped()
    {
        host.RequireAuthority();
        if(!host.GatewayStopped() || !host.L4Stopped())
            throw new InvalidOperationException("Both owned services must be stopped before configuration changes.");
    }

    public void ReplaceAndRestart(AdcDeploymentBundle bundle)
    {
        host.RequireAuthority();
        RequireSettings(bundle);
        host.ValidateShippingConfigurations(bundle);
        if(host.ReadApprovedRevision()!=bundle.Identity.ApprovedRevision)
            throw new InvalidOperationException("Approved revision changed before restart.");
        // Gateway admission stops first; L4 stops second. Start L4 first,
        // then gateway. Never publish the candidate until both are stopped.
        host.StopGateway();
        host.RequireAuthority();
        host.StopL4();
        RequireStopped(); Replace(plan,bundle.PlanBytes());
        RequireStopped(); Replace(gateway,bundle.GatewayBytes());
        RequireStopped(); Replace(l4,bundle.L4Bytes());
        if(gatewayListenerSettings is not null)
        {
            RequireStopped(); Replace(gatewayListenerSettings,bundle.GatewayListenerSettingsBytes()!);
        }
        if(persistence is not null)
            persistence.Replace(bundle,RequireStopped);
        RequireStopped();
        if(host.ReadApprovedRevision()!=bundle.Identity.ApprovedRevision)
            throw new InvalidOperationException("Approved revision changed during replacement.");
        host.StartL4();
        host.RequireAuthority();
        host.StartGateway();
        host.RequireAuthority();
        // Coordinator independently calls Observe and only then commits.
    }
}


/// <summary>Existing protected role authority and pin files only. Both
/// services must be stopped and every mutation must retain the deployment
/// lease. The coordinator's durable archive covers interrupted in-place
/// writes. Never use this adapter for first import or live rotation.</summary>
internal sealed class AdcPersistenceDeploymentFiles
{
    private readonly string[] paths;
    internal bool IncludesCredentials=>paths.Length==6;
    private readonly Func<int,FileStream> open;
    internal IReadOnlyList<string> Paths=>Array.AsReadOnly(paths);
    private AdcPersistenceDeploymentFiles(string[] paths,Func<int,FileStream> open)
    {
        this.paths=paths;this.open=open;
    }
    private static string[] CommissionedPaths()=>new[]{"gateway","l4"}.SelectMany(role=>new[]{
        Path.Combine(AdcManagedPersistenceAuthority.DirectoryFor(role),AdcManagedPersistenceAuthority.SettingsName),
        Path.Combine(AdcManagedPersistenceAuthority.DirectoryFor(role),AdcManagedPersistenceAuthority.PinName)}).ToArray();
    internal static bool HasCommissionedInputs()
    {
        var comparer=OperatingSystem.IsWindows()?StringComparer.OrdinalIgnoreCase:StringComparer.Ordinal;
        var present=false;
        foreach(var group in CommissionedPaths().GroupBy(path=>Path.GetDirectoryName(path)!,comparer))
        {
            AdcManagedPersistenceAuthority.RequireNoUnjournaledCredential(group.Key);
            present |= Directory.EnumerateFileSystemEntries(group.Key).Intersect(group,comparer).Any();
        }
        return present;
    }
    internal static AdcPersistenceDeploymentFiles Commissioned(bool includeCredentials=false)
    {
        var paths=CommissionedPaths();
        if(includeCredentials)
            paths=paths.Concat(new[]{"gateway","l4"}.Select(role=>Path.Combine(
                AdcManagedPersistenceAuthority.DirectoryFor(role),AdcManagedPersistenceAuthority.RedisCredentialName))).ToArray();
        FileStream Open(int i)
        {
            var role=i is 0 or 1 or 4?"gateway":"l4";
            if(OperatingSystem.IsWindows())return AdcManagedPersistenceAuthority.OpenWindowsCommissioned(role,paths[i],credential:includeCredentials);
            if(!OperatingSystem.IsLinux())throw new PlatformNotSupportedException();
            if(!includeCredentials) AdcManagedPersistenceAuthority.RequireNoUnjournaledCredential(AdcManagedPersistenceAuthority.DirectoryFor(role));
            var account=role=="gateway"?"gateway-gateway":"gateway-l4";
            var group=uint.Parse(AdcNativeServiceControl.Run("/usr/bin/id",["-g","--",account],
                TimeSpan.FromSeconds(5)).Trim(),System.Globalization.CultureInfo.InvariantCulture);
            return PrivateKeyFileSecurity.OpenLinuxControllerConfiguration(paths[i],group);
        }
        return new(paths,Open);
    }
    // No caller-selectable shipping paths. The in-process acceptance fixture
    // uses temporary private files to inject exact partial-write failures.
    internal static AdcPersistenceDeploymentFiles PrivateFixture(string directory,bool includeCredentials=false)
    {
        var paths=new[]{"gw-authority.json","gw-authority.sha256","l4-authority.json","l4-authority.sha256"}
            .Select(n=>Path.Combine(directory,n)).ToArray();
        if(includeCredentials)paths=paths.Concat(new[]{"gw-credential","l4-credential"}
            .Select(n=>Path.Combine(directory,n))).ToArray();
        FileStream Open(int i)
        {
            if(OperatingSystem.IsWindows())WindowsStateProtection.ValidateOfflineKeyRingDirectory(directory);
            else if(OperatingSystem.IsLinux())PrivateKeyFileSecurity.ValidateLinuxPrivateStateDirectory(directory,"authority fixture");
            else throw new PlatformNotSupportedException();
            return PrivateKeyFileSecurity.OpenPrivateFileRead(paths[i],"authority fixture",requireSingleLink:true);
        }
        return new(paths,Open);
    }
    internal void Check()
    {
        for(int i=0;i<paths.Length;i++)using(open(i)){}
    }
    private byte[] ReadFile(int i,int maximum)
    {
        using var stream=open(i);
        if(stream.Length<1||stream.Length>maximum)throw new InvalidDataException("Authority file size refused.");
        var bytes=new byte[checked((int)stream.Length)];
        try
        {
            stream.ReadExactly(bytes);
            if(stream.ReadByte()!=-1)throw new InvalidDataException("Authority file changed.");
            return bytes;
        }
        catch{CryptographicOperations.ZeroMemory(bytes);throw;}
    }
    private byte[] ReadRole(int index)
    {
        var data=ReadFile(index,16384);
        try
        {
            var pin=ReadFile(index+1,64);
            try
            {
                if(pin.Length!=64||!CryptographicOperations.FixedTimeEquals(
                    Encoding.ASCII.GetBytes(Convert.ToHexString(SHA256.HashData(data))),pin))
                    throw new InvalidDataException("Observed authority pin differs.");
            }
            finally{CryptographicOperations.ZeroMemory(pin);}
            return data;
        }
        catch{CryptographicOperations.ZeroMemory(data);throw;}
    }
    internal (byte[] Gateway,byte[] L4) Read()
    {
        var gateway=ReadRole(0);
        try{return(gateway,ReadRole(2));}
        catch{CryptographicOperations.ZeroMemory(gateway);throw;}
    }
    internal (byte[] Gateway,byte[] L4) ReadCredentials()
    {
        if(!IncludesCredentials)throw new InvalidDataException("Credential inventory unavailable.");
        var gateway=ReadFile(4,AdcRedisCredentialVerifier.CredentialBytes);
        try{return(gateway,ReadFile(5,AdcRedisCredentialVerifier.CredentialBytes));}
        catch{CryptographicOperations.ZeroMemory(gateway);throw;}
    }
    internal void Replace(AdcDeploymentBundle bundle,Action requireStopped)
    {
        var gateway=bundle.GatewayAuthorityBytes();
        var l4=bundle.L4AuthorityBytes();
        try
        {
            if(gateway is null||l4 is null)throw new InvalidDataException("Paired authority bytes required.");
            void ReplaceFile(int i,byte[] bytes)
            {
                requireStopped();
                using(open(i)){}
                using(var output=new FileStream(paths[i],FileMode.Open,FileAccess.Write,FileShare.None))
                {
                    output.Position=0;output.Write(bytes);output.SetLength(bytes.Length);output.Flush(true);
                }
                var observed=ReadFile(i,16384);
                try
                {
                    if(!CryptographicOperations.FixedTimeEquals(bytes,observed))
                        throw new InvalidDataException("Authority replacement readback differs.");
                }
                finally{CryptographicOperations.ZeroMemory(observed);}
            }
            if(IncludesCredentials)
            {
                var gc=bundle.GatewayCredentialBytes();
                var lc=bundle.L4CredentialBytes();
                try
                {
                    if(gc is null||lc is null)throw new InvalidDataException("Paired credentials required.");
                    ReplaceFile(4,gc);ReplaceFile(5,lc);
                }
                finally
                {
                    if(gc is not null)CryptographicOperations.ZeroMemory(gc);
                    if(lc is not null)CryptographicOperations.ZeroMemory(lc);
                }
            }
            ReplaceFile(0,gateway);ReplaceFile(1,Encoding.ASCII.GetBytes(bundle.Identity.GatewayAuthoritySha256!));
            ReplaceFile(2,l4);ReplaceFile(3,Encoding.ASCII.GetBytes(bundle.Identity.L4AuthoritySha256!));
            requireStopped();
            var observed=Read();
            try
            {
                if(!CryptographicOperations.FixedTimeEquals(gateway,observed.Gateway)||
                   !CryptographicOperations.FixedTimeEquals(l4,observed.L4))
                    throw new InvalidDataException("Paired authority readback differs.");
            }
            finally{CryptographicOperations.ZeroMemory(observed.Gateway);CryptographicOperations.ZeroMemory(observed.L4);}
        }
        finally
        {
            if(gateway is not null)CryptographicOperations.ZeroMemory(gateway);
            if(l4 is not null)CryptographicOperations.ZeroMemory(l4);
        }
    }
}
