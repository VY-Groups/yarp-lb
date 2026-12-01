using System.Security.AccessControl;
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
    internal AdcFileDeploymentRuntime(IAdcHostLifecycle host,string plan,string gateway,string l4,string? gatewayListenerSettings=null,
        AdcProvisionedActiveStorage? provisioned=null)
    {
        this.host=host;this.provisioned=provisioned;
        this.plan=Full(plan); this.gateway=Full(gateway); this.l4=Full(l4);
        var comparer=OperatingSystem.IsWindows()?StringComparer.OrdinalIgnoreCase:StringComparer.Ordinal;
        this.gatewayListenerSettings=gatewayListenerSettings is null?null:Full(gatewayListenerSettings);
        var paths=new[]{this.plan,this.gateway,this.l4}.Concat(this.gatewayListenerSettings is null?Array.Empty<string>():new[]{this.gatewayListenerSettings}).ToArray();
        if (paths.Distinct(comparer).Count()!=paths.Length)
            throw new InvalidDataException("Deployment files must be distinct.");
        foreach(var path in paths) Check(path);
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
        if((gatewayListenerSettings is null)!=(bundle.Identity.GatewayListenerSettingsSha256 is null))
            throw new InvalidDataException("Gateway listener settings must be included in the exact deployment snapshot.");
    }
    private AdcDeploymentBundle ReadActual()=>new(Read(plan,65536),Read(gateway,262144),Read(l4,262144),
        host.ReadApprovedRevision(),gatewayListenerSettings is null?null:Read(gatewayListenerSettings,65536));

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
