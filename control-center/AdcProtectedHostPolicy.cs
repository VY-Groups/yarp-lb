using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Nodes;
using GatewayCore.Gslb.Contracts;
using Snapshot=AdcDeploymentJournal.Snapshot;
using Phase=AdcDeploymentJournal.Phase;

/// <summary>Locally provisioned, exact-transaction approval. This is separate
/// from the signed deployment grant; an externally supplied grant cannot
/// select host paths, approved routes, minimum fence epoch or configuration bytes.</summary>
internal sealed class AdcHostApproval
{
    internal sealed record Document(int Schema,string Node,string Transaction,long Sequence,long MinimumFenceEpoch,
        string ApprovedRevision,Snapshot Before,Snapshot After,string[] RouteReferences);
    private readonly string path,pin;
    private readonly bool allowPersistence,allowEnrollment;
    internal string Digest=>pin.ToUpperInvariant();
    private static readonly JsonSerializerOptions Json=new(JsonSerializerDefaults.Web)
    {UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow};

    internal AdcHostApproval(string path,string sha256,bool allowPersistence=false,bool allowEnrollment=false)
    {
        if(!Path.IsPathFullyQualified(path)||!FleetRolloutJournal.IsDigest(sha256))
            throw new InvalidDataException("Protected approval path and independent digest required.");
        this.path=Path.GetFullPath(path);pin=sha256;this.allowPersistence=allowPersistence;this.allowEnrollment=allowEnrollment;
        if(allowEnrollment&&!allowPersistence)throw new InvalidDataException("Enrollment requires persistence policy.");
        _=Read();
    }

    internal static void PrivateDirectory(string directory)
    {
        if(!Path.IsPathFullyQualified(directory))throw new InvalidDataException("Absolute private state path required.");
        if(OperatingSystem.IsWindows())WindowsStateProtection.ValidateOfflineKeyRingDirectory(directory);
        else if(OperatingSystem.IsLinux())PrivateKeyFileSecurity.ValidateLinuxPrivateStateDirectory(directory,"ADC host policy");
        else throw new PlatformNotSupportedException();
    }

    private static bool ValidSnapshot(Snapshot? s,string revision)=>s is not null&&
        s.ApprovedRevision==revision&&FleetRolloutJournal.IsDigest(s.PlanSha256)&&
        FleetRolloutJournal.IsDigest(s.ManifestBytesSha256)&&FleetRolloutJournal.IsDigest(s.GatewayConfigSha256)&&
        FleetRolloutJournal.IsDigest(s.L4ConfigSha256) &&
        (s.GatewayListenerSettingsSha256 is null || FleetRolloutJournal.IsDigest(s.GatewayListenerSettingsSha256)) &&
        ((s.GatewayCredentialSha256 is null&&s.L4CredentialSha256 is null)||
         (s.HasPersistence&&FleetRolloutJournal.IsDigest(s.GatewayCredentialSha256!)&&
          FleetRolloutJournal.IsDigest(s.L4CredentialSha256!))) &&
        ((s.GatewayAuthoritySha256 is null&&s.L4AuthoritySha256 is null)||
         (s.HasPersistence&&s.GatewayListenerSettingsSha256 is not null&&
          FleetRolloutJournal.IsDigest(s.GatewayAuthoritySha256!)&&FleetRolloutJournal.IsDigest(s.L4AuthoritySha256!)));
    // The ordinary operator cannot opt into schema 4 accidentally.
    internal Document Read()
    {
        PrivateDirectory(Path.GetDirectoryName(path)!);
        var bytes=PrivateKeyFileSecurity.ReadPrivateFileBytes(path,"ADC deployment approval",32768,requireSingleLink:true);
        if(!CryptographicOperations.FixedTimeEquals(SHA256.HashData(bytes),Convert.FromHexString(pin)))
            throw new InvalidDataException("Local deployment approval differs from provisioned digest.");
        if(!StrictJsonPropertyNames.HasNoDuplicates(bytes))
            throw new InvalidDataException("Ambiguous host approval.");
        var row=JsonSerializer.Deserialize<Document>(bytes,Json);
        if(row is null||(allowEnrollment?row.Schema!=5:allowPersistence?row.Schema!=4:row.Schema is not (2 or 3))||row.Node is null||
            !System.Text.RegularExpressions.Regex.IsMatch(row.Node,@"\A[A-Za-z0-9_-]{1,64}\z")||
            !FleetRolloutJournal.IsTransaction(row.Transaction)||row.Sequence<=0||row.MinimumFenceEpoch<0||
            !FleetRolloutJournal.IsDigest(row.ApprovedRevision)||
            !ValidSnapshot(row.Before,row.ApprovedRevision)||!ValidSnapshot(row.After,row.ApprovedRevision)||
            (row.Schema==5?!AdcDeploymentJournal.IsEnrollment(row.Before,row.After):
                row.Schema!=AdcDeploymentJournal.SchemaFor(row.Before)||
                row.Schema!=AdcDeploymentJournal.SchemaFor(row.After)||
                !AdcDeploymentJournal.IsReversibleChange(row.Before,row.After))||
            row.RouteReferences is null||row.RouteReferences.Length>4096||
            row.RouteReferences.Any(x=>x is null||!System.Text.RegularExpressions.Regex.IsMatch(x,@"\A[A-Za-z0-9_-]{1,64}\z"))||
            row.RouteReferences.Distinct(StringComparer.Ordinal).Count()!=row.RouteReferences.Length)
            throw new InvalidDataException("Invalid locally approved deployment contract.");
        return row;
    }
    internal void RequireBundle(AdcDeploymentBundle bundle)
    {
        var a=Read();
        if(bundle.Identity!=a.Before&&bundle.Identity!=a.After)
            throw new InvalidOperationException("Bundle is not an independently approved exact snapshot.");
    }
    // Mandatory shared signed ADC validation, in addition to the host's
    // shipping YARP and listener-settings validation. The approval binds the
    // exact bytes; independently derive virtual references from those bytes.
    internal static JsonObject ValidateGatewaySnapshot(AdcDeploymentBundle bundle,
        IEnumerable<string> approvedReferences)
    {
        if(JsonNode.Parse(bundle.GatewayBytes()) is not JsonObject settings ||
            settings["ReverseProxy"] is not JsonObject proxy ||
            proxy["Routes"] is not JsonObject routes ||
            proxy["Clusters"] is not JsonObject clusters)
            throw new InvalidDataException("Gateway configuration requires ReverseProxy routes and clusters.");
        if(FleetAdcContract.Validate(proxy,new JsonObject()) is { } error)
            throw new InvalidDataException("Shipping signed Gateway ADC validator refused snapshot: "+error);
        if(JsonNode.Parse(bundle.L4Bytes()) is not JsonObject l4 ||
            FleetAdcContract.ValidateCrossEngine(proxy,l4) is not null)
            throw new InvalidDataException("Shipping signed cross-engine object validator refused snapshot.");
        var references=new HashSet<string>(StringComparer.Ordinal);
        foreach(var (_,value) in routes)
        {
            if(value is not JsonObject route ||
                route["ClusterId"] is not JsonValue clusterId ||
                !clusterId.TryGetValue<string>(out var id) || id is null || !clusters.ContainsKey(id))
                throw new InvalidDataException("Gateway route references a nonexistent cluster.");
            if(route["Metadata"] is not JsonObject metadata) continue;
            foreach(var (key,binding) in metadata)
            {
                if(!string.Equals(key,"ADC.VirtualServer.Id",StringComparison.OrdinalIgnoreCase)) continue;
                if(key!="ADC.VirtualServer.Id" || binding is not JsonValue literal ||
                    !literal.TryGetValue<string>(out var socket) || socket is null ||
                    !System.Text.RegularExpressions.Regex.IsMatch(socket,@"\A[A-Za-z0-9_-]{1,64}\z"))
                    throw new InvalidDataException("Invalid Gateway virtual service binding.");
                references.Add(socket);
            }
        }
        if(!references.SetEquals(approvedReferences))
            throw new InvalidDataException("Gateway virtual service references differ from local approval.");
        bundle.Plan.RequireTransitionFrom(null,references);
        return proxy;
    }
    internal void RequireGatewayTransition(AdcDeploymentBundle before,AdcDeploymentBundle after)
    {
        var a=Read();
        var oldProxy=ValidateGatewaySnapshot(before,a.RouteReferences);
        var newProxy=ValidateGatewaySnapshot(after,a.RouteReferences);
        if(FleetAdcContract.Validate(newProxy,oldProxy) is not null ||
            FleetAdcContract.Validate(oldProxy,newProxy) is not null)
            throw new InvalidDataException("Gateway ADC catalogs do not permit exact forward and reverse validation.");
    }
    internal void RequireOperation(string node,string transaction,long sequence)
    {
        var a=Read();
        if(a.Node!=node||a.Transaction!=transaction||a.Sequence!=sequence)
            throw new InvalidOperationException("Operation does not match local deployment approval.");
    }
}

/// <summary>Uses the existing persistent fleet transaction fence. Acquisition
/// and release belong to the external privileged fleet workflow. This policy
/// never silently acquires, transfers or releases a fence, even on failure.
/// A separate local lock excludes concurrent invocations for the same host.</summary>
internal sealed class AdcProtectedHostPolicy : IAdcDeploymentHostPolicy
{
    private readonly AdcHostApproval approval;
    private readonly AdcFenceLifecycle fence;
    private readonly string lockPath;
    private readonly Func<AdcDeploymentBundle,AdcProtocolReadiness> probes;
    private readonly AdcManagementReadiness management;
    private readonly Func<AdcDeploymentBundle,AdcNativeServiceControl.ProcessIdentity,bool>? persistenceProof;
    private readonly Action<AdcDeploymentBundle> validateGateway;
    private readonly bool allowPublicL4,recoveryOnly;
    private FileStream? held;
    private int thread;

    internal AdcProtectedHostPolicy(AdcHostApproval approval,FleetQuorum quorum,string privateLockDirectory,
        Func<AdcDeploymentBundle,AdcProtocolReadiness> probes,AdcManagementReadiness management,
        Action<AdcDeploymentBundle> validateGateway,bool allowPublicL4,bool recoveryOnly=false,
        Func<AdcDeploymentBundle,AdcNativeServiceControl.ProcessIdentity,bool>? persistenceProof=null)
    {
        this.approval=approval;this.probes=probes;this.persistenceProof=persistenceProof;
        this.management=management;this.validateGateway=validateGateway;this.allowPublicL4=allowPublicL4;this.recoveryOnly=recoveryOnly;
        AdcHostApproval.PrivateDirectory(privateLockDirectory);
        // Provision the lock file with the same private ACL and single-link
        // contract as the approval; never create it in a request path.
        fence=new AdcFenceLifecycle(privateLockDirectory,approval,new AdcRaftFence(quorum));
        lockPath=Path.Combine(privateLockDirectory,"adc-host.lock");
        using var verified=PrivateKeyFileSecurity.OpenPrivateFileRead(lockPath,"ADC host lock",requireSingleLink:true);
    }
    private sealed class Lease(AdcProtectedHostPolicy owner):IDisposable
    {
        public void Dispose()=>owner.Drop();
    }
    private void Drop()
    {
        var previous=Interlocked.Exchange(ref held,null);
        thread=0;
        previous?.Dispose();
    }
    private IDisposable AcquireLocal()
    {
        if(held is not null)throw new InvalidOperationException("Host deployment is already active.");
        AdcHostApproval.PrivateDirectory(Path.GetDirectoryName(lockPath)!);
        using(var verify=PrivateKeyFileSecurity.OpenPrivateFileRead(lockPath,"ADC host lock",requireSingleLink:true)){}
        var next=new FileStream(lockPath,FileMode.Open,FileAccess.ReadWrite,FileShare.None);
        if(Interlocked.CompareExchange(ref held,next,null) is not null)
        {next.Dispose();throw new InvalidOperationException("Host deployment is already active.");}
        thread=Environment.CurrentManagedThreadId;
        return new Lease(this);
    }
    public IDisposable AcquireAuthority()
    {
        var local=AcquireLocal();
        try { fence.Acquire(recoveryOnly); RequireAuthority(); return local; }
        catch { local.Dispose(); throw; }
    }
    public void RequireAuthority()
    {
        if(held is null||thread!=Environment.CurrentManagedThreadId)
            throw new InvalidOperationException("No exclusive local deployment authority.");
        fence.Assert();
    }
    internal void CompleteTerminal(AdcDeploymentJournal journal)
    {
        using var local=AcquireLocal();
        var state=journal.Read();
        if(state is not null && state.Phase is Phase.Committed or Phase.RolledBack)
            fence.Complete(state);
    }
    public string ReadApprovedRevision()
    {RequireAuthority();return approval.Read().ApprovedRevision;}
    public void ValidateShippingConfigurations(AdcDeploymentBundle bundle)
    {
        RequireAuthority();approval.RequireBundle(bundle);
        if(bundle.Identity.HasPersistence)
        {
            var gatewayAuthority=bundle.GatewayAuthorityBytes();
            var l4Authority=bundle.L4AuthorityBytes();
            try
            {
                if(gatewayAuthority is null||l4Authority is null)
                    throw new InvalidDataException("Paired managed persistence settings required.");
                if(bundle.Identity.GatewayCredentialSha256 is null)
                {
                    AdcManagedPersistenceAuthority.RequireSupportedSettings("gateway",gatewayAuthority);
                    AdcManagedPersistenceAuthority.RequireSupportedSettings("l4",l4Authority);
                }
                // Credential-bearing bundles are verified against both pinned
                // role settings in the bundle constructor and require the
                // dedicated split rotation file adapter.
            }
            finally
            {
                if(gatewayAuthority is not null)CryptographicOperations.ZeroMemory(gatewayAuthority);
                if(l4Authority is not null)CryptographicOperations.ZeroMemory(l4Authority);
            }
        }
        if(JsonNode.Parse(bundle.L4Bytes()) is not JsonObject l4||
            !EngineConfigContract.Validate("l4",l4,allowPublicL4))
            throw new InvalidDataException("Shipping signed L4 config validator refused bundle.");
        _=AdcHostApproval.ValidateGatewaySnapshot(bundle,approval.Read().RouteReferences);
        validateGateway(bundle);
        RequireAuthority();
    }
    public AdcProtocolReadiness ReadinessFor(AdcDeploymentBundle bundle)
    {RequireAuthority();approval.RequireBundle(bundle);return probes(bundle);}
    public bool VerifyManagement(AdcDeploymentBundle bundle)
    {
        RequireAuthority();approval.RequireBundle(bundle);
        using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(6));
        var ready=management.VerifyAsync(bundle,deadline.Token).GetAwaiter().GetResult();
        RequireAuthority();return ready;
    }
    public bool VerifyPersistence(AdcDeploymentBundle bundle,AdcNativeServiceControl.ProcessIdentity l4)
    {
        RequireAuthority();approval.RequireBundle(bundle);
        var ready=!bundle.Identity.HasPersistence||persistenceProof?.Invoke(bundle,l4)==true;
        RequireAuthority();return ready;
    }
}

/// <summary>Privileged registration entry point. Trusted installation code
/// supplies existing authenticated fleet quorum and locally pinned settings.
/// Not exposed as an HTTP API and does not mint approvals or operator sessions.</summary>
internal sealed class AdcProtectedDeployment
{
    private readonly AdcHostApproval approval;
    private readonly AdcNativeDeployment runtime;
    private readonly AdcProtectedHostPolicy policy;
    private readonly AdcDeploymentJournal journal;
    private readonly string node;
    private readonly IReadOnlyDictionary<string,string> keys;

    internal AdcProtectedDeployment(AdcHostApproval approval,AdcProtectedHostPolicy policy,
        string journalDirectory,string backupDirectory,string manifestPath,string gatewayPath,string l4Path,string listenerSettingsPath,
        string node,IReadOnlyDictionary<string,string> keys,AdcNativeServiceControl.Pin gatewayPin,
        AdcNativeServiceControl.Pin l4Pin,TimeSpan timeout,AdcProvisionedActiveStorage? provisioned=null,
        AdcPersistenceDeploymentFiles? persistence=null,bool enrollment=false)
    {
        this.approval=approval;this.node=node;this.policy=policy;
        journal=new AdcDeploymentJournal(journalDirectory);
        this.keys=new Dictionary<string,string>(keys,StringComparer.Ordinal);
        var approved=approval.Read();
        if(approved.Node!=node || approved.Schema!=(enrollment?5:persistence is null?3:4) ||
           (persistence is not null&&provisioned is null))
            throw new InvalidOperationException("Native deployment requires a matching node-bound approved snapshot.");
        runtime=new(journalDirectory,backupDirectory,manifestPath,gatewayPath,l4Path,listenerSettingsPath,node,keys,policy,gatewayPin,l4Pin,timeout,provisioned,persistence);
    }
    internal AdcDeploymentJournal.State Deploy(string transaction,AdcDeploymentBundle before,AdcDeploymentBundle after,
        FleetConfigSignature.SignedV2 grant)
    {
        approval.RequireOperation(node,transaction,grant.Sequence);
        var a=approval.Read();
        if(a.Before!=before.Identity||a.After!=after.Identity)
            throw new InvalidOperationException("Forward snapshots differ from local approval.");
        if(!AdcDeploymentAuthorization.Verify(keys,transaction,node,before,after,grant,
            DateTimeOffset.UtcNow.ToUnixTimeSeconds()))
            throw new InvalidOperationException("Invalid signed deployment grant before fence acquisition.");
        approval.RequireGatewayTransition(before,after);
        // Verify the signature again in the underlying coordinator. On failure,
        // complete only if its durable journal proves this exact transaction
        // reached a terminal state. Never release merely because an exception occurred.
        try { return runtime.Deploy(transaction,before,after,a.RouteReferences,grant); }
        finally { CompleteIfExactTerminal(); }
    }
    internal AdcDeploymentJournal.State Enroll(string transaction,AdcDeploymentBundle before,AdcDeploymentBundle after,
        FleetConfigSignature.SignedV2 grant,bool recovery)
    {
        approval.RequireOperation(node,transaction,grant.Sequence);
        var a=approval.Read();
        if(a.Schema!=5||before.Identity!=a.Before||after.Identity!=a.After||
            !AdcDeploymentJournal.IsEnrollment(a.Before,a.After))
            throw new InvalidDataException("Exact locally approved enrollment required.");
        var previous=journal.Read();
        if(previous is {Schema:5,Phase:Phase.Committed}&&previous.Transaction==transaction&&
            previous.Sequence==grant.Sequence&&previous.Before==a.Before&&previous.After==a.After)
        {
            if(!recovery)throw new InvalidOperationException("Enrollment already committed; use recovery.");
            CompleteIfExactTerminal();
            return previous;
        }
        if(!AdcDeploymentAuthorization.Verify(keys,transaction,node,before,after,grant,
            DateTimeOffset.UtcNow.ToUnixTimeSeconds()))
            throw new InvalidOperationException("Invalid enrollment signature before fence acquisition.");
        approval.RequireGatewayTransition(before,after);
        try{return runtime.Enroll(transaction,before,after,grant);}
        finally{CompleteIfExactTerminal();}
    }
    private void CompleteIfExactTerminal()
    {
        var a=approval.Read();
        var state=journal.Read();
        if(state is not null && state.Transaction==a.Transaction && state.Sequence==a.Sequence &&
            state.Before==a.Before && state.After==a.After &&
            state.Phase is Phase.Committed or Phase.RolledBack)
            policy.CompleteTerminal(journal);
    }
    internal AdcDeploymentJournal.State Recover(string transaction,long sequence,
        Func<(AdcDeploymentBundle Before,AdcDeploymentBundle After)>? undispatched=null)
    {
        approval.RequireOperation(node,transaction,sequence);
        var previous=journal.Read();
        if(previous is not null && previous.Transaction==transaction && previous.Sequence==sequence &&
            previous.Phase is Phase.Committed or Phase.RolledBack)
        {
            // A previous CAS release may have succeeded despite a lost reply.
            // Retry only the matching completion receipt, without reacquiring.
            CompleteIfExactTerminal();
            return previous;
        }
        // Load the pinned bundle files only if the exact journal was never
        // established. A partial application must recover from its archive.
        (AdcDeploymentBundle Before,AdcDeploymentBundle After) ApprovedBundles()
        {
            var (before,after)=(undispatched??throw new InvalidOperationException("Missing undispatched snapshots."))();
            var a=approval.Read();
            if(before.Identity!=a.Before||after.Identity!=a.After)
                throw new InvalidDataException("Undispatched snapshots differ from original approval.");
            approval.RequireGatewayTransition(before,after);
            return(before,after);
        }
        try { return runtime.Recover(transaction,sequence,undispatched is null?null:ApprovedBundles,approval.Read().RouteReferences); }
        finally { CompleteIfExactTerminal(); }
    }
}
