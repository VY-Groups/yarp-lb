using System.Text.Json;
using System.Text.Json.Serialization;
using System.Diagnostics;
using GatewayCore.Gslb.Contracts;

// Fresh installation only: the rollback baseline is two stopped services,
// not a previously live configuration. Never edit service definitions,
// activation keys, boot policies or active files in this transaction.
// Static labels only; monotonic elapsed milliseconds per stage. Never log
// approval bytes, credentials, URLs, account names or exception messages.
internal static class AdcInitialTiming
{
    private static readonly Stopwatch Clock=Stopwatch.StartNew();
    private static string? previous;
    private static long last;
    internal static void Mark(string stage)
    {
        long now=Clock.ElapsedMilliseconds;
        if(previous is not null)
            Console.Error.WriteLine($"ADC_INITIAL_TIMING {previous} {now-last}");
        previous=stage;last=now;
        Console.Error.WriteLine("ADC_INITIAL_STAGE "+stage);
    }
}
internal sealed class AdcInitialActivation
{
    private sealed record Receipt(int Schema,string Transaction,string ApprovalPin,string PolicyPin,
        string Scope,long Epoch,string? Outcome,bool Released);
    private static readonly JsonSerializerOptions Json=new(JsonSerializerDefaults.Web)
    {UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow};
    private readonly string directory,policyPin,scope;
    private readonly AdcHostApproval approval;
    private readonly IAdcFenceTransport transport;
    private readonly Func<Action,IAdcHostLifecycle> createHost;
    private readonly Func<AdcDeploymentBundle> readActive;
    private readonly Action verifyRunning;
    private readonly Func<bool> stoppedPreflight;
    private readonly Func<bool> mayProceed;
    private readonly Action<string,Action>? finishProvisioning;
    private readonly Action<Action>? enableBoot,restoreBoot;
    private long epoch;
    private bool held;
    internal AdcInitialActivation(string directory,string policyPin,string scope,AdcHostApproval approval,
        IAdcFenceTransport transport,Func<Action,IAdcHostLifecycle> createHost,
        Func<AdcDeploymentBundle> readActive,Action verifyRunning,Func<bool> stoppedPreflight,Func<bool>? mayProceed=null,Action<string,Action>? finishProvisioning=null,
        Action<Action>? enableBoot=null,Action<Action>? restoreBoot=null)
    {
        this.directory=directory;this.policyPin=policyPin;this.scope=scope;this.approval=approval;
        this.transport=transport;this.createHost=createHost;this.readActive=readActive;this.verifyRunning=verifyRunning;
        this.stoppedPreflight=stoppedPreflight;
        this.mayProceed=mayProceed??(()=>true);
        this.finishProvisioning=finishProvisioning;
        this.enableBoot=enableBoot;this.restoreBoot=restoreBoot;
        if((enableBoot is null)!=(restoreBoot is null))
            throw new ArgumentException("Paired boot activation and compensation required.");
        if(!FleetRolloutJournal.IsDigest(policyPin)||!FleetRolloutJournal.IsDigest(scope))
            throw new InvalidDataException("Pinned activation policy and license scope required.");
        AdcHostApproval.PrivateDirectory(directory);
    }
    // Initial activation starts the already provisioned baseline. It must
    // not masquerade as authority rotation or enrollment.
    internal static void RequireStableAuthority(AdcHostApproval.Document a)
    {
        if(a.Schema!=4||!a.Before.HasPersistence||!a.After.HasPersistence||
            a.Before.GatewayAuthoritySha256!=a.After.GatewayAuthoritySha256||
            a.Before.L4AuthoritySha256!=a.After.L4AuthoritySha256||
            a.Before.GatewayCredentialSha256!=a.After.GatewayCredentialSha256||
            a.Before.L4CredentialSha256!=a.After.L4CredentialSha256)
            throw new InvalidDataException("Initial activation requires unchanged independently approved paired authority.");
    }
    private string PathFor(AdcHostApproval.Document a)=>Path.Combine(directory,"adc-initial-activation-"+a.Transaction+".json");
    private Receipt? Read(AdcHostApproval.Document a)
    {
        AdcHostApproval.PrivateDirectory(directory);
        var path=PathFor(a);
        if(new FileInfo(path).LinkTarget is not null)throw new InvalidDataException("Linked activation receipt.");
        if(!Path.Exists(path))return null;
        var bytes=PrivateKeyFileSecurity.ReadPrivateFileBytes(path,"ADC initial activation receipt",8192,requireSingleLink:true);
        if(!StrictJsonPropertyNames.HasNoDuplicates(bytes))throw new InvalidDataException("Ambiguous activation receipt.");
        var r=JsonSerializer.Deserialize<Receipt>(bytes,Json);
        if(r is null||r.Schema!=1||r.Transaction!=a.Transaction||r.ApprovalPin!=approval.Digest||
            r.PolicyPin!=policyPin||r.Scope!=scope||r.Epoch<0||
            (r.Epoch!=0&&r.Epoch<=a.MinimumFenceEpoch)||
            (r.Outcome is not null&&(r.Epoch==0||r.Outcome is not ("activated" or "rolled-back")))||
            (r.Released&&r.Outcome is null))
            throw new InvalidDataException("Mismatched activation receipt.");
        return r;
    }
    private void Save(AdcHostApproval.Document a,Receipt r,bool create=false)
    {
        var tmp=Path.Combine(directory,".adc-initial-"+Guid.NewGuid().ToString("N"));
        try
        {
            var opt=new FileStreamOptions{Mode=FileMode.CreateNew,Access=FileAccess.Write,Share=FileShare.None};
            if(OperatingSystem.IsLinux())opt.UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite;
            using(var file=new FileStream(tmp,opt)){JsonSerializer.Serialize(file,r,Json);file.Flush(true);}
            AdcDurablePublication.Publish(tmp,PathFor(a),overwrite:!create);
            if(Read(a)!=r)throw new InvalidDataException("Activation receipt readback differs.");
        }
        finally{if(File.Exists(tmp))File.Delete(tmp);}
    }
    private void Require()
    {
        if(!held||epoch<=0)throw new InvalidOperationException("No exclusive activation fence.");
        transport.Assert(approval.Read().Transaction,epoch);
    }
    private void RequireForwardBudget()
    {
        if(!mayProceed())throw new TimeoutException("Activation forward budget exhausted; restore stopped baseline.");
    }
    private int Finish(AdcHostApproval.Document a,Receipt r)
    {
        if(r.Outcome is null)throw new InvalidOperationException("Activation not terminal.");
        // The durable service outcome precedes compensation. A lost reply
        // or interruption retries the same provisioning completion before
        // releasing the original fence. Terminal callbacks must be idempotent.
        finishProvisioning?.Invoke(r.Outcome,()=>transport.Assert(a.Transaction,r.Epoch));
        if(!r.Released)
        {
            // Durable terminal outcome before the CAS; repeat only the same
            // completion after a lost reply, not service starts or stops.
            AdcInitialTiming.Mark("release-fence");
            transport.Release(a.Transaction,r.Epoch,r.Outcome);
            Save(a,r with {Released=true});
        }
        AdcInitialTiming.Mark("terminal-receipt");
        Console.WriteLine("ADC_INITIAL_ACTIVATION_"+(r.Outcome=="activated"?"COMMITTED":"ROLLED_BACK"));
        return r.Outcome=="activated"?0:78;
    }
    internal void RequireCommitted()
    {
        var a=approval.Read();var r=Read(a);
        if(r is not {Outcome:"activated",Released:true})
            throw new InvalidOperationException("Released committed activation required for boot enablement.");
        if(readActive().Identity!=a.Before)
            throw new InvalidOperationException("Committed activation configuration changed.");
    }
    internal int Run(bool recovery,bool committedOnly=false)
    {
        var a=approval.Read();
        if(a.Schema==4)RequireStableAuthority(a);
        var lockPath=Path.Combine(directory,"adc-host.lock");
        using(var verified=PrivateKeyFileSecurity.OpenPrivateFileRead(lockPath,"ADC host lock",requireSingleLink:true)){}
        using var gate=new FileStream(lockPath,FileMode.Open,FileAccess.ReadWrite,FileShare.None);
        held=true;
        try
        {
            var r=Read(a);
            if(committedOnly)
            {
                if(!recovery||r is not {Outcome:"activated",Released:true}||readActive().Identity!=a.Before)
                    throw new InvalidOperationException("Automatic-start activation recovery requires released committed receipt.");
                return Finish(a,r);
            }
            if(r?.Outcome is not null)
            {
                if(!recovery)throw new InvalidOperationException("Activation already terminal.");
                if(a.Schema==4&&!(r.Outcome=="rolled-back"&&finishProvisioning is not null)&&readActive().Identity!=a.Before)
                    throw new InvalidOperationException("Authority-bound terminal activation baseline changed.");
                return Finish(a,r);
            }
            var host=createHost(Require);
            if(!recovery)
            {
                if(r is not null)throw new InvalidOperationException("Interrupted activation requires recovery.");
                // Read-only native preflight under the local lock. The actual
                // host adapter requires a live fence for every observation and
                // mutation; repeat stopped-state verification after acquisition.
                AdcInitialTiming.Mark("stopped-preflight");
                if(!stoppedPreflight()||readActive().Identity!=a.Before)
                    throw new InvalidOperationException("Exact stopped fresh-install baseline required.");
                r=new(1,a.Transaction,approval.Digest,policyPin,scope,0,null,false);
                Save(a,r,create:true);
                AdcInitialTiming.Mark("fence-acquire");
                epoch=transport.Acquire(a.Transaction,a.MinimumFenceEpoch);
            }
            else
            {
                if(r is null)throw new InvalidOperationException("No activation to recover.");
                epoch=r.Epoch==0?transport.Recover(a.Transaction):r.Epoch;
            }
            if(epoch<=a.MinimumFenceEpoch)throw new InvalidOperationException("Invalid activation fence epoch.");
            Require();
            if(r.Epoch==0){r=r with {Epoch=epoch};Save(a,r);}
            AdcInitialTiming.Mark("fence-confirmed");
            string outcome="rolled-back";
            if(!recovery)
            {
                try
                {
                    RequireForwardBudget();
                    if(!host.GatewayStopped()||!host.L4Stopped())throw new InvalidOperationException("Stopped baseline changed.");
                    var observed=readActive();
                    if(observed.Identity!=a.Before)throw new InvalidOperationException("Activation snapshot changed.");
                    AdcInitialTiming.Mark("configuration-validation");
                    host.ValidateShippingConfigurations(observed);
                    Console.Error.WriteLine("ADC_INITIAL_STAGE start-l4");
                    RequireForwardBudget();Require();host.StartL4();
                    AdcInitialTiming.Mark("start-gateway");
                    RequireForwardBudget();Require();host.StartGateway();
                    AdcInitialTiming.Mark("authenticated-readiness");
                    RequireForwardBudget();
                    var ready=host.Probe(observed);
                    if(!ready.GatewayReady||!ready.L4Ready||readActive().Identity!=a.Before)
                        throw new InvalidOperationException("Exact runtime readiness not confirmed.");
                    AdcInitialTiming.Mark("verify-running");
                    RequireForwardBudget();verifyRunning();Require();
                    RequireForwardBudget();
                    if(enableBoot is not null)
                    {
                        AdcInitialTiming.Mark("fenced-boot-enable");
                        enableBoot(Require);
                        Require();
                        if(readActive().Identity!=a.Before)
                            throw new InvalidOperationException("Activation snapshot changed during boot enablement.");
                    }
                    outcome="activated";
                }
                catch(TimeoutException)
                {
                    AdcInitialTiming.Mark("forward-budget-expired");
                }
                catch(AdcInitialManagementRefusal)
                {
                    AdcInitialTiming.Mark("definitive-management-refusal");
                }
                catch(Exception ex)
                {
                    AdcInitialTiming.Mark("readiness-or-start-refused");
                    Console.Error.WriteLine("Initial activation incomplete: "+ex.GetType().Name);
                }
            }
            if(outcome=="rolled-back")
            {
                // No mutation is allowed on a lost majority. Preserve the
                // unresolved receipt and recover the original owner later.
                Require();
                restoreBoot?.Invoke(Require);
                Require();
                Exception? stopError=null;
                AdcInitialTiming.Mark("rollback-gateway");
                try{host.StopGateway();}catch(Exception ex){stopError=ex;}
                Console.Error.WriteLine("ADC_INITIAL_STAGE rollback-l4");
                Require();host.StopL4();Require();
                AdcInitialTiming.Mark("verify-stopped-baseline");
                if(stopError is not null||!host.GatewayStopped()||!host.L4Stopped()||readActive().Identity!=a.Before)
                    throw new InvalidOperationException("Exact stopped baseline not restored.",stopError);
            }
            Require();
            AdcInitialTiming.Mark("publish-outcome");
            r=r with {Outcome=outcome};
            Save(a,r);
            return Finish(a,r);
        }
        finally{held=false;epoch=0;}
    }
}

internal sealed class AdcActivationHostPolicy(AdcHostApproval approval,Action require,
    AdcProtocolReadiness probes,AdcManagementReadiness management,Action<AdcDeploymentBundle> validate,
    bool allowPublicL4,Func<AdcDeploymentBundle,AdcNativeServiceControl.ProcessIdentity,bool>? persistenceProof=null):IAdcDeploymentHostPolicy
{
    public IDisposable AcquireAuthority()=>throw new InvalidOperationException("Activation coordinator owns authority.");
    public void RequireAuthority()=>require();
    public string ReadApprovedRevision(){require();return approval.Read().ApprovedRevision;}
    public void ValidateShippingConfigurations(AdcDeploymentBundle bundle)
    {
        require();approval.RequireBundle(bundle);
        if(System.Text.Json.Nodes.JsonNode.Parse(bundle.L4Bytes()) is not System.Text.Json.Nodes.JsonObject l4||
           !EngineConfigContract.Validate("l4",l4,allowPublicL4))
            throw new InvalidDataException("Initial L4 configuration refused.");
        _=AdcHostApproval.ValidateGatewaySnapshot(bundle,approval.Read().RouteReferences);
        validate(bundle);require();
    }
    public AdcProtocolReadiness ReadinessFor(AdcDeploymentBundle bundle)
    {require();approval.RequireBundle(bundle);return probes;}
    public bool VerifyManagement(AdcDeploymentBundle bundle)
    {
        require();approval.RequireBundle(bundle);
        using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(6));
        var result=management.VerifyAsync(bundle,timeout.Token,propagateInitialRefusal:true).GetAwaiter().GetResult();
        require();return result;
    }
    public bool VerifyPersistence(AdcDeploymentBundle bundle,AdcNativeServiceControl.ProcessIdentity l4)
    {
        require();approval.RequireBundle(bundle);
        var ready=!bundle.Identity.HasPersistence||persistenceProof?.Invoke(bundle,l4)==true;
        require();return ready;
    }
}
