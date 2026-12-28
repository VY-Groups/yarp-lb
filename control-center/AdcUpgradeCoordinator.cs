using System.Text.Json;
using System.Text.Json.Serialization;
using GatewayCore.Gslb.Contracts;
using Snapshot=AdcDeploymentJournal.Snapshot;

// The native adapter must be hosted outside the exchanged binary tree.
// Its operations must use the independently authenticated package verifier,
// preserve commissioned identities and customer state, and assert the
// original distributed fence at each mutation. No generic shell callbacks.
internal interface IAdcUpgradeRuntime
{
    void VerifyPrepared(string previousSource,string targetSource,Snapshot before,Snapshot after);
    void RequireAuthority();
    void StopAndInhibitBoth();
    void VerifyStoppedAndInhibited();
    // Complete or reconcile interrupted exact-pair binary exchange; the
    // desired release can be either side. Never overwrite a third release.
    void SelectRelease(string desired,string other);
    void RestoreOrMigrateConfiguration(Snapshot desired);
    void RestoreApprovedStartupAndStart();
    AdcUpgradeObservation Observe();
}
internal sealed record AdcUpgradeObservation(string Source,Snapshot Configuration,bool GatewayReady,bool L4Ready);

// Durable two-version transaction core. An adapter must establish an exclusive
// local host lock and the original distributed fence for its entire lifetime;
// do not register this core as an independently callable mutation endpoint.
internal sealed class AdcUpgradeCoordinator
{
    internal enum Phase { Prepared, Applying, Verifying, RollingBack, Committed, RolledBack }
    internal sealed record Intent(string Transaction,long Sequence,string Scope,string PolicySha256,
        string PreviousSource,string TargetSource,Snapshot Before,Snapshot After);
    internal sealed record Receipt(int Schema,Intent Intent,Phase Phase,AdcUpgradeObservation? Evidence,string? DispatchBootIdentity=null);
    private static readonly JsonSerializerOptions Json=new(JsonSerializerDefaults.Web)
    {UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow};
    private readonly Intent intent;
    private readonly string directory,path;
    private readonly IAdcUpgradeRuntime runtime;
    private readonly Func<string> bootIdentity;
    internal AdcUpgradeCoordinator(string directory,Intent intent,IAdcUpgradeRuntime runtime,Func<string>? bootIdentity=null)
    {
        this.intent=intent;this.directory=directory;this.runtime=runtime;
        this.bootIdentity=bootIdentity??AdcBootConfiguration.CurrentBootIdentity;
        if(!FleetRolloutJournal.IsTransaction(intent.Transaction)||intent.Sequence<=0||
            !FleetRolloutJournal.IsDigest(intent.Scope)||!FleetRolloutJournal.IsDigest(intent.PolicySha256)||
            !Commit(intent.PreviousSource)||!Commit(intent.TargetSource)||intent.PreviousSource==intent.TargetSource||
            !Valid(intent.Before)||!Valid(intent.After)||intent.Before.ApprovedRevision!=intent.After.ApprovedRevision)
            throw new InvalidDataException("Invalid independently approved upgrade intent.");
        RequireStablePersistence(intent.Before,intent.After);
        AdcHostApproval.PrivateDirectory(directory);
        path=Path.Combine(directory,"adc-upgrade-"+intent.Transaction+".json");
    }
    private static bool Commit(string s)=>s is {Length:40}&&s.All(c=>c is >= 'a' and <= 'f' or >= '0' and <= '9');
    private static bool Valid(Snapshot s)=>s is not null&&FleetRolloutJournal.IsDigest(s.PlanSha256)&&
        FleetRolloutJournal.IsDigest(s.GatewayConfigSha256)&&FleetRolloutJournal.IsDigest(s.L4ConfigSha256)&&
        FleetRolloutJournal.IsDigest(s.ApprovedRevision)&&FleetRolloutJournal.IsDigest(s.ManifestBytesSha256)&&
        FleetRolloutJournal.IsDigest(s.GatewayListenerSettingsSha256);
    // Binary exchange must not also rotate authority credentials. The
    // separately signed rotation/enrollment lifecycle owns that change.
    internal static void RequireStablePersistence(Snapshot before,Snapshot after)
    {
        static bool Complete(Snapshot s)=>
            (s.GatewayAuthoritySha256 is null&&s.L4AuthoritySha256 is null&&
                s.GatewayCredentialSha256 is null&&s.L4CredentialSha256 is null)||
            (s.HasPersistence&&FleetRolloutJournal.IsDigest(s.GatewayAuthoritySha256)&&
                FleetRolloutJournal.IsDigest(s.L4AuthoritySha256)&&
                FleetRolloutJournal.IsDigest(s.GatewayListenerSettingsSha256)&&
                ((s.GatewayCredentialSha256 is null&&s.L4CredentialSha256 is null)||
                 (FleetRolloutJournal.IsDigest(s.GatewayCredentialSha256)&&
                  FleetRolloutJournal.IsDigest(s.L4CredentialSha256))));
        if(!Complete(before)||!Complete(after)||
            before.GatewayAuthoritySha256!=after.GatewayAuthoritySha256||
            before.L4AuthoritySha256!=after.L4AuthoritySha256||
            before.GatewayCredentialSha256!=after.GatewayCredentialSha256||
            before.L4CredentialSha256!=after.L4CredentialSha256)
            throw new InvalidDataException("Binary upgrade cannot rotate, enroll or remove persistence authority.");
    }
    private bool Ready(AdcUpgradeObservation? e,bool target)=>e is {GatewayReady:true,L4Ready:true}&&
        e.Source==(target?intent.TargetSource:intent.PreviousSource)&&e.Configuration==(target?intent.After:intent.Before);
    private static bool Terminal(Phase p)=>p is Phase.Committed or Phase.RolledBack;
    private void Validate(Receipt? r)
    {
        if(r is null||r.Schema is not (1 or 2)||r.Intent!=intent||!Enum.IsDefined(r.Phase)||
            (r.Schema==2?!FleetRolloutJournal.IsDigest(r.DispatchBootIdentity):r.DispatchBootIdentity is not null)||
            (Terminal(r.Phase)?!Ready(r.Evidence,r.Phase==Phase.Committed):r.Evidence is not null))
            throw new InvalidDataException("Mismatched or unverified upgrade receipt.");
    }
    internal Receipt? Read()
    {
        AdcHostApproval.PrivateDirectory(directory);
        if(new FileInfo(path).LinkTarget is not null)throw new InvalidDataException("Linked upgrade receipt.");
        if(!Path.Exists(path))return null;
        var bytes=PrivateKeyFileSecurity.ReadPrivateFileBytes(path,"ADC upgrade receipt",16384,requireSingleLink:true);
        if(!StrictJsonPropertyNames.HasNoDuplicates(bytes))throw new InvalidDataException("Ambiguous upgrade receipt.");
        var r=JsonSerializer.Deserialize<Receipt>(bytes,Json);Validate(r);return r;
    }
    private Receipt Save(Phase next,AdcUpgradeObservation? evidence=null,bool create=false)
    {
        runtime.RequireAuthority();
        var previous=Read();
        if(create?previous is not null||next!=Phase.Prepared:
            previous is null||!Allowed(previous.Phase,next))
            throw new InvalidOperationException("Invalid or replayed upgrade transition.");
        var row=create?new Receipt(2,intent,next,evidence,bootIdentity()):
            previous! with {Phase=next,Evidence=evidence};
        Validate(row);
        var tmp=Path.Combine(directory,".adc-upgrade-"+Guid.NewGuid().ToString("N"));
        try
        {
            var options=new FileStreamOptions{Mode=FileMode.CreateNew,Access=FileAccess.Write,Share=FileShare.None};
            if(OperatingSystem.IsLinux())options.UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite;
            using(var f=new FileStream(tmp,options)){JsonSerializer.Serialize(f,row,Json);f.Flush(true);}
            runtime.RequireAuthority();
            AdcDurablePublication.Publish(tmp,path,overwrite:!create);
            if(Read()!=row)throw new InvalidDataException("Upgrade receipt readback differs.");
            return row;
        }
        finally{if(File.Exists(tmp))File.Delete(tmp);}
    }
    private static bool Allowed(Phase from,Phase to)=>(from,to) switch
    {
        (Phase.Prepared,Phase.Applying or Phase.RolledBack)=>true,
        (Phase.Applying,Phase.Verifying or Phase.RollingBack)=>true,
        (Phase.Verifying,Phase.Committed or Phase.RollingBack)=>true,
        (Phase.RollingBack,Phase.RolledBack)=>true,
        _=>false
    };
    private AdcUpgradeObservation Observe(bool target)
    {
        runtime.RequireAuthority();
        var observed=runtime.Observe();
        runtime.RequireAuthority();
        if(!Ready(observed,target))throw new InvalidOperationException("Exact release and authenticated runtime readiness not confirmed.");
        return observed;
    }
    private void Apply(bool target)
    {
        Console.Error.WriteLine("ADC_UPGRADE_STAGE apply-stop");
        runtime.RequireAuthority();runtime.StopAndInhibitBoth();
        runtime.RequireAuthority();runtime.VerifyStoppedAndInhibited();
        Console.Error.WriteLine("ADC_UPGRADE_STAGE apply-exchange");
        runtime.RequireAuthority();runtime.SelectRelease(target?intent.TargetSource:intent.PreviousSource,
            target?intent.PreviousSource:intent.TargetSource);
        runtime.RequireAuthority();runtime.VerifyStoppedAndInhibited();
        Console.Error.WriteLine("ADC_UPGRADE_STAGE apply-configuration");
        runtime.RequireAuthority();runtime.RestoreOrMigrateConfiguration(target?intent.After:intent.Before);
        runtime.RequireAuthority();runtime.VerifyStoppedAndInhibited();
        Console.Error.WriteLine("ADC_UPGRADE_STAGE apply-start");
        runtime.RequireAuthority();runtime.RestoreApprovedStartupAndStart();
        runtime.RequireAuthority();
    }
    // Caller owns exclusive host lock and original fence. Do not release
    // until the durable terminal receipt's evidence has been independently
    // checked by the native adapter.
    internal Receipt Run()
    {
        runtime.RequireAuthority();
        if(Read() is not null)throw new InvalidOperationException("Existing upgrade requires recovery.");
        runtime.VerifyPrepared(intent.PreviousSource,intent.TargetSource,intent.Before,intent.After);
        Console.Error.WriteLine("ADC_UPGRADE_STAGE transaction-observe-before");
        _=Observe(false);
        Console.Error.WriteLine("ADC_UPGRADE_STAGE transaction-save-prepared");
        Save(Phase.Prepared,create:true);
        try
        {
            _=Observe(false);
            Save(Phase.Applying);
            Apply(true);
            Save(Phase.Verifying);
            Console.Error.WriteLine("ADC_UPGRADE_STAGE transaction-observe-target");
            return Save(Phase.Committed,Observe(true));
        }
        catch(Exception failure)
        {
            // A durable commit with a lost reply cannot become a rollback.
            // No authority means no further mutations; keep intent unresolved.
            try
            {
                Console.Error.WriteLine("ADC_UPGRADE_STAGE transaction-compensate");
                var terminal=Recover();
                // A verified compensation is a terminal outcome, not an
                // unresolved exception. The shipping operator must reconcile
                // history and release the original fence before reporting 78.
                if(terminal.Phase is Phase.Committed or Phase.RolledBack)return terminal;
                throw new InvalidOperationException("Recovery did not produce terminal evidence.");
            }
            catch(Exception recovery){throw new AggregateException("Upgrade failed; recovery unresolved.",failure,recovery);}
        }
    }
    // Recovery after a crash between the durable Raft acquisition and local
    // upgrade receipt. Only an unchanged healthy previous release is accepted.
    // Caller must recover the original persisted fence, never acquire a new one.
    internal Receipt RecoverUndispatched()
    {
        runtime.RequireAuthority();
        if(Read() is not null)throw new InvalidOperationException("Upgrade intent already exists.");
        runtime.VerifyPrepared(intent.PreviousSource,intent.TargetSource,intent.Before,intent.After);
        _=Observe(false);
        Save(Phase.Prepared,create:true);
        return Save(Phase.RolledBack,Observe(false));
    }
    // A distinct OS boot is mandatory for reboot-specific proof. Legacy
    // receipts can still be recovered normally but cannot certify a reboot.
    internal (Receipt Receipt,string Previous,string Current) RequireChangedBoot()
    {
        runtime.RequireAuthority();
        var receipt=Read()??throw new InvalidOperationException("Missing original upgrade dispatch receipt.");
        var current=bootIdentity();
        if(receipt.Schema!=2||!FleetRolloutJournal.IsDigest(receipt.DispatchBootIdentity)||
            !FleetRolloutJournal.IsDigest(current)||current==receipt.DispatchBootIdentity)
            throw new InvalidOperationException("Actual OS reboot since upgrade dispatch not established.");
        return(receipt,receipt.DispatchBootIdentity!,current);
    }
    internal (string Previous,string Current) VerifyAfterReboot()
    {
        var (receipt,previous,current)=RequireChangedBoot();
        if(!Terminal(receipt.Phase))throw new InvalidOperationException("Unresolved upgrade requires original transaction recovery.");
        _=Observe(receipt.Phase==Phase.Committed);
        if(Read()!=receipt||bootIdentity()!=current)throw new InvalidOperationException("Upgrade reboot evidence changed.");
        runtime.RequireAuthority();
        return(previous,current);
    }
    internal Receipt Recover()
    {
        runtime.RequireAuthority();
        var state=Read()??throw new InvalidOperationException("No upgrade intent.");
        if(Terminal(state.Phase))return state;
        if(state.Phase==Phase.Prepared)return Save(Phase.RolledBack,Observe(false));
        // Never apply the candidate again after a crash or ambiguous reply.
        // Revalidate immutable backup and exact pair before compensation.
        runtime.VerifyPrepared(intent.PreviousSource,intent.TargetSource,intent.Before,intent.After);
        if(state.Phase!=Phase.RollingBack)Save(Phase.RollingBack);
        Apply(false);
        return Save(Phase.RolledBack,Observe(false));
    }
}
