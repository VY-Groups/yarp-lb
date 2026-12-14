using System.Text.Json;
using System.Text.Json.Serialization;
using GatewayCore.Gslb.Contracts;
using Phase=AdcDeploymentJournal.Phase;

internal interface IAdcFenceTransport
{
    long Acquire(string transaction,long minimumEpoch);
    long Recover(string transaction);
    void Assert(string transaction,long epoch);
    void Release(string transaction,long epoch,string outcome);
}
internal sealed class AdcRaftFence(FleetQuorum quorum):IAdcFenceTransport
{
    public long Acquire(string tx,long minimum)
    {
        using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(10));
        return quorum.Acquire(tx,minimum,deadline.Token).GetAwaiter().GetResult().Epoch;
    }
    public long Recover(string tx)
    {
        using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(10));
        return quorum.RecoverOwnEpoch(tx,deadline.Token).GetAwaiter().GetResult();
    }
    public void Assert(string tx,long epoch)
    {
        using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(10));
        quorum.Assert(tx,epoch,deadline.Token).GetAwaiter().GetResult();
    }
    public void Release(string tx,long epoch,string outcome)
    {
        using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(10));
        quorum.Release(tx,epoch,outcome,deadline.Token).GetAwaiter().GetResult();
    }
}

/// <summary>One persistent acquisition receipt per independently approved
/// transaction. Caller MUST hold the exclusive host lock across each method.
/// Never force-unlocks and never retries a CAS acquisition after ambiguous
/// dispatch: only recovery of the original transaction is permitted.</summary>
internal sealed class AdcFenceLifecycle
{
    private sealed record Record(int Schema,string Node,string Transaction,long Sequence,
        long MinimumEpoch,long Epoch,string? Outcome,bool Released,string ApprovalSha256);
    private readonly string directory;
    private readonly AdcHostApproval approval;
    private readonly IAdcFenceTransport transport;
    private static readonly JsonSerializerOptions Json=new(JsonSerializerDefaults.Web)
    {UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow};
    internal AdcFenceLifecycle(string directory,AdcHostApproval approval,IAdcFenceTransport transport)
    {
        this.directory=directory;this.approval=approval;this.transport=transport;
        AdcHostApproval.PrivateDirectory(directory);
    }
    private string PathFor(AdcHostApproval.Document a)=>Path.Combine(directory,"adc-fence-"+a.Transaction+".json");
    private Record? Read(AdcHostApproval.Document a)
    {
        AdcHostApproval.PrivateDirectory(directory);
        var path=PathFor(a);
        if(new FileInfo(path).LinkTarget is not null)throw new InvalidDataException("Linked fence receipt.");
        if(!Path.Exists(path))return null;
        var bytes=PrivateKeyFileSecurity.ReadPrivateFileBytes(path,"ADC fence receipt",8192,requireSingleLink:true);
        var r=JsonSerializer.Deserialize<Record>(bytes,Json);
        if(r is null||r.Schema!=2||r.ApprovalSha256!=approval.Digest||r.Node!=a.Node||r.Transaction!=a.Transaction||r.Sequence!=a.Sequence||
            r.MinimumEpoch!=a.MinimumFenceEpoch||r.Epoch<0||
            (r.Epoch!=0&&r.Epoch<=r.MinimumEpoch)||
            (r.Outcome is not null && (r.Epoch==0||r.Outcome is not ("activated" or "rolled-back")))||
            (r.Released&&r.Outcome is null))
            throw new InvalidDataException("Invalid or mismatched fence receipt.");
        return r;
    }
    private void Save(AdcHostApproval.Document a,Record r,bool create=false)
    {
        AdcHostApproval.PrivateDirectory(directory);
        var path=PathFor(a);
        var tmp=Path.Combine(directory,".adc-fence-"+Guid.NewGuid().ToString("N"));
        try
        {
            var options=new FileStreamOptions{Mode=FileMode.CreateNew,Access=FileAccess.Write,Share=FileShare.None};
            if(OperatingSystem.IsLinux())options.UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite;
            using(var stream=new FileStream(tmp,options))
            {
                JsonSerializer.Serialize(stream,r,Json);
                stream.Flush(flushToDisk:true);
            }
            // The receipt must survive a crash before the remote CAS is sent.
            AdcDurablePublication.Publish(tmp,path,overwrite:!create);
            if(Read(a)!=r)throw new InvalidDataException("Fence receipt readback mismatch.");
        }
        finally{if(File.Exists(tmp))File.Delete(tmp);}
    }

    internal void Acquire(bool recoveryOnly=false)
    {
        var a=approval.Read();
        var r=Read(a);
        if(r?.Outcome is not null)throw new InvalidOperationException("Terminal fence cannot be acquired again.");
        if(r is null)
        {
            if(recoveryOnly)throw new InvalidOperationException("Recovery requires an existing durable acquisition receipt.");
            r=new(2,a.Node,a.Transaction,a.Sequence,a.MinimumFenceEpoch,0,null,false,approval.Digest);
            Save(a,r,create:true);
            // Persist before dispatch. Failure may mean an unknown CAS
            // result; leave intent and recover only the exact owner later.
            var epoch=transport.Acquire(a.Transaction,a.MinimumFenceEpoch);
            if(epoch<=a.MinimumFenceEpoch)throw new InvalidOperationException("Fence epoch below high-water.");
            transport.Assert(a.Transaction,epoch);
            Save(a,r with {Epoch=epoch});
        }
        else if(r.Epoch==0)
        {
            var epoch=transport.Recover(a.Transaction);
            if(epoch<=a.MinimumFenceEpoch)throw new InvalidOperationException("Recovered epoch below high-water.");
            transport.Assert(a.Transaction,epoch);
            Save(a,r with {Epoch=epoch});
        }
        else transport.Assert(a.Transaction,r.Epoch);
    }
    internal void Assert()
    {
        var a=approval.Read();
        var r=Read(a)??throw new InvalidOperationException("No persisted acquisition.");
        if(r.Epoch<=0||r.Outcome is not null)throw new InvalidOperationException("No active persisted fence.");
        transport.Assert(a.Transaction,r.Epoch);
    }
    // Read-only: post-reboot verification may not acquire, release, or
    // repair distributed ownership; it requires prior completed evidence.
    internal void RequireReleasedUpgrade(AdcUpgradeCoordinator.Receipt terminal)
    {
        var a=approval.Read();
        var r=Read(a)??throw new InvalidOperationException("Missing original fence receipt.");
        var expected=AdcDeploymentJournal.UpgradeBaseline(terminal);
        if(expected.Transaction!=a.Transaction||expected.Sequence!=a.Sequence||
            expected.Before!=a.Before||expected.After!=a.After||
            !r.Released||r.Outcome!=(expected.Phase==Phase.Committed?"activated":"rolled-back"))
            throw new InvalidOperationException("Original upgrade fence completion not verified.");
    }
    internal void CompleteUpgrade(AdcUpgradeCoordinator.Receipt terminal)
    {
        var a=approval.Read();
        var intent=terminal.Intent;
        var committed=terminal.Phase==AdcUpgradeCoordinator.Phase.Committed;
        if(terminal.Phase is not (AdcUpgradeCoordinator.Phase.Committed or AdcUpgradeCoordinator.Phase.RolledBack)||
            intent.Transaction!=a.Transaction||intent.Sequence!=a.Sequence||intent.Before!=a.Before||intent.After!=a.After||
            terminal.Evidence is not {GatewayReady:true,L4Ready:true} evidence||
            evidence.Source!=(committed?intent.TargetSource:intent.PreviousSource)||
            evidence.Configuration!=(committed?a.After:a.Before))
            throw new InvalidOperationException("Exact release-bound terminal upgrade evidence required.");
        // Reuse the durable CAS release protocol. No ordinary deployment
        // journal is fabricated or rewritten by the binary upgrade.
        Complete(new(3,a.Transaction,a.Sequence,committed?Phase.Committed:Phase.RolledBack,
            a.Before,a.After,new(evidence.Configuration,true,true)));
    }
    // Recover only the immutable completion of this already verified
    // transaction. A lost response is not permission to acquire a fence,
    // alter the outcome or repeat the upgrade. Keep any unconfirmed
    // completion fail-closed for explicit recovery.
    internal void CompleteUpgradeWithRecovery(AdcUpgradeCoordinator.Receipt terminal)
    {
        try{CompleteUpgrade(terminal);}
        catch(Exception e) when(e is IOException or HttpRequestException or OperationCanceledException or InvalidOperationException)
        {
            var a=approval.Read();
            var r=Read(a);
            var expected=terminal.Phase==AdcUpgradeCoordinator.Phase.Committed?"activated":"rolled-back";
            if(r is null||r.Outcome!=expected||r.Epoch<=a.MinimumFenceEpoch)throw;
            CompleteUpgrade(terminal);
        }
        RequireReleasedUpgrade(terminal);
    }
    internal void Complete(AdcDeploymentJournal.State terminal)
    {
        var a=approval.Read();
        var r=Read(a)??throw new InvalidOperationException("Missing fence receipt.");
        if(terminal.Transaction!=a.Transaction||terminal.Sequence!=a.Sequence||
            terminal.Before!=a.Before||terminal.After!=a.After||
            terminal.Phase is not (Phase.Committed or Phase.RolledBack)||
            terminal.Evidence is not {GatewayReady:true,L4Ready:true} evidence||
            evidence.Snapshot!=(terminal.Phase==Phase.Committed?a.After:a.Before)||
            r.Epoch<=a.MinimumFenceEpoch)
            throw new InvalidOperationException("Exact verified terminal journal required for fence release.");
        var outcome=terminal.Phase==Phase.Committed?"activated":"rolled-back";
        if(r.Outcome is not null&&r.Outcome!=outcome)
            throw new InvalidOperationException("Fence completion outcome conflicts.");
        if(r.Released)return;
        // Persist outcome before CAS release. A lost response is retried
        // only through the existing immutable completion receipt protocol.
        if(r.Outcome is null)
        {
            transport.Assert(a.Transaction,r.Epoch);
            r=r with {Outcome=outcome};
            Save(a,r);
        }
        transport.Release(a.Transaction,r.Epoch,outcome);
        Save(a,r with {Released=true});
    }
}
