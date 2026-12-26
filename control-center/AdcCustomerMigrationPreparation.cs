using System.Text.Json;
using System.Text.Json.Serialization;
using GatewayCore.Gslb.Contracts;

// Immutable, separately prepared customer configuration archive. License,
// DPAPI, administrator and quorum identities are never regenerated or
// copied across accounts. The explicit authority-bound upgrade variant
// archives the four managed config files plus exact paired persistence
// settings; no arbitrary application databases or OS state.
internal sealed class AdcCustomerMigrationPreparation
{
    private sealed record Receipt(int Schema,string Transaction,long Sequence,
        string PolicySha256,string ApprovalSha256,string Scope,
        AdcDeploymentJournal.Snapshot Before,AdcDeploymentJournal.Snapshot After);
    private static readonly JsonSerializerOptions Json=new(JsonSerializerDefaults.Web)
    {UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow};
    private readonly string parent,directory,path;
    private readonly Receipt expected;
    internal AdcCustomerMigrationPreparation(string parent,string policyPin,string scope,AdcHostApproval approval,
        bool allowPersistenceUpgrade=false)
    {
        if(!FleetRolloutJournal.IsDigest(policyPin)||!FleetRolloutJournal.IsDigest(scope))
            throw new InvalidDataException("Independent migration policy and licensed scope required.");
        var a=approval.Read();
        if(a.Schema!=(allowPersistenceUpgrade?4:3)||!FleetRolloutJournal.IsTransaction(a.Transaction)||a.Sequence<=0||
            !AdcDeploymentJournal.IsReversibleChange(a.Before,a.After))
            throw new InvalidDataException("Exact reversible migration or authority-bound upgrade approval required.");
        if(allowPersistenceUpgrade)AdcUpgradeCoordinator.RequireStablePersistence(a.Before,a.After);
        this.parent=parent;
        AdcHostApproval.PrivateDirectory(parent);
        directory=Path.Combine(parent,"adc-migration-"+a.Transaction);
        path=Path.Combine(directory,"prepared.json");
        expected=new(allowPersistenceUpgrade?2:1,a.Transaction,a.Sequence,policyPin,approval.Digest,scope,a.Before,a.After);
    }
    private void Check()
    {
        AdcHostApproval.PrivateDirectory(parent);
        AdcHostApproval.PrivateDirectory(directory);
    }
    internal void RequirePrepared()
    {
        Check();
        var bytes=PrivateKeyFileSecurity.ReadPrivateFileBytes(path,"ADC migration preparation",8192,requireSingleLink:true);
        if(!StrictJsonPropertyNames.HasNoDuplicates(bytes)||JsonSerializer.Deserialize<Receipt>(bytes,Json)!=expected)
            throw new InvalidDataException("Prepared migration does not match the approved transaction.");
        _=new AdcDeploymentBackupStore(directory).Load(expected.Transaction,expected.Sequence,expected.Before);
    }
    internal AdcDeploymentBundle LoadBefore()
    {
        RequirePrepared();
        return new AdcDeploymentBackupStore(directory).Load(expected.Transaction,expected.Sequence,expected.Before);
    }
    // Caller holds the host lock and verifies the signed grant and live
    // baseline before publishing; no service or active file mutation here.
    internal void Prepare(AdcDeploymentBundle before,Action requireUnchanged)
    {
        if(before.Identity!=expected.Before)throw new InvalidDataException("Migration baseline differs.");
        requireUnchanged();
        if(new DirectoryInfo(directory).LinkTarget is not null)
            throw new InvalidDataException("Linked migration archive directory.");
        if(!Directory.Exists(directory))
        {
            if(OperatingSystem.IsWindows())WindowsStateProtection.CreateNewOfflinePrivateDirectory(directory);
            else if(OperatingSystem.IsLinux())
                Directory.CreateDirectory(directory,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute);
            else throw new PlatformNotSupportedException();
        }
        Check();
        if(new FileInfo(path).LinkTarget is not null)throw new InvalidDataException("Linked migration receipt.");
        if(Path.Exists(path))
        {
            RequirePrepared();requireUnchanged();return;
        }
        var store=new AdcDeploymentBackupStore(directory);
        // A lost reply after archive publication may resume only if its
        // actual bytes are still exactly the independently approved baseline.
        var archive=Path.Combine(directory,expected.Transaction+"-"+expected.Sequence.ToString(System.Globalization.CultureInfo.InvariantCulture)+".json");
        if(Path.Exists(archive)||new FileInfo(archive).LinkTarget is not null)
            _=store.Load(expected.Transaction,expected.Sequence,expected.Before);
        else store.Store(expected.Transaction,expected.Sequence,before);
        requireUnchanged();
        var temp=Path.Combine(directory,".prepared-"+Guid.NewGuid().ToString("N"));
        try
        {
            var options=new FileStreamOptions{Mode=FileMode.CreateNew,Access=FileAccess.Write,Share=FileShare.None};
            if(OperatingSystem.IsLinux())options.UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite;
            using(var stream=new FileStream(temp,options)){JsonSerializer.Serialize(stream,expected,Json);stream.Flush(true);}
            AdcDurablePublication.Publish(temp,path,overwrite:false);
            RequirePrepared();
            requireUnchanged();
        }
        finally{if(File.Exists(temp))File.Delete(temp);}
    }
}
