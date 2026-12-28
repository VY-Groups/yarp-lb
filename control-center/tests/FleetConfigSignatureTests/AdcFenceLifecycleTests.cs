using System.Text.Json;
using System.Security.Cryptography;
using Phase=AdcDeploymentJournal.Phase;

internal static class AdcFenceLifecycleTests
{
    private sealed class Transport:IAdcFenceTransport
    {
        internal int Acquires,Releases;
        internal long Epoch;
        internal bool LoseAcquireReply=true,LoseReleaseReply=true,Partition;
        internal string? Completed;
        public long Acquire(string tx,long minimum)
        {Acquires++;Epoch=minimum+1;if(LoseAcquireReply){LoseAcquireReply=false;throw new IOException("lost CAS reply");}return Epoch;}
        public long Recover(string tx)=>Epoch>0?Epoch:throw new InvalidOperationException("no original owner");
        public void Assert(string tx,long epoch)
        {if(Partition||Epoch!=epoch)throw new InvalidOperationException("authority lost");}
        public void Release(string tx,long epoch,string outcome)
        {
            Releases++;
            if(Completed==outcome)return;
            Assert(tx,epoch);Completed=outcome;Epoch=0;
            if(LoseReleaseReply){LoseReleaseReply=false;throw new IOException("lost completion reply");}
        }
    }
    internal static void Run()
    {
        var root=Path.Combine(Path.GetTempPath(),"adc-fence-"+Guid.NewGuid().ToString("N"));
        var dir=root;
        if(OperatingSystem.IsWindows()){dir=Path.Combine(root,"ControlPlane");WindowsStateProtection.InitializeStateDirectory(root,dir);}
        else Directory.CreateDirectory(dir,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute);
        try
        {
            string Hash(char c)=>new(c,64);
            var before=new AdcDeploymentJournal.Snapshot(Hash('A'),Hash('B'),Hash('C'),Hash('D'),Hash('E'));
            var after=before with {PlanSha256=Hash('F'),ManifestBytesSha256=Hash('A')};
            const string tx="rollout_0123456789ABCDEF01234567";
            var a=new AdcHostApproval.Document(2,"node",tx,1,120,Hash('D'),before,after,[]);
            var bytes=JsonSerializer.SerializeToUtf8Bytes(a,new JsonSerializerOptions(JsonSerializerDefaults.Web));
            var path=Path.Combine(dir,"approval.json");File.WriteAllBytes(path,bytes);
            if(OperatingSystem.IsLinux())File.SetUnixFileMode(path,UnixFileMode.UserRead|UnixFileMode.UserWrite);
            var approval=new AdcHostApproval(path,Convert.ToHexString(SHA256.HashData(bytes)));
            var transport=new Transport();
            AdcFenceLifecycle Open()=>new(dir,approval,transport);
            static void Reject(Action action)
            {try{action();}catch(Exception e) when(e is IOException or InvalidOperationException){return;}throw new Exception("FAIL: expected refusal");}
            static void Must(bool ok,string label){if(!ok)throw new Exception("FAIL: "+label);Console.WriteLine("PASS: "+label);}
            Reject(()=>Open().Acquire(recoveryOnly:true));
            Must(transport.Acquires==0,"recovery without durable receipt cannot acquire new fence");
            // The original receipt must be present even when the CAS
            // reply is lost; reopen through the production reader below.
            Reject(()=>Open().Acquire());
            var receiptPath=Path.Combine(dir,"adc-fence-"+tx+".json");
            using(var receipt=JsonDocument.Parse(File.ReadAllBytes(receiptPath)))
                Must(receipt.RootElement.GetProperty("epoch").GetInt64()==0 &&
                    receipt.RootElement.GetProperty("outcome").ValueKind==JsonValueKind.Null,
                    "durably published acquisition intent precedes ambiguous CAS");

            var lifecycle=Open();lifecycle.Acquire(recoveryOnly:true);lifecycle.Assert();
            Must(transport.Acquires==1,"lost acquisition response recovered exact original owner, no duplicate CAS");
            // A different local approval for the same tx/epoch cannot
            // inherit the persisted authority even with valid file permissions.
            var different=JsonSerializer.SerializeToUtf8Bytes(a with {After=after with {GatewayConfigSha256=Hash('F')}},
                new JsonSerializerOptions(JsonSerializerDefaults.Web));
            var otherPath=Path.Combine(dir,"other-approval.json");File.WriteAllBytes(otherPath,different);
            if(OperatingSystem.IsLinux())File.SetUnixFileMode(otherPath,UnixFileMode.UserRead|UnixFileMode.UserWrite);
            var other=new AdcHostApproval(otherPath,Convert.ToHexString(SHA256.HashData(different)));
            bool refused=false;
            try{new AdcFenceLifecycle(dir,other,transport).Acquire(recoveryOnly:true);}
            catch(InvalidDataException){refused=true;}
            Must(refused&&transport.Acquires==1,"changed approval cannot inherit original fence receipt");
            transport.Partition=true;Reject(()=>lifecycle.Assert());transport.Partition=false;
            var pending=new AdcDeploymentJournal.State(2,tx,1,Phase.Applying,before,after,null);
            Reject(()=>lifecycle.Complete(pending));
            Must(transport.Releases==0,"unresolved journal retains fence");
            var terminal=pending with {Phase=Phase.RolledBack,Evidence=new(before,true,true)};
            Reject(()=>lifecycle.Complete(terminal with {Evidence=new(after,true,true)}));
            Reject(()=>lifecycle.Complete(terminal));
            lifecycle=Open();lifecycle.Complete(terminal);
            Must(transport.Releases==2&&transport.Completed=="rolled-back","lost release response retried immutable completion");
            lifecycle.Complete(terminal);
            Must(transport.Releases==2,"completed receipt is idempotent");
            Reject(()=>lifecycle.Acquire());
            Reject(()=>lifecycle.Complete(terminal with {Phase=Phase.Committed,Evidence=new(after,true,true)}));
            Must(transport.Acquires==1,"terminal acquisition and conflicting completion refused");
            // Exercise the exact shipping upgrade completion path, with a
            // lost remote completion response after the original CAS.
            var upgradeBefore=before with {GatewayListenerSettingsSha256=Hash('1')};
            var upgradeAfter=after with {GatewayListenerSettingsSha256=Hash('1')};
            const string upgradeTx="rollout_ABCDEF0123456789ABCDEF01";
            var upgradeApproval=a with {Schema=3,Transaction=upgradeTx,Sequence=2,Before=upgradeBefore,After=upgradeAfter};
            var upgradeBytes=JsonSerializer.SerializeToUtf8Bytes(upgradeApproval,new JsonSerializerOptions(JsonSerializerDefaults.Web));
            var upgradePath=Path.Combine(dir,"upgrade-approval.json");
            File.WriteAllBytes(upgradePath,upgradeBytes);
            if(OperatingSystem.IsLinux())File.SetUnixFileMode(upgradePath,UnixFileMode.UserRead|UnixFileMode.UserWrite);
            var upgradeAuthority=new AdcHostApproval(upgradePath,Convert.ToHexString(SHA256.HashData(upgradeBytes)));
            var upgradeTransport=new Transport{LoseAcquireReply=false};
            var upgradeFence=new AdcFenceLifecycle(dir,upgradeAuthority,upgradeTransport);
            upgradeFence.Acquire();
            var intent=new AdcUpgradeCoordinator.Intent(upgradeTx,2,Hash('2'),Hash('3'),new string('a',40),new string('b',40),upgradeBefore,upgradeAfter);
            var upgradeTerminal=new AdcUpgradeCoordinator.Receipt(2,intent,AdcUpgradeCoordinator.Phase.RolledBack,new(intent.PreviousSource,upgradeBefore,true,true),Hash('4'));
            upgradeFence.CompleteUpgradeWithRecovery(upgradeTerminal);
            upgradeFence.RequireReleasedUpgrade(upgradeTerminal);
            Must(upgradeTransport.Acquires==1&&upgradeTransport.Releases==2&&upgradeTransport.Completed=="rolled-back","upgrade completion recovers exact lost release reply");
            upgradeFence.CompleteUpgradeWithRecovery(upgradeTerminal);
            Must(upgradeTransport.Releases==2,"upgrade completion recovery remains idempotent");
            Reject(()=>upgradeFence.CompleteUpgradeWithRecovery(upgradeTerminal with {
                Phase=AdcUpgradeCoordinator.Phase.Committed,Evidence=new(intent.TargetSource,upgradeAfter,true,true)}));
            Must(upgradeTransport.Acquires==1&&upgradeTransport.Releases==2,"upgrade completion cannot change terminal outcome");
        }
        finally{Directory.Delete(root,true);}
    }
}
