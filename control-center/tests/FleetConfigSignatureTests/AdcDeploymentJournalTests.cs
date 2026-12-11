using System.Security.AccessControl;
using System.Security.Principal;

internal static class AdcDeploymentJournalTests
{
    public static void Run()
    {
        static void Must(bool ok, string label)
        {
            if (!ok) throw new Exception("FAIL: " + label);
            Console.WriteLine("PASS: " + label);
        }
        static void Reject(Action action, string label)
        {
            try { action(); }
            catch (Exception e) when (e is InvalidOperationException or InvalidDataException or IOException)
            { Console.WriteLine("PASS: " + label); return; }
            throw new Exception("FAIL: " + label);
        }
        var dir = Path.Combine(Path.GetTempPath(), "adc-journal-" + Guid.NewGuid().ToString("N"));
        var root = dir;
        if (OperatingSystem.IsWindows())
        {
            dir=Path.Combine(root,"ControlPlane");
            WindowsStateProtection.InitializeStateDirectory(root,dir);
        }
        else Directory.CreateDirectory(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        try
        {
            var gateway = new AdcListenerPlan.Entry[]
            {
                new("gateway-http","127.0.0.1",18080,"HTTP"),
                new("gateway-https","127.0.0.1",18443,"HTTPS"),
                new("gateway-admin","127.0.0.2",19443,"ADMIN"),
                new("gateway-metrics","127.0.0.2",19444,"METRICS")
            };
            var beforePlan = AdcListenerPlan.Create(new(1,[..gateway,new("tcp","127.0.0.1",19000,"TCP")]));
            var afterPlan = AdcListenerPlan.Create(new(1,[..gateway,new("tcp","127.0.0.1",19001,"TCP")]));
            var before = new AdcDeploymentJournal.Snapshot(beforePlan.Fingerprint(),new string('A',64),new string('B',64),new string('C',64),new string('D',64));
            var after = before with { PlanSha256=afterPlan.Fingerprint(), L4ConfigSha256=new string('E',64), ManifestBytesSha256=new string('F',64) };
            var j = new AdcDeploymentJournal(dir);
            const string id = "rollout_0123456789ABCDEF01234567";
            const string id2 = "rollout_1123456789ABCDEF01234567";
            var p = AdcDeploymentJournal.Phase.Prepared;
            var a = AdcDeploymentJournal.Phase.Applying;
            var v = AdcDeploymentJournal.Phase.Verifying;
            var r = AdcDeploymentJournal.Phase.RollingBack;
            var c = AdcDeploymentJournal.Phase.Committed;
            var b = AdcDeploymentJournal.Phase.RolledBack;
            Must(j.Read() is null,"new journal has no transaction");
            Reject(()=>j.Begin(id,1,beforePlan,afterPlan,[],before,after with { PlanSha256=before.PlanSha256 }),"incorrect candidate digest refused");
            Reject(()=>j.Begin(id,1,beforePlan,afterPlan,[],before,after with { ApprovedRevision=new string('E',64) }),"approved route revision drift refused");
            Must(j.Begin(id,1,beforePlan,afterPlan,[],before,after).Phase==p,"intent persisted before changes");
            j = new AdcDeploymentJournal(dir);
            Must(j.Read()?.Phase==p,"prepared intent survives journal reopen");
            Reject(()=>j.Begin(id2,2,beforePlan,afterPlan,[],before,after),"unresolved transaction blocks replacement");
            Reject(()=>j.Advance(id,1,p,c,new(after,true,true)),"cannot skip applying and verification");
            Reject(()=>j.Advance(id2,1,p,a),"different transaction refused");
            Reject(()=>j.Advance(id,2,p,a),"different sequence refused");
            j.Advance(id,1,p,a);
            j = new AdcDeploymentJournal(dir);
            Must(j.Read()?.Phase==a,"applying intent survives restart");
            Reject(()=>j.Advance(id,1,p,a),"stale phase refused");
            j.Advance(id,1,a,v);
            Reject(()=>j.Advance(id,1,v,c,new(after,true,false)),"one ready engine cannot commit");
            Reject(()=>j.Advance(id,1,v,c,new(before,true,true)),"wrong revision cannot commit");
            j.Advance(id,1,v,r);
            j = new AdcDeploymentJournal(dir);
            Must(j.Read()?.Phase==r,"rollback intent survives restart");
            Reject(()=>j.Advance(id,1,r,b,new(after,true,true)),"wrong snapshot cannot verify rollback");
            Reject(()=>j.Advance(id,1,r,b,new(before,false,true)),"unready gateway cannot verify rollback");
            j.Advance(id,1,r,b,new(before,true,true));
            Must(j.Read()?.Evidence?.Snapshot==before,"verified rollback persists exact prior snapshot");
            Reject(()=>j.Begin(id2,1,beforePlan,afterPlan,[],before,after),"replayed sequence refused");
            Reject(()=>j.Begin(id,2,beforePlan,afterPlan,[],before,after),"reused transaction refused");
            Reject(()=>j.Begin(id2,2,beforePlan,afterPlan,[],before with {GatewayConfigSha256=new string('F',64)},after),"baseline drift refused");
            j.Begin(id2,2,beforePlan,afterPlan,[],before,after);
            j.Advance(id2,2,p,a);
            j.Advance(id2,2,a,v);
            j.Advance(id2,2,v,c,new(after,true,true));
            Must(new AdcDeploymentJournal(dir).Read()?.Evidence?.Snapshot==after,"verified commit survives reopen");
            Reject(()=>j.Advance(id2,2,c,r),"terminal state cannot be rewritten");
            const string objectTx="rollout_3123456789ABCDEF01234567";
            Reject(()=>j.Begin(objectTx,3,afterPlan,afterPlan,[],after,after),"exact no-op remains refused");
            Reject(()=>j.Begin(objectTx,3,afterPlan,afterPlan,[],after,
                after with { ManifestBytesSha256=new string('A',64),L4ConfigSha256=new string('A',64) }),
                "same-plan change cannot replace manifest bytes");
            Reject(()=>j.Begin(objectTx,3,afterPlan,afterPlan,[],after,
                after with { GatewayListenerSettingsSha256=new string('A',64),L4ConfigSha256=new string('A',64) }),
                "same-plan change cannot replace listener settings");
            var objectAfter=after with { GatewayConfigSha256=new string('1',64),L4ConfigSha256=new string('2',64) };
            j.Begin(objectTx,3,afterPlan,afterPlan,[],after,objectAfter);
            j.Advance(objectTx,3,p,a);
            j.Advance(objectTx,3,a,v);
            j.Advance(objectTx,3,v,r);
            j=new AdcDeploymentJournal(dir);
            Reject(()=>j.Advance(objectTx,3,r,b,new(objectAfter,true,true)),"same-plan rollback requires old engine hashes");
            j.Advance(objectTx,3,r,b,new(after,true,true));
            Must(j.Read()?.Evidence?.Snapshot==after,"same-socket engine configuration rollback verified");
            const string objectCommit="rollout_4123456789ABCDEF01234567";
            j.Begin(objectCommit,4,afterPlan,afterPlan,[],after,objectAfter);
            j.Advance(objectCommit,4,p,a);
            j.Advance(objectCommit,4,a,v);
            Reject(()=>j.Advance(objectCommit,4,v,c,new(after,true,true)),"same-plan commit requires new engine hashes");
            j.Advance(objectCommit,4,v,c,new(objectAfter,true,true));
            Must(j.Read()?.Evidence?.Snapshot==objectAfter,"same-socket engine configuration commit verified");

            using(var competing = new FileStream(Path.Combine(dir,"adc-deployment.lock"),FileMode.Open,FileAccess.ReadWrite,FileShare.None))
                Reject(()=>j.Read(),"concurrent journal owner blocks read/modify/write");
            if (OperatingSystem.IsWindows())
            {
                var world=new SecurityIdentifier(WellKnownSidType.WorldSid,null);
                var directory=new DirectoryInfo(dir);
                var original=directory.GetAccessControl(AccessControlSections.Access).GetSecurityDescriptorSddlForm(AccessControlSections.Access);
                var modified=directory.GetAccessControl(AccessControlSections.Access);
                modified.AddAccessRule(new FileSystemAccessRule(world,FileSystemRights.Modify,AccessControlType.Allow));
                directory.SetAccessControl(modified);
                try { Reject(()=>new AdcDeploymentJournal(dir),"permissive Windows directory rejected"); }
                finally
                {
                    var restore=directory.GetAccessControl(AccessControlSections.Access);
                    restore.SetSecurityDescriptorSddlForm(original,AccessControlSections.Access);
                    directory.SetAccessControl(restore);
                }
                foreach (var filename in new[]{"adc-deployment.json","adc-deployment.lock"})
                {
                    var file=new FileInfo(Path.Combine(dir,filename));
                    var saved=file.GetAccessControl(AccessControlSections.Access).GetSecurityDescriptorSddlForm(AccessControlSections.Access);
                    var insecure=file.GetAccessControl(AccessControlSections.Access);
                    insecure.AddAccessRule(new FileSystemAccessRule(world,FileSystemRights.Modify,AccessControlType.Allow));
                    file.SetAccessControl(insecure);
                    try
                    {
                        Reject(()=>j.Read(),"permissive Windows "+filename+" rejected");
                        Reject(()=>j.Begin("rollout_2123456789ABCDEF01234567",3,beforePlan,afterPlan,[],before,after),
                            "permissive Windows "+filename+" blocks mutation");
                    }
                    finally
                    {
                        var restore=file.GetAccessControl(AccessControlSections.Access);
                        restore.SetSecurityDescriptorSddlForm(saved,AccessControlSections.Access);
                        file.SetAccessControl(restore);
                    }
                }
                Must(j.Read()?.Phase==c,"original protected Windows journal remains readable");
            }
            // A terminal two-version transaction advances the same sequence
            // high-water and exact snapshot, retaining the previous receipt.
            const string upgradeTx="rollout_5123456789ABCDEF01234567";
            var upgradeAfter=objectAfter with { GatewayConfigSha256=new string('3',64) };
            var intent=new AdcUpgradeCoordinator.Intent(upgradeTx,5,new string('4',64),new string('5',64),
                new string('a',40),new string('b',40),objectAfter,upgradeAfter);
            var receipt=new AdcUpgradeCoordinator.Receipt(1,intent,AdcUpgradeCoordinator.Phase.Committed,
                new(intent.TargetSource,upgradeAfter,true,true));
            var oldBytes=File.ReadAllBytes(Path.Combine(dir,"adc-deployment.json"));
            bool authority=true;
            void Require(){if(!authority)throw new InvalidOperationException("Fence lost.");}
            Reject(()=>j.ReconcileUpgrade(receipt with {Evidence=new(intent.PreviousSource,upgradeAfter,true,true)},Require),
                "wrong binary version cannot reconcile history");
            Reject(()=>j.ReconcileUpgrade(receipt with {Phase=AdcUpgradeCoordinator.Phase.Applying,Evidence=null},Require),
                "unresolved upgrade cannot reconcile history");
            authority=false;
            Reject(()=>j.ReconcileUpgrade(receipt,Require),"history reconciliation requires original authority");
            Must(File.ReadAllBytes(Path.Combine(dir,"adc-deployment.json")).SequenceEqual(oldBytes),"refusals preserve prior history");
            authority=true;j.ReconcileUpgrade(receipt,Require);
            var archive=Path.Combine(dir,"adc-pre-upgrade-"+upgradeTx+".json");
            Must(File.ReadAllBytes(archive).SequenceEqual(oldBytes),"prior deployment evidence preserved exactly");
            j=new AdcDeploymentJournal(dir);
            Must(j.Read()==AdcDeploymentJournal.UpgradeBaseline(receipt),"reconciled upgrade survives reopen");
            j.ReconcileUpgrade(receipt,Require);
            Must(File.ReadAllBytes(archive).SequenceEqual(oldBytes),"reconciliation replay preserves archive");
            const string subsequent="rollout_6123456789ABCDEF01234567";
            Reject(()=>j.Begin(subsequent,6,afterPlan,afterPlan,[],objectAfter,upgradeAfter),"pre-upgrade baseline cannot be reused");
            j.Begin(subsequent,6,afterPlan,afterPlan,[],upgradeAfter,objectAfter);
            Reject(()=>j.ReconcileUpgrade(receipt,Require),"stale upgrade cannot overwrite newer deployment intent");
            j.Advance(subsequent,6,p,b,new(upgradeAfter,true,true));
            Must(j.Read()?.Evidence?.Snapshot==upgradeAfter,"normal deployment continues from upgraded baseline");
            File.WriteAllText(Path.Combine(dir,"adc-deployment.json"),"{broken");
            Reject(()=>j.Read(),"corrupt state fails closed");
            Reject(()=>j.Begin("rollout_2123456789ABCDEF01234567",3,beforePlan,afterPlan,[],before,after),"corrupt journal not overwritten");
        }
        finally { Directory.Delete(root,true); }
    }
}
