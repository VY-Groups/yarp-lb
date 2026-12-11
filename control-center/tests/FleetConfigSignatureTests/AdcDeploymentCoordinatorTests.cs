using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Observation = AdcDeploymentJournal.Observation;
using Phase = AdcDeploymentJournal.Phase;

internal static class AdcDeploymentCoordinatorTests
{
    private sealed class Fixture(AdcDeploymentBundle initial) : IAdcDeploymentRuntime
    {
        internal AdcDeploymentBundle Active = initial;
        internal int Restarts, Acquisitions;
        internal bool ThrowUnreadyObservation, LoseAuthorityOnCandidate, AuthorityLost;
        internal bool FailCandidate, FailRollback, Ready = true, Held;
        private sealed class Lease(Fixture owner) : IDisposable { public void Dispose() => owner.Held=false; }
        public IDisposable AcquireAuthority()
        {
            if (Held) throw new InvalidOperationException("authority already held");
            Acquisitions++; Held=true; return new Lease(this);
        }
        private void RequireAuthority() { if (!Held || AuthorityLost) throw new InvalidOperationException("missing authority"); }
        public void Validate(AdcDeploymentBundle bundle) => RequireAuthority();
        public Observation Observe()
        {
            RequireAuthority();
            if(ThrowUnreadyObservation&&!Ready)
                throw new InvalidOperationException("native socket ownership or process readiness unconfirmed");
            return new(Active.Identity,Ready,Ready);
        }
        public void ReplaceAndRestart(AdcDeploymentBundle bundle)
        {
            RequireAuthority(); Restarts++; Active=bundle; Ready=false;
            if(LoseAuthorityOnCandidate&&bundle.Identity!=initial.Identity) AuthorityLost=true;
            if (bundle.Identity == initial.Identity ? FailRollback : FailCandidate)
                throw new InvalidOperationException("injected restart failure after file replacement");
            Ready=true;
        }
    }

    internal static void Run()
    {
        static void Must(bool ok,string label)
        {
            if (!ok) throw new Exception("FAIL: "+label);
            Console.WriteLine("PASS: "+label);
        }
        static void Reject(Action action,string label)
        {
            try { action(); }
            catch (Exception e) when (e is InvalidOperationException or InvalidDataException or AggregateException)
            { Console.WriteLine("PASS: "+label); return; }
            throw new Exception("FAIL: "+label);
        }
        var gateway = new AdcListenerPlan.Entry[] {
            new("gateway-http","127.0.0.1",18080,"HTTP"),
            new("gateway-https","127.0.0.1",18443,"HTTPS"),
            new("gateway-admin","127.0.0.2",19443,"ADMIN"),
            new("gateway-metrics","127.0.0.2",19444,"METRICS") };
        var revision = new string('A',64);
        AdcDeploymentBundle Bundle(int port,string gatewayJson="{}") => new(
            JsonSerializer.SerializeToUtf8Bytes(new AdcListenerPlan.Document(1,[..gateway,new("tcp","127.0.0.1",port,"TCP")]),
                new JsonSerializerOptions(JsonSerializerDefaults.Web)),
            Encoding.UTF8.GetBytes(gatewayJson),
            Encoding.UTF8.GetBytes("{\"Tcp\":[{\"Name\":\"tcp\",\"ListenHost\":\"127.0.0.1\",\"ListenPort\":"+port+"}],\"Udp\":[]}"),revision);
        var before=Bundle(19000); var after=Bundle(19001);
        using var key=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var privatePem=key.ExportPkcs8PrivateKeyPem(); var publicPem=key.ExportSubjectPublicKeyInfoPem();
        var pinned=new Dictionary<string,string>{{FleetConfigSignature.KeyIdFromPublicKey(publicPem),publicPem}};
        const string id="rollout_0123456789ABCDEF01234567";
        const string node="gateway-1";
        long now=DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var signed=AdcDeploymentAuthorization.Sign(privatePem,id,node,before,after,1,now+120);
        Must(AdcDeploymentAuthorization.Verify(pinned,id,node,before,after,signed,now),"target-bound signature valid");
        Must(!AdcDeploymentAuthorization.Verify(pinned,id,"gateway-2",before,after,signed,now),"wrong target rejected");
        Must(!AdcDeploymentAuthorization.Verify(pinned,id,node,before,Bundle(19001,"{ }"),signed,now),"exact gateway byte tamper rejected");
        Must(!AdcDeploymentAuthorization.Verify(pinned,id,node,before,after,signed with {Sequence=2},now),"sequence tamper rejected");
        Must(!AdcDeploymentAuthorization.Verify(pinned,id,node,before,after,signed,now+121),"expired authorization rejected");
        var fourBefore=new AdcDeploymentBundle(before.PlanBytes(),before.GatewayBytes(),before.L4Bytes(),revision,
            Encoding.UTF8.GetBytes("{\"port\":19000}"));
        var fourAfter=new AdcDeploymentBundle(after.PlanBytes(),after.GatewayBytes(),after.L4Bytes(),revision,
            Encoding.UTF8.GetBytes("{\"port\":19001}"));
        var fourSigned=AdcDeploymentAuthorization.Sign(privatePem,id,node,fourBefore,fourAfter,1,now+120);
        Must(AdcDeploymentAuthorization.Verify(pinned,id,node,fourBefore,fourAfter,fourSigned,now),"four-file exact signed authorization valid");
        var tampered=new AdcDeploymentBundle(after.PlanBytes(),after.GatewayBytes(),after.L4Bytes(),revision,
            Encoding.UTF8.GetBytes("{ \"port\":19001}"));
        Must(!AdcDeploymentAuthorization.Verify(pinned,id,node,fourBefore,tampered,fourSigned,now),
            "fourth-file exact-byte tamper refused");
        Must(!AdcDeploymentAuthorization.Verify(pinned,id,node,fourBefore,after,fourSigned,now),
            "fourth-file omission refused");
        var clone=after.GatewayBytes(); clone[0]=0;
        Must(AdcDeploymentAuthorization.Verify(pinned,id,node,before,after,signed,now),"bundle bytes cannot be mutated via accessor");
        var dir=Path.Combine(Path.GetTempPath(),"adc-coordinator-"+Guid.NewGuid().ToString("N"));
        var root=dir;
        if (OperatingSystem.IsWindows())
        {
            dir=Path.Combine(root,"ControlPlane");
            WindowsStateProtection.InitializeStateDirectory(root,dir);
        }
        else Directory.CreateDirectory(dir,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute);
        try
        {
            var runtime=new Fixture(before);
            var journal=new AdcDeploymentJournal(dir);
            var backups=new AdcDeploymentBackupStore(dir);
            var coordinator=new AdcDeploymentCoordinator(journal,backups,runtime,node,pinned);
            Reject(()=>coordinator.Deploy(id,before,after,[],signed with {Sequence=2}),"invalid signature refuses mutation");
            Must(runtime.Acquisitions==0 && runtime.Restarts==0 && !Directory.EnumerateFiles(dir,"rollout_*.json").Any() && journal.Read() is null,"invalid grant leaves no side effects");
            runtime.FailCandidate=true; runtime.ThrowUnreadyObservation=true;
            Reject(()=>coordinator.Deploy(id,before,after,[],signed),"candidate failure reported despite successful rollback");
            Must(journal.Read()?.Phase==Phase.RolledBack && runtime.Active.Identity==before.Identity &&
                runtime.Ready && runtime.Restarts==2,"partial apply compensated to exact prior state");
            var second="rollout_1123456789ABCDEF01234567";
            var signed2=AdcDeploymentAuthorization.Sign(privatePem,second,node,before,after,2,now+120);
            runtime.FailRollback=true;
            Reject(()=>coordinator.Deploy(second,before,after,[],signed2),"rollback failure reported");
            Must(journal.Read()?.Phase==Phase.RollingBack && !runtime.Ready,"failed rollback remains unresolved");
            runtime.FailRollback=false; runtime.FailCandidate=false;
            coordinator=new AdcDeploymentCoordinator(new AdcDeploymentJournal(dir),new AdcDeploymentBackupStore(dir),runtime,node,pinned);
            Must(coordinator.Recover(second,2).Phase==Phase.RolledBack && runtime.Ready,"reopened coordinator recovers incomplete intent");
            var third="rollout_2123456789ABCDEF01234567";
            var signed3=AdcDeploymentAuthorization.Sign(privatePem,third,node,before,after,3,now+120);
            runtime.FailCandidate=true;runtime.LoseAuthorityOnCandidate=true;
            int priorRestarts=runtime.Restarts;
            Reject(()=>coordinator.Deploy(third,before,after,[],signed3),"lost authority prevents compensation");
            Must(journal.Read()?.Phase==Phase.RollingBack && runtime.Restarts==priorRestarts+1,
                "lost authority retains unresolved intent without rollback mutation");
            runtime.AuthorityLost=false;runtime.LoseAuthorityOnCandidate=false;runtime.FailCandidate=false;
            Must(coordinator.Recover(third,3).Phase==Phase.RolledBack&&runtime.Ready,"restored authority permits verified compensation");
            var fourth="rollout_3123456789ABCDEF01234567";
            var signed4=AdcDeploymentAuthorization.Sign(privatePem,fourth,node,before,after,4,now+120);
            Must(coordinator.Deploy(fourth,before,after,[],signed4).Phase==Phase.Committed &&
                runtime.Active.Identity==after.Identity && runtime.Ready,"verified new snapshot commits");
            Reject(()=>coordinator.Deploy(fourth,before,after,[],signed4),"replayed or stale deployment refused");
            var fifth="rollout_4123456789ABCDEF01234567";
            int mutations=runtime.Restarts;
            runtime.Ready=false;
            Reject(()=>coordinator.Recover(fifth,5,()=>(after,before),[]),"no-intent recovery refuses unready baseline");
            Must(journal.Read()?.Transaction==fourth&&runtime.Restarts==mutations,"unready recovery preserves previous terminal journal and files");
            runtime.Ready=true;
            Must(coordinator.Recover(fifth,5,()=>(after,before),[]).Phase==Phase.RolledBack &&
                runtime.Active.Identity==after.Identity&&runtime.Restarts==mutations,
                "verified no-dispatch recovery records rollback without service or file mutation");
            Must(!runtime.Held,"authority released on all paths");
            // Use independent four-file history: enrollment never mutates
            // service or routing files and cannot skip prior terminal history.
            var enrollmentDir=Path.Combine(dir,"enrollment");
            if(OperatingSystem.IsWindows())WindowsStateProtection.CreateNewOfflinePrivateDirectory(enrollmentDir);
            else Directory.CreateDirectory(enrollmentDir,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute);
            var enrollmentJournal=new AdcDeploymentJournal(enrollmentDir);
            var enrollmentRuntime=new Fixture(fourBefore);
            var enrollmentCoordinator=new AdcDeploymentCoordinator(enrollmentJournal,new AdcDeploymentBackupStore(enrollmentDir),
                enrollmentRuntime,node,pinned);
            var seedGrant=AdcDeploymentAuthorization.Sign(privatePem,id,node,fourBefore,fourAfter,1,now+120);
            Must(enrollmentCoordinator.Deploy(id,fourBefore,fourAfter,[],seedGrant).Phase==Phase.Committed,
                "four-file history established");
            var old=enrollmentJournal.Read();
            var enrolled=new AdcDeploymentBundle(fourAfter.PlanBytes(),fourAfter.GatewayBytes(),fourAfter.L4Bytes(),
                revision,fourAfter.GatewayListenerSettingsBytes(),Encoding.UTF8.GetBytes("{}"),Encoding.UTF8.GetBytes("{ }"));
            var enrollGrant=AdcDeploymentAuthorization.Sign(privatePem,second,node,fourAfter,enrolled,2,now+120);
            enrollmentRuntime.Active=enrolled;
            enrollmentRuntime.Ready=false;
            int changes=enrollmentRuntime.Restarts;
            Reject(()=>enrollmentCoordinator.Enroll(second,fourAfter,enrolled,enrollGrant),"unready enrollment refused");
            Must(enrollmentJournal.Read()==old&&enrollmentRuntime.Restarts==changes,"refusal preserves prior history and files");
            enrollmentRuntime.Ready=true;
            Reject(()=>enrollmentCoordinator.Enroll(second,fourAfter,enrolled,enrollGrant with {Sequence=3}),"enrollment sequence tamper refused");
            var enrolledState=enrollmentCoordinator.Enroll(second,fourAfter,enrolled,enrollGrant);
            Must(enrolledState.Schema==5&&enrolledState.Phase==Phase.Committed&&enrollmentRuntime.Restarts==changes&&
                File.Exists(Path.Combine(enrollmentDir,"adc-pre-enrollment-"+second+".json")),
                "signed enrollment archives prior journal without restarting services");
            Must(new AdcDeploymentJournal(enrollmentDir).Read()==enrolledState,"enrollment terminal survives reopen");
            var rotated=new AdcDeploymentBundle(enrolled.PlanBytes(),enrolled.GatewayBytes(),enrolled.L4Bytes(),
                revision,enrolled.GatewayListenerSettingsBytes(),Encoding.UTF8.GetBytes("{\"new\":true}"),Encoding.UTF8.GetBytes("{ }"));
            var rotationGrant=AdcDeploymentAuthorization.Sign(privatePem,third,node,enrolled,rotated,3,now+120);
            Must(enrollmentCoordinator.Deploy(third,enrolled,rotated,[],rotationGrant).Schema==4,
                "authority rotation continues exact enrolled history");
        }
        finally { Directory.Delete(root,true); }
    }
}
