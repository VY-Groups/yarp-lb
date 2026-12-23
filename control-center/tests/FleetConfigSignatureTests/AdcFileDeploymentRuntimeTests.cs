using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Security.AccessControl;
using Phase=AdcDeploymentJournal.Phase;

internal static class AdcFileDeploymentRuntimeTests
{
    // Tests actual protected files and coordinator recovery. Service controls
    // here are deliberately a fault-injection double, not native OS evidence.
    private sealed class Host(string manifest,string gateway,string l4,string revision) : IAdcHostLifecycle
    {
        internal bool Held, Gateway=true, L4=true, FailGatewayOnce;
        internal Action? OnFailedGateway;
        internal readonly List<string> Calls=[];
        private sealed class Lease(Host owner):IDisposable { public void Dispose()=>owner.Held=false; }
        public IDisposable AcquireAuthority()
        {
            if(Held) throw new InvalidOperationException("competing authority");
            Held=true; return new Lease(this);
        }
        public void RequireAuthority() { if(!Held) throw new InvalidOperationException("no authority"); }
        public string ReadApprovedRevision() { RequireAuthority(); return revision; }
        public void ValidateShippingConfigurations(AdcDeploymentBundle b) { RequireAuthority(); }
        public bool GatewayStopped()=>!Gateway;
        public bool L4Stopped()=>!L4;
        public void StopGateway() { RequireAuthority(); Calls.Add("stop-gateway"); Gateway=false; }
        public void StopL4() { RequireAuthority(); Calls.Add("stop-l4"); L4=false; }
        public void StartL4() { RequireAuthority(); Calls.Add("start-l4"); L4=true; }
        public void StartGateway()
        {
            RequireAuthority(); Calls.Add("start-gateway");
            if(FailGatewayOnce)
            {
                FailGatewayOnce=false;
                // Simulate a partial, malformed write while candidate starts.
                File.WriteAllText(l4,"{broken");
                OnFailedGateway?.Invoke();
                throw new InvalidOperationException("candidate gateway failed after L4 start");
            }
            Gateway=true;
        }
        public (bool GatewayReady,bool L4Ready) Probe(AdcDeploymentBundle b)
        { RequireAuthority(); return (Gateway,L4); }
    }
    internal static void Run()
    {
        static void Must(bool ok,string label)
        {
            if(!ok) throw new Exception("FAIL: "+label);
            Console.WriteLine("PASS: "+label);
        }
        var root=Path.Combine(Path.GetTempPath(),"adc-file-runtime-"+Guid.NewGuid().ToString("N"));
        var dir=root;
        if(OperatingSystem.IsWindows())
        {
            dir=Path.Combine(root,"ControlPlane");
            WindowsStateProtection.InitializeStateDirectory(root,dir);
        }
        else Directory.CreateDirectory(dir,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute);
        try
        {
            var plan=Path.Combine(dir,"manifest.json");
            var gateway=Path.Combine(dir,"gateway.json");
            var l4=Path.Combine(dir,"l4.json");
            var settings=Path.Combine(dir,"listeners.json");
            var revision=new string('A',64);
            var rows=new AdcListenerPlan.Entry[]{
                new("gateway-http","127.0.0.1",18080,"HTTP"),new("gateway-https","127.0.0.1",18443,"HTTPS"),
                new("gateway-admin","127.0.0.2",19443,"ADMIN"),new("gateway-metrics","127.0.0.2",19444,"METRICS")};
            AdcDeploymentBundle Make(int port)=>new(
                JsonSerializer.SerializeToUtf8Bytes(new AdcListenerPlan.Document(1,[..rows,new("tcp","127.0.0.1",port,"TCP")]),
                    new JsonSerializerOptions(JsonSerializerDefaults.Web){WriteIndented=true}),
                Encoding.UTF8.GetBytes("{ \"port\" : "+port+" }\n"),
                Encoding.UTF8.GetBytes("{\"Tcp\":[{\"Name\":\"tcp\",\"ListenHost\":\"127.0.0.1\",\"ListenPort\":"+port+"}],\"Udp\":[]}"),revision,Encoding.UTF8.GetBytes("{\"testListenerPort\":"+port+"}"));
            var before=Make(19000); var after=Make(19001);
            void Seed(string path,byte[] data)
            {
                File.WriteAllBytes(path,data);
                if(OperatingSystem.IsLinux()) File.SetUnixFileMode(path,UnixFileMode.UserRead|UnixFileMode.UserWrite);
            }
            Seed(plan,before.PlanBytes()); Seed(gateway,before.GatewayBytes()); Seed(l4,before.L4Bytes());
            Seed(settings,before.GatewayListenerSettingsBytes()!);
            string Security(string path) => OperatingSystem.IsWindows()
                ? new FileInfo(path).GetAccessControl(AccessControlSections.Access|AccessControlSections.Owner|AccessControlSections.Group)
                    .GetSecurityDescriptorSddlForm(AccessControlSections.Access|AccessControlSections.Owner|AccessControlSections.Group)
                : File.GetUnixFileMode(path).ToString();
            var security=new[]{plan,gateway,l4,settings}.Select(Security).ToArray();
            var host=new Host(plan,gateway,l4,revision);
            var runtime=new AdcFileDeploymentRuntime(host,plan,gateway,l4,settings);
            var journal=new AdcDeploymentJournal(dir);
            var backups=new AdcDeploymentBackupStore(dir);
            using var key=ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var pub=key.ExportSubjectPublicKeyInfoPem();
            var pinned=new Dictionary<string,string>{{FleetConfigSignature.KeyIdFromPublicKey(pub),pub}};
            var coordinator=new AdcDeploymentCoordinator(journal,backups,runtime,"node",pinned);
            string id="rollout_0123456789ABCDEF01234567";
            var grant=AdcDeploymentAuthorization.Sign(key.ExportPkcs8PrivateKeyPem(),id,"node",before,after,1,
                DateTimeOffset.UtcNow.ToUnixTimeSeconds()+120);
            host.FailGatewayOnce=true;
            bool rejected=false;
            try { coordinator.Deploy(id,before,after,[],grant); }
            catch(InvalidOperationException) { rejected=true; }
            Must(rejected && journal.Read()?.Phase==Phase.RolledBack,
                "malformed partial application automatically restores from protected archive");
            Must(File.ReadAllBytes(plan).SequenceEqual(before.PlanBytes()) &&
                File.ReadAllBytes(gateway).SequenceEqual(before.GatewayBytes()) &&
                File.ReadAllBytes(l4).SequenceEqual(before.L4Bytes()) &&
                File.ReadAllBytes(settings).SequenceEqual(before.GatewayListenerSettingsBytes()!),"all four active files restored byte-for-byte");
            Must(journal.Read()?.Schema==3,"four-file rollback uses schema 3 journal");
            Must(security.SequenceEqual(new[]{plan,gateway,l4,settings}.Select(Security)),"active file security metadata preserved");
            Must(host.Calls.SequenceEqual(new[]{"stop-gateway","stop-l4","start-l4","start-gateway",
                "stop-gateway","stop-l4","start-l4","start-gateway"}),"both services stopped before forward and rollback restart");
            id="rollout_1123456789ABCDEF01234567";
            grant=AdcDeploymentAuthorization.Sign(key.ExportPkcs8PrivateKeyPem(),id,"node",before,after,2,
                DateTimeOffset.UtcNow.ToUnixTimeSeconds()+120);
            Must(coordinator.Deploy(id,before,after,[],grant).Phase==Phase.Committed &&
                File.ReadAllBytes(l4).SequenceEqual(after.L4Bytes()) &&
                File.ReadAllBytes(settings).SequenceEqual(after.GatewayListenerSettingsBytes()!),"successful deployment commits independently read four active files");
            Must(security.SequenceEqual(new[]{plan,gateway,l4,settings}.Select(Security)),"successful replacement preserves security metadata");

            // Independent journal: a legacy four-file history must not be
            // silently promoted to an authority-bearing history.
            var rotationJournal=Path.Combine(dir,"rotation-journal");
            if(OperatingSystem.IsWindows())WindowsStateProtection.CreateNewOfflinePrivateDirectory(rotationJournal);
            else Directory.CreateDirectory(rotationJournal,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute);
            byte[] A(string marker)=>Encoding.UTF8.GetBytes("{\"fixture\":\""+marker+"\"}");
            var oldGw=A("gateway-before");var oldL4=A("l4-before");
            var newGw=A("gateway-after");var newL4=A("l4-after");
            AdcDeploymentBundle WithAuthority(byte[] g,byte[] l)=>new(after.PlanBytes(),after.GatewayBytes(),after.L4Bytes(),
                revision,after.GatewayListenerSettingsBytes(),g,l);
            var legacyJson=System.Text.Json.Nodes.JsonNode.Parse(JsonSerializer.Serialize(after.Identity))!.AsObject();
            Must(!legacyJson.ContainsKey("GatewayAuthoritySha256")&&!legacyJson.ContainsKey("L4AuthoritySha256")&&
                !legacyJson.ContainsKey("HasPersistence"),"legacy signed identity serialization unchanged");
            var rotationBefore=WithAuthority(oldGw,oldL4);
            var rotationAfter=WithAuthority(newGw,newL4);
            Must(AdcDeploymentJournal.IsReversibleChange(rotationBefore.Identity,rotationAfter.Identity),
                "same-route authority-only change is reversible");
            Must(!AdcDeploymentJournal.IsReversibleChange(after.Identity,rotationAfter.Identity),
                "legacy history cannot silently enroll authority");
            var authorityFiles=AdcPersistenceDeploymentFiles.PrivateFixture(dir);
            var authorityPaths=authorityFiles.Paths;
            Seed(authorityPaths[0],oldGw);Seed(authorityPaths[1],Encoding.ASCII.GetBytes(rotationBefore.Identity.GatewayAuthoritySha256!));
            Seed(authorityPaths[2],oldL4);Seed(authorityPaths[3],Encoding.ASCII.GetBytes(rotationBefore.Identity.L4AuthoritySha256!));
            var authoritySecurity=authorityPaths.Select(Security).ToArray();
            runtime=new AdcFileDeploymentRuntime(host,plan,gateway,l4,settings,persistence:authorityFiles);
            journal=new AdcDeploymentJournal(rotationJournal);
            backups=new AdcDeploymentBackupStore(rotationJournal);
            coordinator=new AdcDeploymentCoordinator(journal,backups,runtime,"node",pinned);
            id="rollout_2123456789ABCDEF01234567";
            grant=AdcDeploymentAuthorization.Sign(key.ExportPkcs8PrivateKeyPem(),id,"node",rotationBefore,rotationAfter,1,
                DateTimeOffset.UtcNow.ToUnixTimeSeconds()+120);
            Must(!AdcDeploymentAuthorization.Verify(pinned,id,"node",rotationBefore,WithAuthority(newGw,oldL4),grant,
                DateTimeOffset.UtcNow.ToUnixTimeSeconds()),"signed grant rejects authority substitution");
            Must(!AdcDeploymentAuthorization.Verify(pinned,id,"node",rotationBefore,after,grant,
                DateTimeOffset.UtcNow.ToUnixTimeSeconds()),"signed grant rejects authority omission");
            host.FailGatewayOnce=true;
            host.OnFailedGateway=()=>File.WriteAllText(authorityPaths[3],"partial-pin");
            rejected=false;
            try{coordinator.Deploy(id,rotationBefore,rotationAfter,[],grant);}
            catch(InvalidOperationException){rejected=true;}
            host.OnFailedGateway=null;
            Must(rejected&&journal.Read() is {Schema:4,Phase:Phase.RolledBack}&&
                File.ReadAllBytes(authorityPaths[0]).SequenceEqual(oldGw)&&File.ReadAllBytes(authorityPaths[2]).SequenceEqual(oldL4)&&
                File.ReadAllText(authorityPaths[1])==rotationBefore.Identity.GatewayAuthoritySha256&&
                File.ReadAllText(authorityPaths[3])==rotationBefore.Identity.L4AuthoritySha256,
                "failed activation restores both authorities and pins from durable archive");
            var reopened=new AdcDeploymentBackupStore(rotationJournal).Load(id,1,rotationBefore.Identity);
            Must(reopened.GatewayAuthorityBytes()!.SequenceEqual(oldGw)&&reopened.L4AuthorityBytes()!.SequenceEqual(oldL4),
                "authority rollback archive survives reopen");
            id="rollout_3123456789ABCDEF01234567";
            grant=AdcDeploymentAuthorization.Sign(key.ExportPkcs8PrivateKeyPem(),id,"node",rotationBefore,rotationAfter,2,
                DateTimeOffset.UtcNow.ToUnixTimeSeconds()+120);
            Must(coordinator.Deploy(id,rotationBefore,rotationAfter,[],grant).Phase==Phase.Committed&&
                File.ReadAllBytes(authorityPaths[0]).SequenceEqual(newGw)&&File.ReadAllBytes(authorityPaths[2]).SequenceEqual(newL4)&&
                journal.Read()?.Evidence?.Snapshot==rotationAfter.Identity,"authority-only signed transaction commits exact observed snapshot");
            Must(authoritySecurity.SequenceEqual(authorityPaths.Select(Security)),"rotation preserves authority security metadata");
            // Simulate a controller interruption after durable Applying and
            // one file write; a new coordinator must recover using only the
            // original archive, never the interrupted candidate.
            id="rollout_4123456789ABCDEF01234567";
            journal.Begin(id,3,rotationAfter.Plan,rotationBefore.Plan,[],rotationAfter.Identity,rotationBefore.Identity);
            backups.Store(id,3,rotationAfter);
            journal.Advance(id,3,Phase.Prepared,Phase.Applying);
            File.WriteAllBytes(authorityPaths[0],oldGw);
            var archivePath=Path.Combine(rotationJournal,id+"-3.json");
            var originalArchive=File.ReadAllBytes(archivePath);
            var archive=System.Text.Json.Nodes.JsonNode.Parse(originalArchive)!.AsObject();
            archive["gatewayAuthority"]=Convert.ToBase64String(oldGw);
            File.WriteAllText(archivePath,archive.ToJsonString());
            coordinator=new AdcDeploymentCoordinator(new AdcDeploymentJournal(rotationJournal),
                new AdcDeploymentBackupStore(rotationJournal),runtime,"node",pinned);
            rejected=false;
            try{coordinator.Recover(id,3);}
            catch(InvalidDataException){rejected=true;}
            Must(rejected&&journal.Read()?.Phase==Phase.RollingBack&&
                File.ReadAllBytes(authorityPaths[0]).SequenceEqual(oldGw),
                "tampered authority backup refuses compensation and preserves unresolved intent");
            File.WriteAllBytes(archivePath,originalArchive);
            Must(coordinator.Recover(id,3).Phase==Phase.RolledBack&&
                File.ReadAllBytes(authorityPaths[0]).SequenceEqual(newGw)&&
                File.ReadAllBytes(authorityPaths[2]).SequenceEqual(newL4)&&
                File.ReadAllText(authorityPaths[1])==rotationAfter.Identity.GatewayAuthoritySha256&&
                File.ReadAllText(authorityPaths[3])==rotationAfter.Identity.L4AuthoritySha256,
                "reopened coordinator compensates interrupted authority write from exact archive");
            Must(authoritySecurity.SequenceEqual(authorityPaths.Select(Security)),"interrupted rotation recovery preserves ACLs");

            var splitDir=Path.Combine(dir,"split-journal");
            if(OperatingSystem.IsWindows())WindowsStateProtection.CreateNewOfflinePrivateDirectory(splitDir);
            else Directory.CreateDirectory(splitDir,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute);
            var credentials=new[]{AdcRedisCredentialVerifier.Create(),AdcRedisCredentialVerifier.Create(),
                AdcRedisCredentialVerifier.Create(),AdcRedisCredentialVerifier.Create()};
            try
            {
                byte[] Settings(int i)=>JsonSerializer.SerializeToUtf8Bytes(new {
                    redisCredentialSaltBase64=credentials[i].Salt,
                    redisCredentialVerifierBase64=credentials[i].Verifier });
                AdcDeploymentBundle Split(int i)=>new(before.PlanBytes(),before.GatewayBytes(),before.L4Bytes(),
                    revision,before.GatewayListenerSettingsBytes(),Settings(i),Settings(i+1),
                    credentials[i].Credential,credentials[i+1].Credential);
                var first=Split(0);var second=Split(2);
                var files=AdcPersistenceDeploymentFiles.PrivateFixture(splitDir,includeCredentials:true);
                var paths=files.Paths;
                Seed(paths[0],Settings(0));Seed(paths[1],Encoding.ASCII.GetBytes(first.Identity.GatewayAuthoritySha256!));
                Seed(paths[2],Settings(1));Seed(paths[3],Encoding.ASCII.GetBytes(first.Identity.L4AuthoritySha256!));
                Seed(paths[4],credentials[0].Credential);Seed(paths[5],credentials[1].Credential);
                Seed(plan,first.PlanBytes());Seed(gateway,first.GatewayBytes());Seed(l4,first.L4Bytes());
                Seed(settings,first.GatewayListenerSettingsBytes()!);
                var splitJournal=new AdcDeploymentJournal(splitDir);
                var splitRuntime=new AdcFileDeploymentRuntime(host,plan,gateway,l4,settings,persistence:files);
                var splitCoordinator=new AdcDeploymentCoordinator(splitJournal,new AdcDeploymentBackupStore(splitDir),splitRuntime,"node",pinned);
                const string splitId="rollout_5123456789ABCDEF01234567";
                var splitGrant=AdcDeploymentAuthorization.Sign(key.ExportPkcs8PrivateKeyPem(),splitId,"node",first,second,1,
                    DateTimeOffset.UtcNow.ToUnixTimeSeconds()+120);
                host.FailGatewayOnce=true;
                rejected=false;
                try{splitCoordinator.Deploy(splitId,first,second,[],splitGrant);}
                catch(InvalidOperationException){rejected=true;}
                Must(rejected&&splitJournal.Read()?.Phase==Phase.RolledBack&&
                    File.ReadAllBytes(paths[4]).SequenceEqual(credentials[0].Credential)&&
                    File.ReadAllBytes(paths[5]).SequenceEqual(credentials[1].Credential),
                    "signed credential rotation failure restores both role credentials");
                const string interrupted="rollout_6123456789ABCDEF01234567";
                splitJournal.Begin(interrupted,2,first.Plan,second.Plan,[],first.Identity,second.Identity);
                new AdcDeploymentBackupStore(splitDir).Store(interrupted,2,first);
                splitJournal.Advance(interrupted,2,Phase.Prepared,Phase.Applying);
                Seed(paths[4],credentials[2].Credential);
                var recovery=new AdcDeploymentCoordinator(new AdcDeploymentJournal(splitDir),
                    new AdcDeploymentBackupStore(splitDir),splitRuntime,"node",pinned);
                Must(recovery.Recover(interrupted,2).Phase==Phase.RolledBack&&
                    File.ReadAllBytes(paths[4]).SequenceEqual(credentials[0].Credential)&&
                    File.ReadAllBytes(paths[5]).SequenceEqual(credentials[1].Credential),
                    "interrupted credential publication recovers original protected pair");
            }
            finally
            {
                foreach(var credential in credentials)CryptographicOperations.ZeroMemory(credential.Credential);
            }
        }
        finally { Directory.Delete(root,true); }
    }
}
