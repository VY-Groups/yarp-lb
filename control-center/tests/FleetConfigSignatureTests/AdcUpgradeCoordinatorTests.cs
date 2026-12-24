// Fault-injection coverage of the transaction core, not native acceptance.
internal static class AdcUpgradeCoordinatorTests
{
    private sealed class Runtime(AdcUpgradeCoordinator.Intent intent):IAdcUpgradeRuntime
    {
        internal string Source=intent.PreviousSource;
        internal AdcDeploymentJournal.Snapshot Configuration=intent.Before;
        internal bool Running=true,Authority=true,FailArchive,FailRollback,LoseAuthority;
        internal string? Fail;
        internal int Mutations;
        internal Action<AdcDeploymentJournal.Snapshot>? ReplaceAuthorityFiles;
        internal Action? VerifyArchive;
        internal Action? VerifyAuthorityFiles;
        internal void Fault(string point)
        {
            if(Fail!=point)return;
            Fail=null;
            if(LoseAuthority)Authority=false;
            throw new IOException("Injected failure "+point);
        }
        public void VerifyPrepared(string previous,string target,AdcDeploymentJournal.Snapshot before,AdcDeploymentJournal.Snapshot after)
        {
            RequireAuthority();
            if(FailArchive||previous!=intent.PreviousSource||target!=intent.TargetSource||before!=intent.Before||after!=intent.After)
                throw new InvalidDataException("Invalid archive.");
            VerifyArchive?.Invoke();
        }
        public void RequireAuthority(){if(!Authority)throw new InvalidOperationException("Fence lost.");}
        public void StopAndInhibitBoth(){RequireAuthority();Mutations++;Running=false;Fault("stop");}
        public void VerifyStoppedAndInhibited(){RequireAuthority();if(Running)throw new InvalidOperationException("Running.");}
        public void SelectRelease(string desired,string other)
        {
            VerifyStoppedAndInhibited();Mutations++;
            if(FailRollback&&desired==intent.PreviousSource)throw new IOException("Rollback unavailable.");
            if(Source!=desired&&Source!=other)throw new InvalidDataException("Unexpected release.");
            Source=desired;Fault("exchange");
        }
        public void RestoreOrMigrateConfiguration(AdcDeploymentJournal.Snapshot desired)
        {
            VerifyStoppedAndInhibited();Mutations++;
            ReplaceAuthorityFiles?.Invoke(desired);
            Configuration=desired;Fault("configuration");
        }
        public void RestoreApprovedStartupAndStart(){RequireAuthority();Mutations++;Running=true;Fault("start");}
        public AdcUpgradeObservation Observe()
        {
            RequireAuthority();
            VerifyAuthorityFiles?.Invoke();
            if(Source==intent.TargetSource&&Fail=="readiness"){Fail=null;return new(Source,Configuration,false,true);}
            return new(Source,Configuration,Running,Running);
        }
    }
    private static void Must(bool ok,string label){if(!ok)throw new InvalidOperationException("Upgrade test: "+label);}
    private static void Refused(Action action)
    {
        try{action();}catch(Exception e) when(e is InvalidOperationException or IOException or AggregateException or InvalidDataException){return;}
        throw new InvalidOperationException("Expected upgrade refusal.");
    }
    internal static void Run()
    {
        if(!OperatingSystem.IsWindows()&&!OperatingSystem.IsLinux())return;
        var root=Path.Combine(Path.GetTempPath(),"adc-upgrade-tests-"+Guid.NewGuid().ToString("N"));
        var dir=root;
        if(OperatingSystem.IsWindows()){dir=Path.Combine(root,"ControlPlane");WindowsStateProtection.InitializeStateDirectory(root,dir);}
        else Directory.CreateDirectory(dir,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute);
        try
        {
            string D(char c)=>new(c,64);
            var before=new AdcDeploymentJournal.Snapshot(D('A'),D('B'),D('C'),D('D'),D('E'),D('F'));
            var after=before with {GatewayConfigSha256=D('9')};
            AdcUpgradeCoordinator.Intent NewIntent()=>new("rollout_"+Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(12)),1,
                D('1'),D('2'),new string('a',40),new string('b',40),before,after);
            var intent=NewIntent();var runtime=new Runtime(intent);var coordinator=new AdcUpgradeCoordinator(dir,intent,runtime);
            Must(coordinator.Run().Phase==AdcUpgradeCoordinator.Phase.Committed,"commit exact release/config");
            var mutations=runtime.Mutations;
            Must(coordinator.Recover().Phase==AdcUpgradeCoordinator.Phase.Committed&&runtime.Mutations==mutations,"terminal recovery does not mutate");
            Refused(()=>coordinator.Run());
            foreach(var point in new[]{"stop","exchange","configuration","start","readiness"})
            {
                intent=NewIntent();runtime=new Runtime(intent){Fail=point};
                coordinator=new(dir,intent,runtime);
                var rolledBack=coordinator.Run();
                Must(rolledBack.Phase==AdcUpgradeCoordinator.Phase.RolledBack&&coordinator.Read()==rolledBack&&
                    rolledBack.Evidence is {GatewayReady:true,L4Ready:true}&&
                    rolledBack.Evidence.Source==intent.PreviousSource&&rolledBack.Evidence.Configuration==before&&
                    runtime.Source==intent.PreviousSource&&runtime.Configuration==before&&runtime.Running,
                    "restores both exact release and configuration after "+point);
            }
            intent=NewIntent();runtime=new Runtime(intent){Fail="configuration",LoseAuthority=true};
            coordinator=new(dir,intent,runtime);Refused(()=>coordinator.Run());
            Must(coordinator.Read()?.Phase==AdcUpgradeCoordinator.Phase.Applying&&!runtime.Running,"lost fence retains intent");
            mutations=runtime.Mutations;Refused(()=>coordinator.Recover());
            Must(runtime.Mutations==mutations,"no mutation without authority");
            runtime.Authority=true;
            Must(coordinator.Recover().Phase==AdcUpgradeCoordinator.Phase.RolledBack,"original fence recovery");
            intent=NewIntent();runtime=new Runtime(intent){Fail="start",FailRollback=true};
            coordinator=new(dir,intent,runtime);Refused(()=>coordinator.Run());
            Must(coordinator.Read()?.Phase==AdcUpgradeCoordinator.Phase.RollingBack,"failed compensation remains unresolved");
            runtime.FailRollback=false;
            Must(coordinator.Recover().Phase==AdcUpgradeCoordinator.Phase.RolledBack,"retry compensation only");
            intent=NewIntent();runtime=new Runtime(intent){FailArchive=true};
            coordinator=new(dir,intent,runtime);Refused(()=>coordinator.Run());
            Must(coordinator.Read() is null&&runtime.Mutations==0,"invalid preparation never dispatches");
            intent=NewIntent();runtime=new Runtime(intent);
            coordinator=new(dir,intent,runtime);
            Must(coordinator.RecoverUndispatched().Phase==AdcUpgradeCoordinator.Phase.RolledBack&&runtime.Mutations==0,
                "unchanged original baseline resolves pre-dispatch fence recovery without mutation");
            intent=NewIntent();runtime=new Runtime(intent){Source=intent.TargetSource};
            coordinator=new(dir,intent,runtime);Refused(()=>coordinator.RecoverUndispatched());
            Must(coordinator.Read() is null&&runtime.Mutations==0,"changed pre-dispatch baseline refuses recovery");
            // Simulated identity changes test the gate only. Positive native
            // reboot acceptance must use real OS identities on a disposable VM.
            string boot=D('A');
            intent=NewIntent();runtime=new Runtime(intent);
            coordinator=new(dir,intent,runtime,()=>boot);
            var committed=coordinator.Run();
            Must(committed.DispatchBootIdentity==boot,"dispatch pins boot identity");
            Refused(()=>coordinator.VerifyAfterReboot());
            mutations=runtime.Mutations;
            boot=D('B');
            coordinator=new(dir,intent,runtime,()=>boot);
            Must(coordinator.VerifyAfterReboot()==(D('A'),D('B'))&&runtime.Mutations==mutations&&coordinator.Read()==committed,
                "changed boot proof is read-only and preserves dispatch evidence");
            runtime.Source=intent.PreviousSource;
            Refused(()=>coordinator.VerifyAfterReboot());
            intent=NewIntent();runtime=new Runtime(intent){Fail="configuration",LoseAuthority=true};
            boot=D('A');coordinator=new(dir,intent,runtime,()=>boot);Refused(()=>coordinator.Run());
            runtime.Authority=true;Refused(()=>coordinator.RequireChangedBoot());
            boot=D('B');coordinator=new(dir,intent,runtime,()=>boot);
            Must(coordinator.RequireChangedBoot().Receipt.Phase==AdcUpgradeCoordinator.Phase.Applying,
                "original unresolved dispatch survives simulated reboot");
            Must(coordinator.Recover().Phase==AdcUpgradeCoordinator.Phase.RolledBack&&coordinator.Read()?.DispatchBootIdentity==D('A'),
                "original dispatch boot identity survives rollback recovery");
            // Separate authority-bound binary exchange: exact paired
            // snapshot is retained across each failure and reboot proof.
            var pairedBefore=before with {GatewayAuthoritySha256=D('7'),L4AuthoritySha256=D('8')};
            var pairedAfter=after with {GatewayAuthoritySha256=D('7'),L4AuthoritySha256=D('8')};
            AdcUpgradeCoordinator.Intent PairedIntent()=>NewIntent() with {Before=pairedBefore,After=pairedAfter};
            foreach(var invalid in new[]{
                pairedAfter with {GatewayAuthoritySha256=null},
                pairedAfter with {L4AuthoritySha256=D('6')},
                after})
            {
                var badIntent=PairedIntent() with {After=invalid};
                Refused(()=>new AdcUpgradeCoordinator(dir,badIntent,new Runtime(badIntent)));
            }
            foreach(var point in new[]{"exchange","configuration","start","readiness"})
            {
                intent=PairedIntent();runtime=new Runtime(intent){Fail=point};
                boot=D('A');coordinator=new(dir,intent,runtime,()=>boot);
                var rolled=coordinator.Run();
                Must(rolled.Phase==AdcUpgradeCoordinator.Phase.RolledBack&&
                    rolled.Evidence?.Configuration==pairedBefore&&runtime.Configuration==pairedBefore&&
                    AdcDeploymentJournal.UpgradeBaseline(rolled).Schema==4,"paired rollback evidence "+point);
                boot=D('B');mutations=runtime.Mutations;
                Must(coordinator.VerifyAfterReboot()==(D('A'),D('B'))&&runtime.Mutations==mutations,
                    "paired rollback changed boot proof "+point);
                runtime.Configuration=pairedBefore with {L4AuthoritySha256=D('6')};
                Refused(()=>coordinator.VerifyAfterReboot());
            }
            intent=PairedIntent();runtime=new Runtime(intent);
            boot=D('A');coordinator=new(dir,intent,runtime,()=>boot);
            var pairedCommitted=coordinator.Run();
            Must(pairedCommitted.Evidence?.Configuration==pairedAfter&&
                AdcDeploymentJournal.UpgradeBaseline(pairedCommitted).Schema==4,"paired committed upgrade history");
            Refused(()=>coordinator.VerifyAfterReboot());
            boot=D('B');mutations=runtime.Mutations;
            Must(coordinator.VerifyAfterReboot()==(D('A'),D('B'))&&runtime.Mutations==mutations,
                "paired committed upgrade changed boot proof");
            runtime.Configuration=pairedAfter with {GatewayAuthoritySha256=D('6')};
            Refused(()=>coordinator.VerifyAfterReboot());
            var splitBefore=pairedBefore with {GatewayCredentialSha256=D('1'),L4CredentialSha256=D('2')};
            var splitAfter=pairedAfter with {GatewayCredentialSha256=D('1'),L4CredentialSha256=D('2')};
            AdcUpgradeCoordinator.RequireStablePersistence(splitBefore,splitAfter);
            foreach(var invalid in new[]{
                splitAfter with {GatewayCredentialSha256=null},
                splitAfter with {L4CredentialSha256=D('3')},
                splitAfter with {GatewayCredentialSha256="invalid"},
                pairedAfter})
                Refused(()=>AdcUpgradeCoordinator.RequireStablePersistence(splitBefore,invalid));
            Refused(()=>AdcUpgradeCoordinator.RequireStablePersistence(pairedBefore,splitAfter));
            Refused(()=>AdcUpgradeCoordinator.RequireStablePersistence(before with {GatewayCredentialSha256=D('1')},after));
            // Real private archive and authority file adapter with a
            // simulated binary exchange/service lifecycle. Corrupt the
            // first pin during application and prove compensation uses
            // the original archive, not the damaged active files.
            byte[] Bytes(string value)=>System.Text.Encoding.UTF8.GetBytes(value);
            var rows=new AdcListenerPlan.Entry[]{
                new("gateway-http","127.0.0.1",18080,"HTTP"),
                new("gateway-https","127.0.0.1",18443,"HTTPS"),
                new("gateway-admin","127.0.0.2",19443,"ADMIN"),
                new("gateway-metrics","127.0.0.2",19444,"METRICS"),
                new("tcp","127.0.0.1",19000,"TCP")};
            var plan=System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(new AdcListenerPlan.Document(1,rows),
                new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web));
            var l4=Bytes("{\"Tcp\":[{\"Name\":\"tcp\",\"ListenHost\":\"127.0.0.1\",\"ListenPort\":19000}],\"Udp\":[]}");
            var gatewaySecret=AdcRedisCredentialVerifier.Create();
            var l4Secret=AdcRedisCredentialVerifier.Create();
            byte[] Authority((byte[] Credential,string Salt,string Verifier) secret)=>
                System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(new {
                    redisCredentialSaltBase64=secret.Salt,redisCredentialVerifierBase64=secret.Verifier});
            var gwAuthority=Authority(gatewaySecret);var l4Authority=Authority(l4Secret);
            AdcDeploymentBundle Bundle(string marker)=>new(plan,Bytes("{\"fixture\":\""+marker+"\"}"),l4,D('D'),
                Bytes("{\"listener\":true}"),gwAuthority,l4Authority,gatewaySecret.Credential,l4Secret.Credential);
            var archiveBefore=Bundle("before");var archiveAfter=Bundle("after");
            intent=NewIntent() with {Before=archiveBefore.Identity,After=archiveAfter.Identity};
            var files=AdcPersistenceDeploymentFiles.PrivateFixture(dir,includeCredentials:true);
            var filePaths=files.Paths;
            var expectedBytes=new[]{gwAuthority,Bytes(archiveBefore.Identity.GatewayAuthoritySha256!),
                l4Authority,Bytes(archiveBefore.Identity.L4AuthoritySha256!),gatewaySecret.Credential,l4Secret.Credential};
            for(var index=0;index<filePaths.Count;index++)
            {
                File.WriteAllBytes(filePaths[index],expectedBytes[index]);
                if(OperatingSystem.IsLinux())File.SetUnixFileMode(filePaths[index],UnixFileMode.UserRead|UnixFileMode.UserWrite);
            }
            var archiveStore=new AdcDeploymentBackupStore(dir);
            archiveStore.Store(intent.Transaction,intent.Sequence,archiveBefore);
            runtime=new Runtime(intent);
            runtime.VerifyArchive=()=>{_=archiveStore.Load(intent.Transaction,intent.Sequence,intent.Before);};
            runtime.VerifyAuthorityFiles=()=>
            {
                var observed=files.Read();
                var credentials=files.ReadCredentials();
                try
                {
                    Must(observed.Gateway.SequenceEqual(gwAuthority)&&observed.L4.SequenceEqual(l4Authority)&&
                        credentials.Gateway.SequenceEqual(gatewaySecret.Credential)&&credentials.L4.SequenceEqual(l4Secret.Credential),
                        "exact active paired authority and credentials observed");
                }
                finally
                {
                    System.Security.Cryptography.CryptographicOperations.ZeroMemory(credentials.Gateway);
                    System.Security.Cryptography.CryptographicOperations.ZeroMemory(credentials.L4);
                }
            };
            runtime.ReplaceAuthorityFiles=desired=>
            {
                var bundle=desired==intent.Before?archiveStore.Load(intent.Transaction,intent.Sequence,intent.Before):archiveAfter;
                files.Replace(bundle,runtime.VerifyStoppedAndInhibited);
                if(desired==intent.After)
                {
                    File.WriteAllText(filePaths[4],"interrupted-credential");
                    throw new IOException("Injected interrupted authority publication during upgrade");
                }
            };
            boot=D('A');coordinator=new(dir,intent,runtime,()=>boot);
            var archiveRollback=coordinator.Run();
            Must(archiveRollback.Phase==AdcUpgradeCoordinator.Phase.RolledBack&&
                filePaths.Select((path,index)=>File.ReadAllBytes(path).SequenceEqual(expectedBytes[index])).All(ok=>ok),
                "upgrade rollback restores all six real authority and credential files byte-for-byte");
            boot=D('B');Must(coordinator.VerifyAfterReboot()==(D('A'),D('B')),"archive rollback exact authority reboot proof");
            File.WriteAllText(filePaths[5],"substituted-credential");
            Refused(()=>coordinator.VerifyAfterReboot());
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(gatewaySecret.Credential);
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(l4Secret.Credential);
            Console.WriteLine("ADC_SPLIT_UPGRADE_REAL_ARCHIVE_COMPENSATION_PASS");
            Console.WriteLine("ADC_AUTHORITY_BOUND_UPGRADE_REAL_ARCHIVE_COMPENSATION_PASS");
            Console.WriteLine("ADC_AUTHORITY_BOUND_UPGRADE_COORDINATOR_FAULT_INJECTION_PASS");
            Console.WriteLine("ADC_TWO_VERSION_UPGRADE_COORDINATOR_FAULT_INJECTION_PASS");
        }
        finally{Directory.Delete(root,true);}
    }
}
