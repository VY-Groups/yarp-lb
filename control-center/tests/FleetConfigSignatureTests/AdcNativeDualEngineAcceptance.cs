using System.Security.Cryptography;
using System.Diagnostics;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Engine=AdcNativeServiceControl.Engine;
using Phase=AdcDeploymentJournal.Phase;

// This fixture uses the actual signed coordinator, native service controller,
// protected four-file runtime and authenticated shipping Gateway endpoint.
// Authority is intentionally local to this disposable CI test; the licensed
// commercial operator and independent service principals are separate gates.
internal static class AdcNativeDualEngineAcceptance
{
    private sealed class Policy(string revision, AdcProtocolReadiness probes,
        AdcManagementReadiness management):IAdcDeploymentHostPolicy
    {
        private bool held;
        private sealed class Lease(Policy owner):IDisposable
        { public void Dispose()=>owner.held=false; }
        public IDisposable AcquireAuthority()
        {
            if(held)throw new InvalidOperationException("Fixture authority already held.");
            held=true;return new Lease(this);
        }
        public void RequireAuthority()
        { if(!held)throw new InvalidOperationException("No fixture authority."); }
        public string ReadApprovedRevision(){RequireAuthority();return revision;}
        public void ValidateShippingConfigurations(AdcDeploymentBundle bundle)
        {
            RequireAuthority();
            if(JsonNode.Parse(bundle.L4Bytes()) is not JsonObject config||
                !EngineConfigContract.Validate("l4",config,false))
                throw new InvalidDataException("L4 fixture snapshot rejected.");
            _=AdcHostApproval.ValidateGatewaySnapshot(bundle,["vip-http"]);
        }
        public AdcProtocolReadiness ReadinessFor(AdcDeploymentBundle bundle)
        {RequireAuthority();return probes;}
        public bool VerifyManagement(AdcDeploymentBundle bundle)
        {
            RequireAuthority();
            using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(6));
            return management.VerifyAsync(bundle,deadline.Token).GetAwaiter().GetResult();
        }
    }
    private static void Must(bool ok,string label)
    {
        if(!ok)throw new InvalidOperationException("FAIL: "+label);
        Console.WriteLine("PASS: "+label);
    }
    // A Windows current-mode pin is not the manual-mode pin required by
    // BootState. Derive only the manual projection from the exact observed
    // definition, then require the independently re-read current pin to equal
    // the live pin that will be signed into the upgrade policy.
    internal static bool ObserveUpgradeBoot(AdcNativeServiceControl.Pin approved,
        AdcNativeServiceControl.Status observed,bool windows,
        Func<AdcNativeServiceControl.Pin,(AdcNativeServiceControl.Pin Current,bool Enabled)> readBoot)
    {
        if(observed.DefinitionSha256!=approved.DefinitionSha256)
            throw new InvalidOperationException("Live upgrade service definition changed.");
        var manualDigest=windows?observed.ManualDefinition:approved.DefinitionSha256;
        if(!FleetRolloutJournal.IsDigest(manualDigest))
            throw new InvalidOperationException("Missing native manual service projection.");
        var boot=readBoot(approved with{DefinitionSha256=manualDigest!});
        if(boot.Current!=approved)
            throw new InvalidOperationException("Upgrade service pin changed during boot observation.");
        return boot.Enabled;
    }
    internal static bool ReadUpgradeBoot(Engine engine,AdcNativeServiceControl.Pin approved,TimeSpan timeout)=>
        ObserveUpgradeBoot(approved,AdcNativeServiceControl.Inspect(engine,timeout),OperatingSystem.IsWindows(),
            manual=>AdcNativeServiceControl.BootState(engine,manual,timeout));
    // Hosted-only crash fixture. The parent kills this process after the
    // durable Applying record and a partial protected write have reached disk.
    internal static void SplitCrashChild(string state,string sequenceText)
    {
        if(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true"||
            Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT")!="github-hosted"||
            Environment.GetEnvironmentVariable("GC_ADC_SPLIT_CREDENTIALS")!="true"||
            Environment.GetEnvironmentVariable("GC_ADC_PERSISTENCE_ROTATION")!="true"||
            Environment.GetEnvironmentVariable("GC_ADC_COMMERCIAL_ROOT") is null||
            !Path.IsPathFullyQualified(state)||!long.TryParse(sequenceText,out var sequence)||sequence!=108)
            throw new InvalidOperationException("Hosted licensed split crash fixture required.");
        var json=new JsonSerializerOptions(JsonSerializerDefaults.Web);
        using var policy=JsonDocument.Parse(File.ReadAllBytes(Path.Combine(state,"secrets","policy-"+sequence+".json")));
        var doc=policy.RootElement;
        var approvalPin=doc.GetProperty("approval");
        var approval=new AdcHostApproval(approvalPin.GetProperty("path").GetString()!,
            approvalPin.GetProperty("sha256").GetString()!,allowPersistence:true);
        var approved=approval.Read();
        if(approved.Sequence!=sequence||doc.GetProperty("purpose").GetString()!="persistence-split-rotation")
            throw new InvalidDataException("Split crash approval mismatch.");
        var files=AdcPersistenceDeploymentFiles.Commissioned(true);
        var (gw,l4)=files.Read();
        var (gc,lc)=files.ReadCredentials();
        AdcDeploymentBundle Bundle(JsonElement source,byte[] ga,byte[] la,byte[] gcred,byte[] lcred)=>
            new(File.ReadAllBytes(source.GetProperty("manifest").GetString()!),
                File.ReadAllBytes(source.GetProperty("gateway").GetString()!),
                File.ReadAllBytes(source.GetProperty("l4").GetString()!),approved.ApprovedRevision,
                File.ReadAllBytes(source.GetProperty("listenerSettings").GetString()!),ga,la,gcred,lcred);
        AdcDeploymentBundle before,after;
        try
        {
            before=Bundle(doc.GetProperty("active"),gw,l4,gc,lc);
            var candidate=doc.GetProperty("persistence");
            after=Bundle(doc.GetProperty("candidate"),
                File.ReadAllBytes(candidate.GetProperty("gateway").GetString()!),
                File.ReadAllBytes(candidate.GetProperty("l4").GetString()!),
                File.ReadAllBytes(candidate.GetProperty("gatewayCredential").GetString()!),
                File.ReadAllBytes(candidate.GetProperty("l4Credential").GetString()!));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(gw);CryptographicOperations.ZeroMemory(l4);
            CryptographicOperations.ZeroMemory(gc);CryptographicOperations.ZeroMemory(lc);
        }
        var keys=doc.GetProperty("signingKeys").Deserialize<Dictionary<string,string>>(json)!;
        var grant=JsonSerializer.Deserialize<FleetConfigSignature.SignedV2>(
            File.ReadAllBytes(doc.GetProperty("grantFile").GetString()!),json)!;
        if(before.Identity!=approved.Before||after.Identity!=approved.After||grant.Sequence!=sequence||
            !AdcDeploymentAuthorization.Verify(keys,approved.Transaction,approved.Node,before,after,grant,DateTimeOffset.UtcNow.ToUnixTimeSeconds()))
            throw new InvalidDataException("Split crash grant refused.");
        var journalDir=Path.Combine(state,"journal");
        using var gate=new FileStream(Path.Combine(journalDir,"adc-host.lock"),FileMode.Open,FileAccess.ReadWrite,FileShare.None);
        using var quorum=FleetQuorum.Open(Environment.GetEnvironmentVariable("GC_ADC_QUORUM_CONFIG")!,true)
            ??throw new InvalidOperationException("Real quorum required.");
        var fence=new AdcFenceLifecycle(journalDir,approval,new AdcRaftFence(quorum));
        fence.Acquire();
        fence.Assert();
        var journal=new AdcDeploymentJournal(journalDir);
        journal.Begin(approved.Transaction,sequence,before.Plan,after.Plan,approved.RouteReferences,before.Identity,after.Identity);
        new AdcDeploymentBackupStore(journalDir).Store(approved.Transaction,sequence,before);
        _=new AdcDeploymentBackupStore(journalDir).Load(approved.Transaction,sequence,before.Identity);
        journal.Advance(approved.Transaction,sequence,Phase.Prepared,Phase.Applying);
        var timeout=TimeSpan.FromSeconds(30);
        var gp=doc.GetProperty("gatewayService").Deserialize<AdcNativeServiceControl.Pin>(json)!;
        var lp=doc.GetProperty("l4Service").Deserialize<AdcNativeServiceControl.Pin>(json)!;
        void Require()=>fence.Assert();
        new AdcNativeServiceControl(Engine.Gateway,gp,Require,timeout).Stop();
        Require();
        new AdcNativeServiceControl(Engine.L4,lp,Require,timeout).Stop();
        Require();
        if(!AdcNativeServiceControl.InspectStoppedBaseline(gp,lp,timeout))
            throw new InvalidOperationException("Both native services must be stopped.");
        // Deliberately interrupt an in-place protected write after flushing.
        using(var file=new FileStream(files.Paths[4],FileMode.Open,FileAccess.Write,FileShare.None))
        {
            file.WriteByte((byte)'0');file.SetLength(1);file.Flush(true);
        }
        Console.WriteLine("ADC_SPLIT_CRASH_POINT_READY");
        Console.Out.Flush();
        Thread.Sleep(Timeout.Infinite);
    }

    internal static void Run(string operation,string state,string argument)
    {
        if(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true"||
           Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT")!="github-hosted"||
           !Path.IsPathFullyQualified(state))
            throw new InvalidOperationException("Disposable hosted dual-engine fixture only.");
        if(operation=="init")
        {
            if(Directory.Exists(state))throw new InvalidOperationException("Fixture state already exists.");
            if(OperatingSystem.IsWindows())
            {
                if(Path.GetFileName(state)!="ControlPlane")throw new InvalidDataException("Invalid Windows fixture path.");
                WindowsStateProtection.InitializeStateDirectory(Path.GetDirectoryName(state)!,state,true);
            }
            else Directory.CreateDirectory(state,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute);
            foreach(var name in new[]{"config","candidate","journal","secrets"})
            {
                var directory=Path.Combine(state,name);
                if(OperatingSystem.IsWindows())WindowsStateProtection.CreateNewOfflinePrivateDirectory(directory);
                else Directory.CreateDirectory(directory,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute);
            }
            return;
        }
        var rotation=operation is "persistence-commit" or "persistence-rollback" or "persistence-interrupt";
        if(rotation)
        {
            if((!OperatingSystem.IsLinux()&&!OperatingSystem.IsWindows())||
                Environment.GetEnvironmentVariable("GC_ADC_PERSISTENCE_ROTATION")!="true"||
                Environment.GetEnvironmentVariable("GC_ADC_COMMERCIAL_ROOT") is null||
                Environment.GetEnvironmentVariable("GC_ADC_SEPARATE_IDENTITIES")!="true"||
                (OperatingSystem.IsWindows()&&(Environment.GetEnvironmentVariable("GC_ADC_WINDOWS_SIGNED_ACTIVATION")!="true"||
                    Environment.GetEnvironmentVariable("GITHUB_EVENT_NAME")!="workflow_dispatch"||
                    Environment.GetEnvironmentVariable("GC_ADC_WINDOWS_REDIS_MANIFEST_SHA256") is not {Length:64})))
                throw new InvalidOperationException("Dedicated licensed native rotation fixture required.");
            operation=operation["persistence-".Length..];
        }
        var pairedActivation=operation is "paired-activation-commit" or "paired-activation-rollback";
        if(pairedActivation)
        {
            if((!OperatingSystem.IsLinux()&&!OperatingSystem.IsWindows())||
                Environment.GetEnvironmentVariable("GC_ADC_PERSISTENCE_ROTATION")!="true"||
                Environment.GetEnvironmentVariable("GC_ADC_COMMERCIAL_ROOT") is null||
                Environment.GetEnvironmentVariable("GC_ADC_SEPARATE_IDENTITIES")!="true"||
                (OperatingSystem.IsWindows()&&(Environment.GetEnvironmentVariable("GC_ADC_WINDOWS_SIGNED_ACTIVATION")!="true"||
                    Environment.GetEnvironmentVariable("GITHUB_EVENT_NAME")!="workflow_dispatch"||
                    Environment.GetEnvironmentVariable("GC_ADC_WINDOWS_REDIS_MANIFEST_SHA256") is not {Length:64})))
                throw new InvalidOperationException("Dedicated licensed native paired activation fixture required.");
            operation=operation["paired-".Length..];
        }
        var pairedUpgrade=operation is "paired-upgrade-rollback" or "paired-upgrade-commit";
        void Stage(string label){if(pairedUpgrade)Console.Error.WriteLine("ADC_UPGRADE_STAGE fixture-"+label);}
        Stage("entry");
        if(pairedUpgrade)
        {
            if((!OperatingSystem.IsLinux()&&!OperatingSystem.IsWindows())||
                Environment.GetEnvironmentVariable("GC_ADC_PERSISTENCE_ROTATION")!="true"||
                Environment.GetEnvironmentVariable("GC_ADC_COMMERCIAL_ROOT") is null||
                Environment.GetEnvironmentVariable("GC_ADC_UPGRADE_TARGET_ROOT") is null||
                Environment.GetEnvironmentVariable("GC_ADC_SEPARATE_IDENTITIES")!="true"||
                (OperatingSystem.IsWindows()&&(Environment.GetEnvironmentVariable("GC_ADC_WINDOWS_SIGNED_ACTIVATION")!="true"||
                    Environment.GetEnvironmentVariable("GC_ADC_WINDOWS_TWO_VERSION")!="true"||
                    Environment.GetEnvironmentVariable("GITHUB_EVENT_NAME")!="workflow_dispatch"||
                    Environment.GetEnvironmentVariable("GC_ADC_WINDOWS_REDIS_MANIFEST_SHA256") is not {Length:64})))
                throw new InvalidOperationException("Dedicated licensed native paired upgrade fixture required.");
            operation=operation["paired-".Length..];
        }
        var split=Environment.GetEnvironmentVariable("GC_ADC_SPLIT_CREDENTIALS")=="true"&&(rotation||pairedActivation||pairedUpgrade);
        var authorityBound=rotation||pairedActivation||pairedUpgrade;
        var activation=operation is "activation-rollback" or "activation-commit";
        var upgrade=operation is "upgrade-rollback" or "upgrade-commit";
        if(!activation&&!upgrade&&operation is not ("rollback" or "commit" or "interrupt" or "initial-management"))throw new ArgumentException("Unknown fixture operation.");
        long sequence=long.Parse(argument,System.Globalization.CultureInfo.InvariantCulture);
        const string node="native-ci";
        var revision=new string('A',64);
        var config=Path.Combine(state,"config");
        var candidate=Path.Combine(state,"candidate");
        var journalDir=Path.Combine(state,"journal");
        var secrets=Path.Combine(state,"secrets");
        var separate=Environment.GetEnvironmentVariable("GC_ADC_SEPARATE_IDENTITIES")=="true";
        var adcRoot=AdcCommissioningImport.Root;
        var adcGateway=OperatingSystem.IsWindows()?"gateway":"gateway-gateway";
        var adcL4=OperatingSystem.IsWindows()?"l4":"gateway-l4";
        var activePaths=separate?new[]{
            Path.Combine(adcRoot,"shared","manifest.json"),
            Path.Combine(adcRoot,adcGateway,"config","appsettings.json"),
            Path.Combine(adcRoot,adcL4,"config","l4.json"),
            Path.Combine(adcRoot,adcGateway,"config","listeners.json")}:
            new[]{"manifest.json","appsettings.json","l4.json","listeners.json"}.Select(name=>Path.Combine(config,name)).ToArray();
        AdcDeploymentBundle Read(string directory,bool includeAuthority=true)
        {
            var paths=directory==config?activePaths:new[]{"manifest.json","appsettings.json","l4.json","listeners.json"}
                .Select(name=>Path.Combine(directory,name)).ToArray();
            byte[]? gw=null,l4Bytes=null,gc=null,lc=null;
            try
            {
                if(authorityBound&&includeAuthority)
                {
                    if(directory==config)
                    {
                        var files=AdcPersistenceDeploymentFiles.Commissioned(split);
                        (gw,l4Bytes)=files.Read();
                        if(split)(gc,lc)=files.ReadCredentials();
                    }
                    else
                    {
                        gw=GatewayCore.Gslb.Contracts.PrivateKeyFileSecurity.ReadPrivateFileBytes(
                            Path.Combine(directory,"gateway-authority.json"),"disposable gateway authority",16384,requireSingleLink:true);
                        l4Bytes=GatewayCore.Gslb.Contracts.PrivateKeyFileSecurity.ReadPrivateFileBytes(
                            Path.Combine(directory,"l4-authority.json"),"disposable L4 authority",16384,requireSingleLink:true);
                        if(split)
                        {
                            gc=GatewayCore.Gslb.Contracts.PrivateKeyFileSecurity.ReadPrivateFileBytes(Path.Combine(directory,"gateway-credential"),"disposable gateway credential",64,requireSingleLink:true);
                            lc=GatewayCore.Gslb.Contracts.PrivateKeyFileSecurity.ReadPrivateFileBytes(Path.Combine(directory,"l4-credential"),"disposable L4 credential",64,requireSingleLink:true);
                        }
                    }
                }
                return new(File.ReadAllBytes(paths[0]),File.ReadAllBytes(paths[1]),File.ReadAllBytes(paths[2]),revision,
                    File.ReadAllBytes(paths[3]),gw,l4Bytes,gc,lc);
            }
            finally
            {
                if(gw is not null)CryptographicOperations.ZeroMemory(gw);
                if(l4Bytes is not null)CryptographicOperations.ZeroMemory(l4Bytes);
                if(gc is not null)CryptographicOperations.ZeroMemory(gc);
                if(lc is not null)CryptographicOperations.ZeroMemory(lc);
            }
        }
        if(operation=="initial-management")
        {
            // Disposable credentials arrive over stdin only. Each invocation
            // owns a fresh cookie container and authenticates to the real API.
            var approved=JsonSerializer.Deserialize<AdcInitialManagementSession.ApprovedInput>(
                Console.In.ReadToEnd(),new JsonSerializerOptions(JsonSerializerDefaults.Web))
                ??throw new InvalidDataException("Missing disposable initial input.");
            using var trust=X509CertificateLoader.LoadCertificateFromFile(Path.Combine(secrets,"ca.crt"));
            using var server=X509CertificateLoader.LoadCertificateFromFile(Path.Combine(secrets,"management.crt"));
            using var clientCert=X509CertificateLoader.LoadPkcs12FromFile(Path.Combine(secrets,"client.pfx"),
                File.ReadAllText(Path.Combine(secrets,"client.password")).Trim(),
                OperatingSystem.IsWindows()?X509KeyStorageFlags.UserKeySet:X509KeyStorageFlags.EphemeralKeySet);
            var serverPin=Convert.ToHexString(SHA256.HashData(server.RawData));
            if(argument=="3")serverPin=new string('0',64);
            if(argument is not ("0" or "1" or "2" or "3" or "4"))
                throw new ArgumentException("Unknown management scenario.");
            var initial=new AdcInitialManagementSession(()=>approved);
            var managementProof=new AdcManagementReadiness(clientCert,serverPin,trust,
                ()=>throw new InvalidOperationException("Existing session fallback forbidden."),initial);
            var expectAuthentication=argument is "1" or "2";
            using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(12));
            var observed=Read(config);
            var accepted=managementProof.VerifyAsync(observed,deadline.Token).GetAwaiter().GetResult();
            Must(accepted==expectAuthentication,"actual initial management scenario "+argument);
            if(argument=="0")
            {
                // The read-only probe preserves its boolean refusal contract;
                // an activation caller explicitly requests immediate rollback.
                var definitive=false;
                try{_ = managementProof.VerifyAsync(observed,deadline.Token,propagateInitialRefusal:true).GetAwaiter().GetResult();}
                catch(AdcInitialManagementRefusal){definitive=true;}
                Must(definitive,"pinned privacy mismatch is definitive for fenced activation");
            }
            Console.WriteLine("ADC_INITIAL_MANAGEMENT_NATIVE_"+argument+"_PASS");
            return;
        }
        Stage("read-bundles");
        var before=Read(config);var after=Read(candidate);
        if(pairedUpgrade)
            Must(before.Identity.HasPersistence&&after.Identity.HasPersistence&&
                before.Identity.GatewayAuthoritySha256==after.Identity.GatewayAuthoritySha256&&
                before.Identity.L4AuthoritySha256==after.Identity.L4AuthoritySha256&&
                before.Identity.GatewayCredentialSha256==after.Identity.GatewayCredentialSha256&&
                before.Identity.L4CredentialSha256==after.Identity.L4CredentialSha256,
                "paired binary upgrade requires unchanged exact commissioned authorities");
        Stage("authority-pins");
        var timeout=TimeSpan.FromSeconds(30);
        AdcNativeServiceControl.ProcessIdentity Identity(Engine engine)
        {
            var observed=AdcNativeServiceControl.Inspect(engine,timeout);
            return AdcNativeServiceControl.Identify(observed.Pid);
        }
        AdcNativeServiceControl.Pin Pin(Engine engine,AdcNativeServiceControl.ProcessIdentity identity)=>
            new(AdcNativeServiceControl.Inspect(engine,timeout).DefinitionSha256,identity.ExecutablePath);
        var commercial=Environment.GetEnvironmentVariable("GC_ADC_COMMERCIAL_ROOT");
        if(activation&&(!separate||commercial is null||
            (OperatingSystem.IsWindows()&&Environment.GetEnvironmentVariable("GC_ADC_WINDOWS_SIGNED_ACTIVATION")!="true")))
            throw new InvalidOperationException("Signed commissioned activation fixture required.");
        AdcNativeServiceControl.Pin StoppedPin(Engine engine)
        {
            var observed=AdcNativeServiceControl.Inspect(engine,timeout);
            if(observed.Pid!=0||(OperatingSystem.IsWindows()?observed.State!="Stopped":
                observed.State is not ("inactive/dead" or "failed/failed")))
                throw new InvalidOperationException("Expected exact stopped activation baseline.");
            return new(observed.DefinitionSha256,observed.ConfiguredExecutablePath);
        }
        var oldGateway=activation?null:Identity(Engine.Gateway);
        var oldL4=activation?null:Identity(Engine.L4);
        var gatewayPin=activation?StoppedPin(Engine.Gateway):Pin(Engine.Gateway,oldGateway!);
        var l4Pin=activation?StoppedPin(Engine.L4):Pin(Engine.L4,oldL4!);
        AdcProvisionedActiveStorage? provisioned=null;
        if(separate)
        {
            if(!activation)AdcNativeServiceControl.VerifyIndependentRunning(gatewayPin,l4Pin,timeout);
            var ids=AdcNativeServiceControl.VerifyIndependentConfigured(gatewayPin,l4Pin,timeout);
            provisioned=new(activePaths[0],activePaths[1],activePaths[2],activePaths[3],ids.Gateway,ids.L4);
        }
        Stage("service-pins");
        using var root=X509CertificateLoader.LoadCertificateFromFile(Path.Combine(secrets,"ca.crt"));
        using var traffic=X509CertificateLoader.LoadCertificateFromFile(Path.Combine(secrets,"traffic.crt"));
        using var admin=X509CertificateLoader.LoadCertificateFromFile(Path.Combine(secrets,"management.crt"));
        using var client=X509CertificateLoader.LoadPkcs12FromFile(Path.Combine(secrets,"client.pfx"),
            File.ReadAllText(Path.Combine(secrets,"client.password")).Trim(),
            OperatingSystem.IsWindows()?X509KeyStorageFlags.UserKeySet:X509KeyStorageFlags.EphemeralKeySet);
        string Hash(X509Certificate2 cert)=>Convert.ToHexString(SHA256.HashData(cert.RawData));
        var expected=Encoding.UTF8.GetBytes("native-adc-ok");
        var echo=Encoding.UTF8.GetBytes("native-adc-echo");
        var probes=new AdcProtocolReadiness([
            new("gateway-http","/api/identity",[],expected),
            new("gateway-https","/api/identity",[],expected,Hash(traffic),root),
            new("vip-http","/api/identity",[],expected),
            new("tcp","",echo,echo),new("udp","",echo,echo)],TimeSpan.FromSeconds(5),Console.WriteLine);
        var management=new AdcManagementReadiness(client,Hash(admin),root,()=>
        {
            using var session=JsonDocument.Parse(File.ReadAllBytes(Path.Combine(secrets,"session.json")));
            return(session.RootElement.GetProperty("session").GetString()!,session.RootElement.GetProperty("privacy").GetString()!);
        });
        var policy=new Policy(revision,probes,management);
        using var signing=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pub=signing.ExportSubjectPublicKeyInfoPem();
        var keys=new Dictionary<string,string>{{FleetConfigSignature.KeyIdFromPublicKey(pub),pub}};
        var tx="rollout_"+Convert.ToHexString(RandomNumberGenerator.GetBytes(12));
        Stage("sign-grant");
        var grant=AdcDeploymentAuthorization.Sign(signing.ExportPkcs8PrivateKeyPem(),tx,node,before,after,sequence,
            DateTimeOffset.UtcNow.ToUnixTimeSeconds()+300);
        if(commercial is not null)
        {
            if(Environment.GetEnvironmentVariable("GC_ADC_QUORUM_CONFIG") is null||
                (OperatingSystem.IsWindows()&&(!separate||Environment.GetEnvironmentVariable("GC_ADC_WINDOWS_SIGNED_ACTIVATION")!="true")))
                throw new InvalidOperationException("Commercial fixture requires real pinned quorum.");
            var json=new JsonSerializerOptions(JsonSerializerDefaults.Web);
            void Write(string path,object value)
            {
                var options=new FileStreamOptions{Mode=FileMode.CreateNew,Access=FileAccess.Write,Share=FileShare.None};
                if(OperatingSystem.IsLinux())options.UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite;
                using var stream=new FileStream(path,options);
                JsonSerializer.Serialize(stream,value,json);stream.Flush(true);
            }
            Stage("write-approval");
            var approvalPath=Path.Combine(secrets,"approval-"+sequence+".json");
            Write(approvalPath,new AdcHostApproval.Document(authorityBound?4:3,node,tx,sequence,0,revision,before.Identity,after.Identity,["vip-http"]));
            var grantPath=Path.Combine(secrets,"grant-"+sequence+".json");
            Write(grantPath,grant);
            object PinFile(string path)=>new {path,sha256=Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)))};
            object Files(string dir)=>new {manifest=Path.Combine(dir,"manifest.json"),gateway=Path.Combine(dir,"appsettings.json"),
                l4=Path.Combine(dir,"l4.json"),listenerSettings=Path.Combine(dir,"listeners.json")};
            object Probe(string id,string path,byte[] request,byte[] response,string? digest=null)=>
                new {id,path,request,expected=response,certificateSha256=digest,
                    root=digest is null?null:PinFile(Path.Combine(secrets,"ca.crt"))};
            object[] catalog=[Probe("gateway-http","/api/identity",[],expected),
                Probe("gateway-https","/api/identity",[],expected,Hash(traffic)),
                Probe("vip-http","/api/identity",[],expected),Probe("tcp","",echo,echo),Probe("udp","",echo,echo)];
            var sessionPath=Path.Combine(secrets,"shipping-session.json");
            object? initialPin=null;
            if(activation)
            {
                // Pin independently supplied disposable input. Never mint a
                // session or pass credential values through argv or logs.
                var approved=JsonSerializer.Deserialize<AdcInitialManagementSession.ApprovedInput>(Console.In.ReadToEnd(),json)
                    ??throw new InvalidDataException("Missing initial activation input.");
                var inputPath=Path.Combine(secrets,"activation-input-"+sequence+".json");
                Write(inputPath,approved);
                initialPin=PinFile(inputPath);
            }
            if(!activation&&!File.Exists(sessionPath))
            {
                using var session=JsonDocument.Parse(File.ReadAllBytes(Path.Combine(secrets,"session.json")));
                Write(sessionPath,new {sessionToken=session.RootElement.GetProperty("session").GetString(),
                    privacyToken=session.RootElement.GetProperty("privacy").GetString()});
            }
            var lockPath=Path.Combine(journalDir,"adc-host.lock");
            if(!File.Exists(lockPath))
            {
                var options=new FileStreamOptions{Mode=FileMode.CreateNew,Access=FileAccess.Write,Share=FileShare.None};
                if(OperatingSystem.IsLinux())options.UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite;
                using var file=new FileStream(lockPath,options);file.Flush(true);
            }
            var migration=separate&&!rotation&&!activation&&!upgrade&&sequence is 1 or 3;
            string RequireUpgradeEnv(string name)=>Environment.GetEnvironmentVariable(name)??throw new InvalidOperationException("Missing native upgrade fixture input.");
            string? previousSource=null,targetSource=null,worker=null,verifierPath=null,trustPath=null,trustPin=null;
            object? upgradePolicy=null;
            if(upgrade)
            {
                if(!separate||(!OperatingSystem.IsLinux()&&Environment.GetEnvironmentVariable("GC_ADC_WINDOWS_TWO_VERSION")!="true"))throw new InvalidOperationException("Licensed disposable two-version fixture required.");
                Stage("release-pins");
                previousSource=File.ReadAllText(Path.Combine(commercial,"source.commit")).Trim();
                targetSource=RequireUpgradeEnv("GC_ADC_UPGRADE_TARGET_SOURCE");
                worker=RequireUpgradeEnv("GC_ADC_UPGRADE_WORKER");
                var release=Path.Combine(adcRoot,"controller","installer-authority");
                verifierPath=OperatingSystem.IsWindows()?RequireUpgradeEnv("GC_ADC_FINALIZER_VERIFIER"):Path.Combine(release,"verifier");
                trustPath=OperatingSystem.IsWindows()?RequireUpgradeEnv("GC_ADC_FINALIZER_TRUST"):Path.Combine(release,"trust.json");
                trustPin=File.ReadAllText(Path.Combine(commercial,"release.sha256")).Trim().ToUpperInvariant();
                Must(previousSource!=targetSource&&
                    Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(verifierPath)))==File.ReadAllText(Path.Combine(commercial,"verifier.sha256")).Trim().ToUpperInvariant()&&
                    Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(trustPath)))==trustPin,
                    "two distinct sources and independent verifier/trust pins");
                Stage("gateway-boot");
                var gatewayBoot=ReadUpgradeBoot(Engine.Gateway,gatewayPin,timeout);
                Stage("layer-four-boot");
                var l4Boot=ReadUpgradeBoot(Engine.L4,l4Pin,timeout);
                Stage("boot-verified");
                if(pairedUpgrade)
                    Must(gatewayBoot&&l4Boot&&previousSource==RequireUpgradeEnv("GC_ADC_PAIRED_UPGRADE_PREVIOUS_SOURCE"),
                        "paired upgrade retains signed automatic startup and independently selected previous source");
                upgradePolicy=new {previousSource,targetSource,workerPayload=worker,verifier=PinFile(verifierPath),trust=PinFile(trustPath),
                    gatewayBoot,l4Boot};
            }
            var policyPath=Path.Combine(secrets,"policy-"+sequence+".json");
            var policyDocument=JsonSerializer.SerializeToNode(new {schema=authorityBound?3:separate?2:1,node,approval=PinFile(approvalPath),lockDirectory=journalDir,
                journalDirectory=journalDir,backupDirectory=journalDir,active=new {manifest=activePaths[0],gateway=activePaths[1],l4=activePaths[2],listenerSettings=activePaths[3]},candidate=Files(candidate),grantFile=grantPath,
                gatewayService=gatewayPin,l4Service=l4Pin,signingKeys=keys,
                management=new {clientCertificate=PinFile(Path.Combine(secrets,"client.crt")),
                    clientKey=PinFile(Path.Combine(secrets,"client.key")),root=PinFile(Path.Combine(secrets,"ca.crt")),
                    serverSha256=Hash(admin),sessionFile=sessionPath,initialCredentials=initialPin},beforeProbes=catalog,afterProbes=catalog,allowPublicL4=false,
                    purpose=pairedActivation?"persistence-initial-activation":rotation?(split?"persistence-split-rotation":"persistence-rotation"):activation?"initial-activation":migration?"customer-state-migration":upgrade?(pairedUpgrade?"persistence-two-version-upgrade":"two-version-upgrade"):null,upgrade=upgradePolicy},json)!.AsObject();
            if(authorityBound)policyDocument["persistence"]=JsonSerializer.SerializeToNode(new {
                gateway=Path.Combine(candidate,"gateway-authority.json"),l4=Path.Combine(candidate,"l4-authority.json")},json);
            if(split)
            {
                var persistence=policyDocument["persistence"]!.AsObject();
                persistence["gatewayCredential"]=Path.Combine(candidate,"gateway-credential");
                persistence["l4Credential"]=Path.Combine(candidate,"l4-credential");
            }
            Write(policyPath,policyDocument);
            Stage("policy-ready");
            string? healthJson=null;
            int Operator(string command)
            {
                var finalizing=activation&&command=="complete-initial-install";
                var policyDigest=Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(policyPath)));
                var windows=OperatingSystem.IsWindows();
                var info=new ProcessStartInfo(finalizing?(windows?Path.Combine(Environment.SystemDirectory,"WindowsPowerShell","v1.0","powershell.exe"):"/bin/bash"):"dotnet"){UseShellExecute=false};
                if(finalizing&&windows)
                    info.Environment["PSModulePath"]=string.Join(Path.PathSeparator,
                        Path.Combine(Environment.SystemDirectory,"WindowsPowerShell","v1.0","Modules"),
                        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"WindowsPowerShell","Modules"));
                string Required(string key)=>Environment.GetEnvironmentVariable(key)
                    ??throw new InvalidOperationException("Missing independently pinned finalizer fixture input.");
                var arguments=finalizing?(windows?new[]{"-NoProfile","-NonInteractive","-File",Required("GC_ADC_FINALIZER"),
                    "-Finalize","-SourceCommit",Required("GC_ADC_FINALIZER_SOURCE"),"-ReleaseVerifier",Required("GC_ADC_FINALIZER_VERIFIER"),
                    "-VerifierSha256",Required("GC_ADC_FINALIZER_VERIFIER_PIN"),"-ReleaseTrust",Required("GC_ADC_FINALIZER_TRUST"),
                    "-ReleaseTrustSha256",Required("GC_ADC_FINALIZER_TRUST_PIN"),"-Policy",policyPath,"-PolicySha256",policyDigest}:
                    new[]{"-p",Required("GC_ADC_FINALIZER"),Required("GC_ADC_FINALIZER_SOURCE"),
                    Required("GC_ADC_FINALIZER_VERIFIER"),Required("GC_ADC_FINALIZER_VERIFIER_PIN"),
                    Required("GC_ADC_FINALIZER_TRUST"),Required("GC_ADC_FINALIZER_TRUST_PIN"),policyPath,policyDigest}):
                    new[]{Path.Combine(separate?(windows?Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"GatewayCore","ADC"):"/opt/gatewaycore/adc"):commercial,"gateway","GatewayCoreYarp.dll"),
                        separate?"--adc-controller":"--adc-deploy",command,policyPath,policyDigest};
                var migrating=command is "prepare-migration" or "migrate-state" or "recover-migration";
                string? migrationSource=null;
                if(migrating)
                {
                    if(windows)
                    {
                        var setup=Required("GC_ADC_SIGNED_SETUP");
                        Must(Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(setup)))==Required("GC_ADC_SIGNED_SETUP_SHA256"),
                            "exact signed Setup for migration");
                        migrationSource=Required("GC_ADC_FINALIZER_SOURCE");
                        info.FileName=setup;
                        arguments=["migration",command,policyPath,policyDigest];
                    }
                    else
                    {
                        var release=Path.Combine(adcRoot,"controller","installer-authority");
                        migrationSource=File.ReadAllText(Path.Combine(commercial,"source.commit")).Trim();
                        info.FileName="/bin/bash";
                        arguments=["-p",Path.GetFullPath("ops/adc/complete-commercial-linux.sh"),migrationSource,
                            Path.Combine(release,"verifier"),File.ReadAllText(Path.Combine(commercial,"verifier.sha256")).Trim().ToUpperInvariant(),
                            Path.Combine(release,"trust.json"),File.ReadAllText(Path.Combine(commercial,"release.sha256")).Trim().ToUpperInvariant(),
                            policyPath,policyDigest,command];
                    }
                    info.RedirectStandardOutput=true;
                    info.RedirectStandardError=true;
                }
                foreach(var arg in arguments)info.ArgumentList.Add(arg);
                // The licensed controller owns its own installation identity
                // and quorum credential. Never point the operator at either
                // data-plane service state directory.
                info.Environment["YARP_CONTROL_PLANE_DIR"]=separate
                    ?Path.Combine(adcRoot,"controller"):state;
                if(separate)info.Environment.Remove("GATEWAYCORE_FLEET_QUORUM_CONFIG");
                else info.Environment["GATEWAYCORE_FLEET_QUORUM_CONFIG"]=Environment.GetEnvironmentVariable("GC_ADC_QUORUM_CONFIG")!;
                // Independently wrong verifier pin must refuse before the
                // controller executes. The actual activation then consumes
                // the very same protected policy and approved release pins.
                if(finalizing)
                {
                    var pinIndex=windows?Array.IndexOf(arguments,"-VerifierSha256")+1:4;
                    info.ArgumentList[pinIndex]=new string('0',64);
                    info.RedirectStandardError=true;
                    using var rejected=Process.Start(info)??throw new InvalidOperationException("Finalizer did not start.");
                    var refusedError=rejected.StandardError.ReadToEndAsync();
                    if(!rejected.WaitForExit(30000)){rejected.Kill(true);throw new TimeoutException("Finalizer refusal deadline expired.");}
                    var refusal=refusedError.GetAwaiter().GetResult();
                    if(windows)Must(refusal.Split('\n').Any(line=>line.Trim()=="ADC_WINDOWS_PIN_REFUSED release-verifier"),
                        "wrong verifier pin refused for the exact input purpose");
                    info.RedirectStandardError=false;
                    Must(rejected.ExitCode==(windows?1:78),"finalizer refuses independently wrong verifier pin");
                    Console.WriteLine("ADC_EXPECTED_WRONG_VERIFIER_REFUSAL_PASS");
                    Must(Read(config).Identity==before.Identity&&StoppedPin(Engine.Gateway)==gatewayPin&&StoppedPin(Engine.L4)==l4Pin,
                        "untrusted finalizer input preserves stopped baseline");
                    Must(!File.Exists(Path.Combine(journalDir,"adc-initial-activation-"+tx+".json")),
                        "untrusted release input never enters activation");
                    info.ArgumentList[pinIndex]=Required("GC_ADC_FINALIZER_VERIFIER_PIN");
                    if(windows)
                    {
                        var setup=Required("GC_ADC_SIGNED_SETUP");
                        Must(Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(setup)))==Required("GC_ADC_SIGNED_SETUP_SHA256"),
                            "exact previously Authenticode-verified Setup executable");
                        info.FileName=setup;
                        info.ArgumentList.Clear();
                        foreach(var arg in new[]{"finalize",policyPath,policyDigest})info.ArgumentList.Add(arg);
                    }
                    info.RedirectStandardOutput=true;
                }
                var health=command=="health";
                if(health)info.RedirectStandardOutput=true;
                using var child=Process.Start(info)??throw new InvalidOperationException("Shipping operator did not start.");
                var output=finalizing||health||migrating?child.StandardOutput.ReadToEndAsync():null;
                var migrationError=migrating?child.StandardError.ReadToEndAsync():null;
                // Allow the signed Setup and its inner controller to report their
                // own bounded deadline/rollback before the harness kills the tree.
                var operatorBudget=finalizing&&windows?840000:240000;
                if(!child.WaitForExit(operatorBudget)){child.Kill(true);child.WaitForExit();throw new TimeoutException("Shipping operator deadline expired; outcome unconfirmed.");}
                if(output is not null)
                {
                    var observed=output.GetAwaiter().GetResult();
                    if(health)healthJson=observed;
                    else if(migrating)
                    {
                        _=migrationError!.GetAwaiter().GetResult();
                        var prefix=(windows?"ADC_WINDOWS_SIGNED_MIGRATION ":"ADC_LINUX_SIGNED_MIGRATION ")+migrationSource+" ADC_CUSTOMER_MIGRATION_";
                        var expected=command=="prepare-migration"?prefix+"PREPARED":
                            command=="migrate-state"||operation=="commit"?prefix+"COMMITTED":prefix+"ROLLEDBACK";
                        Must(observed.Split('\n').Any(line=>line.Trim()==expected)==(child.ExitCode==0),
                            "signed migration outcome matches process result");
                    }
                    else
                    {
                        Console.WriteLine(observed);
                        Must(observed.Split('\n').Any(line=>line.Trim()==(windows?"ADC_WINDOWS_SIGNED_INSTALL_FINALIZED ":"ADC_LINUX_SIGNED_INSTALL_FINALIZED ")+Required("GC_ADC_FINALIZER_SOURCE"))==(child.ExitCode==0),
                            "signed finalizer completion marker agrees with controller outcome");
                    }
                }
                return finalizing&&windows&&child.ExitCode==1?78:child.ExitCode;
            }
            if(operation=="interrupt")
            {
                Must(split&&Environment.GetEnvironmentVariable("GC_ADC_SPLIT_CREDENTIALS")=="true",
                    "split-only native interruption fixture");
                var info=new ProcessStartInfo("dotnet"){UseShellExecute=false,RedirectStandardOutput=true,RedirectStandardError=true};
                foreach(var arg in new[]{typeof(AdcNativeDualEngineAcceptance).Assembly.Location,"--disposable-split-crash-child",state,sequence.ToString(System.Globalization.CultureInfo.InvariantCulture)})
                    info.ArgumentList.Add(arg);
                using var child=Process.Start(info)??throw new InvalidOperationException("Crash fixture child unavailable.");
                var ready=child.StandardOutput.ReadLineAsync();
                var errors=child.StandardError.ReadToEndAsync();
                try
                {
                    Must(ready.Wait(TimeSpan.FromSeconds(120))&&ready.Result=="ADC_SPLIT_CRASH_POINT_READY",
                        "child durably stopped services and partially wrote the protected credential");
                }
                finally
                {
                    if(!child.HasExited)child.Kill(entireProcessTree:true);
                    child.WaitForExit();
                    _=errors.GetAwaiter().GetResult();
                }
                var interrupted=new AdcDeploymentJournal(journalDir).Read();
                Must(interrupted?.Transaction==tx&&interrupted.Phase==Phase.Applying,
                    "killed child left durable applying intent");
                Must(Operator("recover")==0,"shipping recovery restored interrupted native rotation");
                var restored=new AdcDeploymentJournal(journalDir).Read();
                Must(restored?.Phase==Phase.RolledBack&&restored.Evidence is {GatewayReady:true,L4Ready:true}&&
                    restored.Evidence.Snapshot==before.Identity&&Read(config).Identity==before.Identity,
                    "native recovery verified exact original credentials and both services");
                using var fenceProof=JsonDocument.Parse(File.ReadAllBytes(Path.Combine(journalDir,"adc-fence-"+tx+".json")));
                Must(fenceProof.RootElement.GetProperty("released").GetBoolean()&&
                    fenceProof.RootElement.GetProperty("outcome").GetString()=="rolled-back",
                    "interrupted native transaction released the original quorum fence after rollback");
                var recoveredGateway=Identity(Engine.Gateway);var recoveredL4=Identity(Engine.L4);
                Must(Operator("recover")==0&&Identity(Engine.Gateway)==recoveredGateway&&Identity(Engine.L4)==recoveredL4,
                    "native interruption recovery is idempotent");
                Console.WriteLine("ADC_NATIVE_DUAL_INTERRUPT_PASS");
                return;
            }
            if(activation)
            {
                var refused=operation=="activation-rollback";
                // Exercise the shipping combined commissioning command, not
                // separate test-only activation and startup-mode transitions.
                var status=Operator("complete-initial-install");
                var expectedStatus=refused?78:0;
                Must(status==expectedStatus,"signed initial activation returned expected outcome");
                var receiptFile=Path.Combine(journalDir,"adc-initial-activation-"+tx+".json");
                Must(File.Exists(receiptFile),"activation reached durable transaction, not merely preflight refusal");
                var terminalBytes=File.ReadAllBytes(receiptFile);
                using var proof=JsonDocument.Parse(terminalBytes);
                var row=proof.RootElement;
                Must(row.GetProperty("transaction").GetString()==tx&&row.GetProperty("epoch").GetInt64()>0&&
                    row.GetProperty("released").GetBoolean()&&row.GetProperty("outcome").GetString()==(refused?"rolled-back":"activated"),
                    "durable signed activation receipt and real fence release");
                var pairedRefusal=pairedActivation&&refused;
                void VerifyPairCompensation()
                {
                    var pairPath=Path.Combine(adcRoot,"controller","persistence-pair-install.json");
                    using var pairProof=JsonDocument.Parse(File.ReadAllBytes(pairPath));
                    var pair=pairProof.RootElement;
                    Must(pair.GetProperty("state").GetString()=="rolled-back"&&
                        pair.GetProperty("transaction").GetString()==tx&&
                        pair.GetProperty("gatewayPin").GetString()==before.Identity.GatewayAuthoritySha256&&
                        pair.GetProperty("l4Pin").GetString()==before.Identity.L4AuthoritySha256&&
                        pair.GetProperty("policyPin").GetString()==Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(policyPath))),
                        "combined rollback receipt matches original signed authority and policy");
                    Must(AdcPersistenceDeploymentFiles.Commissioned(split).Paths.All(path=>!Path.Exists(path)),
                        "combined rollback removed every newly provisioned authority file");
                    Must(Read(config,includeAuthority:false).Identity==(before.Identity with
                        {GatewayAuthoritySha256=null,L4AuthoritySha256=null,GatewayCredentialSha256=null,L4CredentialSha256=null}),
                        "combined rollback preserved exact non-authority configuration");
                }
                if(pairedRefusal)VerifyPairCompensation();
                else Must(Read(config).Identity==before.Identity,"initial activation preserves all active bytes");
                if(refused)
                {
                    Must(StoppedPin(Engine.Gateway)==gatewayPin&&StoppedPin(Engine.L4)==l4Pin,"both native services restored to stopped baseline");
                }
                else AdcNativeServiceControl.VerifyIndependentRunning(
                    AdcNativeServiceControl.BootState(Engine.Gateway,gatewayPin,timeout).Current,
                    AdcNativeServiceControl.BootState(Engine.L4,l4Pin,timeout).Current,timeout);
                var activatedGateway=refused?null:Identity(Engine.Gateway);
                var activatedL4=refused?null:Identity(Engine.L4);
                Must(Operator("recover-activation")==expectedStatus&&File.ReadAllBytes(receiptFile).SequenceEqual(terminalBytes),
                    "terminal activation recovery is idempotent");
                if(refused)
                {
                    Must(StoppedPin(Engine.Gateway)==gatewayPin&&StoppedPin(Engine.L4)==l4Pin,"recovery leaves native services stopped");
                    if(pairedRefusal)VerifyPairCompensation();
                }
                else
                    Must(Identity(Engine.Gateway)==activatedGateway&&Identity(Engine.L4)==activatedL4,"recovery leaves running processes unchanged");
                var bootReceipt=Path.Combine(journalDir,"adc-boot-"+tx+".json");
                bool BootEnabled(Engine e,AdcNativeServiceControl.Pin pin)=>
                    AdcNativeServiceControl.BootState(e,pin,timeout).Enabled;
                if(refused)
                {
                    Must(!File.Exists(bootReceipt)&&!BootEnabled(Engine.Gateway,gatewayPin)&&!BootEnabled(Engine.L4,l4Pin),
                        "refused initial installation never enables automatic startup");
                }
                else
                {
                    // Both startup settings and the durable receipt must be
                    // published by the production complete-install command.
                    Must(File.Exists(bootReceipt),"complete initial installation produced durable boot receipt");
                    var bootBytes=File.ReadAllBytes(bootReceipt);
                    using var bootProof=JsonDocument.Parse(bootBytes);
                    Must(bootProof.RootElement.GetProperty("transaction").GetString()==tx&&
                         bootProof.RootElement.GetProperty("state").GetString()=="enabled"&&
                         FleetRolloutJournal.IsDigest(bootProof.RootElement.GetProperty("bootIdentity").GetString())&&
                         BootEnabled(Engine.Gateway,gatewayPin)&&BootEnabled(Engine.L4,l4Pin),
                         "licensed initial installation enabled both native services at boot");
                    Must(Operator("recover-boot")==0&&File.ReadAllBytes(bootReceipt).SequenceEqual(bootBytes)&&
                         Identity(Engine.Gateway)==activatedGateway&&Identity(Engine.L4)==activatedL4,
                         "shipping boot receipt recovery is idempotent without process mutation");
                    Must(Read(config).Identity==before.Identity&&BootEnabled(Engine.Gateway,gatewayPin)&&BootEnabled(Engine.L4,l4Pin),
                        "automatic startup preserves licensed active configuration");
                    var rebootPin=Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(policyPath)));
                    var rebootWindows=OperatingSystem.IsWindows();
                    string RebootEnv(string key)=>Environment.GetEnvironmentVariable(key)
                        ??throw new InvalidOperationException("Missing reboot release authority input.");
                    var rebootInfo=new ProcessStartInfo(rebootWindows?RebootEnv("GC_ADC_SIGNED_SETUP"):"/bin/bash")
                        {UseShellExecute=false,RedirectStandardOutput=true,RedirectStandardError=true};
                    if(rebootWindows)
                    {
                        Must(Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(rebootInfo.FileName)))==
                            RebootEnv("GC_ADC_SIGNED_SETUP_SHA256"),"exact signed Setup for reboot verification");
                        foreach(var arg in new[]{"verify-reboot",policyPath,rebootPin})rebootInfo.ArgumentList.Add(arg);
                    }
                    else
                    {
                        foreach(var arg in new[]{"-p",RebootEnv("GC_ADC_FINALIZER"),RebootEnv("GC_ADC_FINALIZER_SOURCE"),
                            RebootEnv("GC_ADC_FINALIZER_VERIFIER"),RebootEnv("GC_ADC_FINALIZER_VERIFIER_PIN"),
                            RebootEnv("GC_ADC_FINALIZER_TRUST"),RebootEnv("GC_ADC_FINALIZER_TRUST_PIN"),policyPath,rebootPin,"verify-reboot"})
                            rebootInfo.ArgumentList.Add(arg);
                    }
                    using(var child=Process.Start(rebootInfo)??throw new InvalidOperationException("Reboot proof unavailable."))
                    {
                        var output=child.StandardOutput.ReadToEndAsync();var error=child.StandardError.ReadToEndAsync();
                        if(!child.WaitForExit(240000)){child.Kill(true);child.WaitForExit();throw new TimeoutException("Reboot proof deadline.");}
                        var observed=output.GetAwaiter().GetResult();_=error.GetAwaiter().GetResult();
                        Must(child.ExitCode!=0&&!observed.Contains("SIGNED_REBOOT_VERIFIED",StringComparison.Ordinal),
                            "authenticated installer refuses same-boot proof");
                    }
                    Must(Operator("verify-reboot")==78&&File.ReadAllBytes(bootReceipt).SequenceEqual(bootBytes)&&
                         Identity(Engine.Gateway)==activatedGateway&&Identity(Engine.L4)==activatedL4,
                         "same-boot readiness cannot masquerade as OS reboot acceptance");
                    if(pairedActivation)
                    {
                        var pairReceipt=Path.Combine(adcRoot,"controller","persistence-pair-install.json");
                        using var pairProof=JsonDocument.Parse(File.ReadAllBytes(pairReceipt));
                        var pair=pairProof.RootElement;
                        Must(pair.GetProperty("state").GetString()=="committed"&&
                            pair.GetProperty("transaction").GetString()==tx&&
                            pair.GetProperty("gatewayPin").GetString()==before.Identity.GatewayAuthoritySha256&&
                            pair.GetProperty("l4Pin").GetString()==before.Identity.L4AuthoritySha256&&
                            pair.GetProperty("policyPin").GetString()==rebootPin,
                            "paired authority receipt bound to licensed committed activation and boot");
                        Console.WriteLine("ADC_NATIVE_PAIRED_ACTIVATION_COMMIT_PASS");
                    }
                    Console.WriteLine("ADC_LICENSED_COMPLETE_INITIAL_INSTALL_PASS");
                    if(pairedActivation&&Environment.GetEnvironmentVariable("GC_ADC_UPGRADE_TARGET_ROOT") is not null)
                    {
                        // Dedicated combined fixture carries the signed automatic
                        // startup baseline into binary exchange. The independent
                        // rotation job still runs the boot failure scenario below.
                        Console.WriteLine("ADC_NATIVE_"+operation.ToUpperInvariant().Replace('-','_')+"_PASS");
                        return;
                    }
                    // Reset only the disposable fixture's startup policy
                    // for the later independent boot-interruption scenario.
                    // Do not edit or recycle either production receipt.
                    AdcNativeServiceControl.SetBoot(Engine.Gateway,gatewayPin,false,timeout);
                    AdcNativeServiceControl.SetBoot(Engine.L4,l4Pin,false,timeout);
                    Must(!BootEnabled(Engine.Gateway,gatewayPin)&&!BootEnabled(Engine.L4,l4Pin),
                        "disposable test teardown restored manual startup");
                    if(pairedActivation)
                    {
                        // Real licensed native engines and real Raft quorum;
                        // inject failure only AFTER native startup-mode readback
                        // proves the first startup mode actually changed.
                        // This checks boot compensation independently of the
                        // signed installer; do not recycle its receipts.
                        var faultTx="rollout_"+Convert.ToHexString(RandomNumberGenerator.GetBytes(12));
                        using var faultQuorum=FleetQuorum.Open(Environment.GetEnvironmentVariable("GC_ADC_QUORUM_CONFIG")!,true)
                            ??throw new InvalidOperationException("Native boot failure fixture needs real quorum.");
                        using var localGate=new FileStream(lockPath,FileMode.Open,FileAccess.ReadWrite,FileShare.None);
                        var fence=new AdcRaftFence(faultQuorum);
                        var bootFaultEpoch=fence.Acquire(faultTx,0);
                        void RequireFaultFence()=>fence.Assert(faultTx,bootFaultEpoch);
                        var faultBoot=new AdcBootConfiguration(journalDir,faultTx,rebootPin,gatewayPin,l4Pin,
                            ()=>{RequireFaultFence();Must(Read(config).Identity==before.Identity,"boot failure exact authority baseline");},
                            RequireFaultFence);
                        var injected=false;var refusedBoot=false;
                        try
                        {
                            faultBoot.EnableWithinActivation(()=>
                            {
                                RequireFaultFence();
                                Must(BootEnabled(Engine.L4,l4Pin)&&!BootEnabled(Engine.Gateway,gatewayPin),
                                    "actual first native startup mode changed before injected fault");
                                injected=true;throw new IOException("Disposable failure after native L4 boot enablement.");
                            });
                        }
                        catch(InvalidOperationException e) when(e.Message=="Integrated automatic startup refused.")
                        {refusedBoot=true;}
                        Must(injected&&refusedBoot,"native boot fault must reach compensation");
                        faultBoot.RestoreWithinActivation();
                        var faultReceipt=Path.Combine(journalDir,"adc-boot-"+faultTx+".json");
                        using var faultProof=JsonDocument.Parse(File.ReadAllBytes(faultReceipt));
                        RequireFaultFence();
                        Must(faultProof.RootElement.GetProperty("state").GetString()=="restored"&&
                             !BootEnabled(Engine.Gateway,gatewayPin)&&!BootEnabled(Engine.L4,l4Pin)&&
                             Identity(Engine.Gateway)==activatedGateway&&Identity(Engine.L4)==activatedL4&&
                             Read(config).Identity==before.Identity,
                            "real boot failure restored startup modes without altering existing authority or process identity");
                        fence.Release(faultTx,bootFaultEpoch,"rolled-back");
                        Console.WriteLine("ADC_NATIVE_FENCED_BOOT_FAILURE_COMPENSATION_PASS");
                    }
                }
                if(pairedRefusal)Console.WriteLine("ADC_NATIVE_PAIRED_ACTIVATION_ROLLBACK_PASS");
                Console.WriteLine("ADC_NATIVE_"+operation.ToUpperInvariant().Replace('-','_')+"_PASS");
                return;
            }
            if(upgrade)
            {
                var rollback=operation=="upgrade-rollback";
                var pin=Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(policyPath)));
                int InvokeUpgrade(string action,string? marker=null)
                {
                    Stage(action switch {
                        "prepare-upgrade"=>"prepare", "upgrade"=>"dispatch", "recover-upgrade"=>"recover",
                        "verify-upgrade-reboot"=>"verify-reboot","recover-upgrade-after-reboot"=>"recover-reboot",
                        _=>throw new InvalidOperationException("Unexpected native upgrade action.")});
                    var windows=OperatingSystem.IsWindows();
                    var setup=windows?RequireUpgradeEnv("GC_ADC_UPGRADE_SETUP"):null;
                    if(windows)Must(Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(setup!)))==RequireUpgradeEnv("GC_ADC_UPGRADE_SETUP_SHA256"),"exact Authenticode-verified target Setup");
                    var info=new ProcessStartInfo(setup??verifierPath!){UseShellExecute=false,RedirectStandardOutput=true,RedirectStandardError=true};
                    string[] arguments;
                    if(windows)
                        arguments=["upgrade",action,worker!,policyPath,pin];
                    else
                    {
                        info.Environment.Clear();info.Environment["PATH"]="/usr/bin:/bin";info.Environment["HOME"]="/root";
                        info.Environment["DOTNET_BUNDLE_EXTRACT_BASE_DIR"]=Path.Combine(Path.GetDirectoryName(verifierPath!)!,"bundle");
                        arguments=["run-upgrade-worker",worker!,targetSource!,trustPath!,trustPin!,action,policyPath,pin];
                    }
                    foreach(var arg in arguments)info.ArgumentList.Add(arg);
                    using var child=Process.Start(info)??throw new InvalidOperationException("Native upgrade verifier unavailable.");
                    var output=child.StandardOutput.ReadToEndAsync();var error=child.StandardError.ReadToEndAsync();
                    if(!child.WaitForExit(1920000)){child.Kill(true);child.WaitForExit();throw new TimeoutException("Native upgrade deadline expired.");}
                    var observed=output.GetAwaiter().GetResult();var diagnostics=error.GetAwaiter().GetResult();
                    // Only the fixed stage labels emitted by the signed
                    // verifier are printed, including on a failed assertion.
                    foreach(var line in diagnostics.Split('\n').Select(x=>x.Trim()))
                        if(System.Text.RegularExpressions.Regex.IsMatch(line,@"\AADC_UPGRADE_STAGE [a-z-]{1,48}\z"))
                            Console.Error.WriteLine(line);
                    if(pairedUpgrade||child.ExitCode!=0)Console.Error.WriteLine("ADC_UPGRADE_COMMAND_EXIT "+child.ExitCode);
                    if(marker is not null)
                    {
                        var exact=observed.Trim()==marker+" "+targetSource;
                        if(pairedUpgrade)Console.Error.WriteLine("ADC_UPGRADE_COMMAND_MARKER "+(exact?"1":"0"));
                        Must(exact,"exact independent upgrade marker");
                    }
                    return child.ExitCode;
                }
                var upgradeReceipt=Path.Combine(journalDir,"adc-upgrade-"+tx+".json");
                Must(InvokeUpgrade("prepare-upgrade","ADC_TWO_VERSION_UPGRADE_PREPARED")==0,"native two-source preparation");
                Must(!File.Exists(upgradeReceipt)&&Read(config).Identity==before.Identity&&Identity(Engine.Gateway)==oldGateway&&Identity(Engine.L4)==oldL4,
                    "preparation preserves live services and configuration");
                Must(InvokeUpgrade("upgrade",rollback?"ADC_TWO_VERSION_UPGRADE_ROLLEDBACK":"ADC_TWO_VERSION_UPGRADE_COMMITTED")== (rollback?78:0),
                    "native upgrade returns exact terminal result");
                Stage("terminal-receipt");
                var selected=rollback?before:after;
                using var evidence=JsonDocument.Parse(File.ReadAllBytes(upgradeReceipt));
                Must(evidence.RootElement.GetProperty("phase").GetInt32()==(int)(rollback?AdcUpgradeCoordinator.Phase.RolledBack:AdcUpgradeCoordinator.Phase.Committed)&&
                    evidence.RootElement.GetProperty("evidence").GetProperty("source").GetString()==(rollback?previousSource:targetSource),
                    "actual release-bound terminal upgrade receipt");
                var history=new AdcDeploymentJournal(journalDir).Read();
                Must(history?.Transaction==tx&&history.Sequence==sequence&&history.Evidence?.Snapshot==selected.Identity&&
                    history.Phase==(rollback?Phase.RolledBack:Phase.Committed),"native upgrade reconciles deployment history");
                using var fence=JsonDocument.Parse(File.ReadAllBytes(Path.Combine(journalDir,"adc-fence-"+tx+".json")));
                Must(fence.RootElement.GetProperty("released").GetBoolean()&&fence.RootElement.GetProperty("epoch").GetInt64()>0,
                    "original Raft fence released only after verified native upgrade");
                Must(Read(config).Identity==selected.Identity&&Identity(Engine.Gateway)!=oldGateway&&Identity(Engine.L4)!=oldL4,
                    "actual native processes restarted and exact managed bytes selected");
                var gatewayTerminalIdentity=Identity(Engine.Gateway);var l4TerminalIdentity=Identity(Engine.L4);
                var bytes=File.ReadAllBytes(upgradeReceipt);
                Must(InvokeUpgrade("recover-upgrade",rollback?"ADC_TWO_VERSION_UPGRADE_ROLLEDBACK":"ADC_TWO_VERSION_UPGRADE_COMMITTED")==0&&
                    Identity(Engine.Gateway)==gatewayTerminalIdentity&&Identity(Engine.L4)==l4TerminalIdentity&&File.ReadAllBytes(upgradeReceipt).SequenceEqual(bytes),
                    "native upgrade terminal recovery is read-only and idempotent");
                Stage("same-boot");
                var initialBoot=evidence.RootElement.GetProperty("dispatchBootIdentity").GetString();
                Must(initialBoot==AdcBootConfiguration.CurrentBootIdentity(),"native dispatch records actual OS boot identity");
                Must(InvokeUpgrade("verify-upgrade-reboot")==78&&InvokeUpgrade("recover-upgrade-after-reboot")==78&&
                    Identity(Engine.Gateway)==gatewayTerminalIdentity&&Identity(Engine.L4)==l4TerminalIdentity&&File.ReadAllBytes(upgradeReceipt).SequenceEqual(bytes),
                    "same native boot cannot certify post-reboot recovery or readiness");
                if(pairedUpgrade)
                {
                    Must(history?.Schema==4&&Read(config).Identity.HasPersistence&&
                        Read(config).Identity.GatewayAuthoritySha256==before.Identity.GatewayAuthoritySha256&&
                        Read(config).Identity.L4AuthoritySha256==before.Identity.L4AuthoritySha256&&
                        Read(config).Identity.GatewayCredentialSha256==before.Identity.GatewayCredentialSha256&&
                        Read(config).Identity.L4CredentialSha256==before.Identity.L4CredentialSha256,
                        "paired terminal upgrade preserves both authority pins and schema-4 history");
                    Stage("terminal-verified");
                    Console.WriteLine("ADC_NATIVE_PAIRED_TWO_VERSION_"+(rollback?"ROLLBACK":"COMMIT")+"_PASS");
                    if(split)Console.WriteLine("ADC_NATIVE_SPLIT_TWO_VERSION_"+(rollback?"ROLLBACK":"COMMIT")+"_PASS");
                }
                Console.WriteLine("ADC_NATIVE_UPGRADE_SAME_BOOT_REFUSAL_PASS");
                Console.WriteLine("ADC_NATIVE_TWO_VERSION_"+(rollback?"ROLLBACK":"COMMIT")+"_PASS");
                return;
            }
            if(migration)
            {
                var archiveDirectory=Path.Combine(journalDir,"adc-migration-"+tx);
                Must(Operator("migrate-state")==78&&!Directory.Exists(archiveDirectory)&&
                    Identity(Engine.Gateway)==oldGateway&&Identity(Engine.L4)==oldL4&&Read(config).Identity==before.Identity,
                    "unprepared migration refuses without service or active configuration mutation");
                Must(Operator("prepare-migration")==0,"licensed preparation publishes exact rollback archive");
                var prepared=Path.Combine(archiveDirectory,"prepared.json");
                var archive=Path.Combine(archiveDirectory,tx+"-"+sequence.ToString(System.Globalization.CultureInfo.InvariantCulture)+".json");
                var preparedBytes=File.ReadAllBytes(prepared);
                var archiveBytes=File.ReadAllBytes(archive);
                Must(Operator("prepare-migration")==0&&File.ReadAllBytes(prepared).SequenceEqual(preparedBytes)&&
                    File.ReadAllBytes(archive).SequenceEqual(archiveBytes),
                    "migration preparation replay preserves original durable archive");
                File.WriteAllBytes(archive,new byte[]{0});
                try
                {
                    Must(Operator("migrate-state")==78&&Identity(Engine.Gateway)==oldGateway&&
                        Identity(Engine.L4)==oldL4&&Read(config).Identity==before.Identity,
                        "tampered migration archive refuses before dispatch");
                }
                finally{File.WriteAllBytes(archive,archiveBytes);}
            }
            var exit=Operator(migration?"migrate-state":"deploy");
            var terminal=new AdcDeploymentJournal(journalDir).Read();
            Console.WriteLine("ADC_OPERATOR_RESULT "+exit+" JOURNAL_PHASE "+(terminal?.Phase.ToString()??"absent"));
            Must(exit==(operation=="rollback"?78:0),"licensed shipping operator reported correct deployment result");
            var target=operation=="rollback"?before:after;
            Must(terminal?.Transaction==tx&&terminal.Sequence==sequence&&terminal.Phase==(operation=="rollback"?Phase.RolledBack:Phase.Committed)&&
                terminal.Evidence is {GatewayReady:true,L4Ready:true}&&terminal.Evidence.Snapshot==target.Identity,
                "licensed actual native deployment terminal evidence");
            var receiptPath=Path.Combine(journalDir,"adc-fence-"+tx+".json");
            using var receipt=JsonDocument.Parse(File.ReadAllBytes(receiptPath));
            var epoch=receipt.RootElement.GetProperty("epoch").GetInt64();
            Must(epoch>0&&receipt.RootElement.GetProperty("released").GetBoolean()&&
                receipt.RootElement.GetProperty("outcome").GetString()==(operation=="rollback"?"rolled-back":"activated"),
                "real distributed fence released only after exact native terminal evidence");
            Must(Read(config).Identity==target.Identity&&Identity(Engine.Gateway)!=oldGateway&&Identity(Engine.L4)!=oldL4,
                "licensed services restarted and all four active files verified");
            var g=Identity(Engine.Gateway);var l=Identity(Engine.L4);
            Must(Operator(migration?"recover-migration":"recover")==0&&Identity(Engine.Gateway)==g&&Identity(Engine.L4)==l,
                "shipping terminal recovery is idempotent without service mutation");
            if(rotation)
            {
                Must(terminal?.Schema==4&&Read(config).Identity==target.Identity,
                    "real signed authority transaction recorded schema-4 exact observed receipt");
                Console.WriteLine("ADC_NATIVE_DUAL_"+operation.ToUpperInvariant()+"_PASS");
                return;
            }
            if(separate)
            {
                var expectedProof=operation=="rollback"?"verify-runtime-before":"verify-runtime-after";
                var wrongProof=operation=="rollback"?"verify-runtime-after":"verify-runtime-before";
                var journalBytes=File.ReadAllBytes(receiptPath);
                int ReleaseBoundProof(string command)
                {
                    var side=command=="verify-runtime-before"?"before":"after";
                    var policyDigest=Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(policyPath)));
                    var windows=OperatingSystem.IsWindows();
                    string RequireEnv(string name)=>Environment.GetEnvironmentVariable(name)
                        ??throw new InvalidOperationException("Missing release authority fixture input.");
                    string source;
                    ProcessStartInfo info;
                    if(windows)
                    {
                        var setup=RequireEnv("GC_ADC_SIGNED_SETUP");
                        Must(Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(setup)))==RequireEnv("GC_ADC_SIGNED_SETUP_SHA256"),"signed Setup digest unchanged");
                        source=RequireEnv("GC_ADC_FINALIZER_SOURCE");
                        info=new ProcessStartInfo(setup);
                        foreach(var arg in new[]{"verify-runtime",side,policyPath,policyDigest})info.ArgumentList.Add(arg);
                    }
                    else
                    {
                        var release=Path.Combine(adcRoot,"controller","installer-authority");
                        source=File.ReadAllText(Path.Combine(commercial,"source.commit")).Trim();
                        var verifierPin=File.ReadAllText(Path.Combine(commercial,"verifier.sha256")).Trim().ToUpperInvariant();
                        var trustPin=File.ReadAllText(Path.Combine(commercial,"release.sha256")).Trim().ToUpperInvariant();
                        info=new ProcessStartInfo("/bin/bash");
                        foreach(var arg in new[]{"-p",Path.GetFullPath("ops/adc/complete-commercial-linux.sh"),source,
                            Path.Combine(release,"verifier"),verifierPin,Path.Combine(release,"trust.json"),trustPin,policyPath,policyDigest,side})
                            info.ArgumentList.Add(arg);
                    }
                    info.UseShellExecute=false;info.RedirectStandardOutput=true;info.RedirectStandardError=true;
                    using var child=Process.Start(info)??throw new InvalidOperationException("Runtime verifier unavailable.");
                    var output=child.StandardOutput.ReadToEndAsync();var error=child.StandardError.ReadToEndAsync();
                    if(!child.WaitForExit(300000)){child.Kill(true);child.WaitForExit();throw new TimeoutException("Runtime verifier timed out.");}
                    var observed=output.GetAwaiter().GetResult();_=error.GetAwaiter().GetResult();
                    var marker=(windows?"ADC_WINDOWS_SIGNED_RUNTIME_VERIFIED ":"ADC_LINUX_SIGNED_RUNTIME_VERIFIED ")+source+" "+side;
                    Must(observed.Split('\n').Any(line=>line.Trim()==marker)==(child.ExitCode==0),"release-bound runtime marker agrees with result");
                    return child.ExitCode;
                }
                // Both wrappers exercise independent release inventory checks
                // before and after the shipping authenticated runtime gate.
                Must(ReleaseBoundProof(expectedProof)==0,"licensed release-bound runtime proof confirms the terminal snapshot");
                if(before.Identity!=after.Identity)
                    Must(ReleaseBoundProof(wrongProof)==78,"licensed runtime proof rejects the opposite snapshot");
                Must(Identity(Engine.Gateway)==g&&Identity(Engine.L4)==l&&Read(config).Identity==target.Identity&&
                    File.ReadAllBytes(receiptPath).SequenceEqual(journalBytes),
                    "runtime proof is read-only and leaves terminal fence evidence unchanged");
                Console.WriteLine("ADC_LICENSED_EXACT_RUNTIME_PROOF_PASS");
            }
            if(separate&&OperatingSystem.IsLinux()&&operation=="commit"&&sequence==6)
            {
                // The shared UDP service group is live at this checkpoint.
                // Inspect via shipping licensed authority; no privileged raw
                // file reads, fabricated rows, or Gateway access to L4 state.
                var ready=false;
                for(var attempt=0;attempt<3&&!ready;attempt++)
                {
                    Must(Operator("health")==0&&healthJson is not null,"licensed health inspection executed");
                    using var health=JsonDocument.Parse(healthJson!);
                    var report=health.RootElement;
                    Must(report.GetProperty("gatewayAuthenticatedReady").GetBoolean()&&
                         report.GetProperty("l4ProcessId").GetInt32()==l.Pid&&
                         report.GetProperty("gatewayProcessId").GetInt32()==g.Pid&&
                         report.GetProperty("configSha256").GetString()==Convert.ToHexString(SHA256.HashData(target.L4Bytes())),
                        "health evidence binds both live processes and exact approved configuration");
                    ready=report.GetProperty("members").EnumerateArray().Any(row=>
                        row.GetProperty("protocol").GetString()=="UDP"&&
                        row.GetProperty("listener").GetString()=="udp"&&
                        row.GetProperty("status").GetString()=="healthy"&&
                        row.GetProperty("observedUtc").ValueKind==JsonValueKind.String);
                    if(!ready)Thread.Sleep(2000);
                }
                Must(ready&&Identity(Engine.Gateway)==g&&Identity(Engine.L4)==l&&Read(config).Identity==target.Identity,
                    "shared UDP probe evidence observed without service or configuration mutation");
                Console.WriteLine("ADC_LICENSED_CONTROLLER_HEALTH_PASS");
            }
            if(migration)Console.WriteLine("ADC_LICENSED_CUSTOMER_MIGRATION_"+operation.ToUpperInvariant()+"_PASS");
            Console.WriteLine("ADC_NATIVE_DUAL_"+operation.ToUpperInvariant()+"_PASS");
            return;
        }
        var runtime=new AdcNativeDeployment(journalDir,journalDir,activePaths[0],activePaths[1],activePaths[2],activePaths[3],
            node,keys,policy,gatewayPin,l4Pin,timeout,provisioned);
        bool failed=false;
        try{runtime.Deploy(tx,before,after,["vip-http"],grant);}
        catch(InvalidOperationException ex) when(operation=="rollback")
        {failed=true;Console.WriteLine("Expected deployment failure: "+ex);}
        var final=new AdcDeploymentJournal(journalDir).Read();
        var expectedBundle=operation=="rollback"?before:after;
        Must(final?.Transaction==tx&&final.Sequence==sequence&&final.Phase==(operation=="rollback"?Phase.RolledBack:Phase.Committed),
            "exact native transaction terminal phase");
        Must(failed==(operation=="rollback"),"candidate failure reported only for injected bind conflict");
        Must(final!.Evidence is {GatewayReady:true,L4Ready:true}&&final.Evidence.Snapshot==expectedBundle.Identity,
            "both actual engines and authenticated startup evidence verified");
        Must(Read(config).Identity==expectedBundle.Identity,"all four active files match expected exact bytes");
        Must(Identity(Engine.Gateway)!=oldGateway&&Identity(Engine.L4)!=oldL4,"both native services restarted with new process identities");
        if(separate)AdcNativeServiceControl.VerifyIndependentRunning(gatewayPin,l4Pin,timeout);
        Console.WriteLine("ADC_NATIVE_DUAL_"+operation.ToUpperInvariant()+"_PASS");
    }
}
