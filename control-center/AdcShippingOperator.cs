using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using GatewayCore.Gslb.Contracts;

/// <summary>Local-only privileged composition root. The command takes only an
/// independently pinned protected policy path, never credentials, arbitrary
/// service names or executable commands. Existing licensed fleet quorum and
/// real gateway validators are supplied by the shipping host.</summary>
internal static class AdcShippingOperator
{
    internal sealed record PinnedFile(string Path,string Sha256);
    internal sealed record BundleFiles(string Manifest,string Gateway,string L4,string ListenerSettings);
    internal sealed record PersistenceCandidateFiles(string Gateway,string L4,string? GatewayCredential=null,string? L4Credential=null);
    internal sealed record ManagementFiles(PinnedFile ClientCertificate,PinnedFile ClientKey,
        PinnedFile Root,string ServerSha256,string SessionFile,PinnedFile? InitialCredentials=null);
    internal sealed record Session(string SessionToken,string PrivacyToken);
    internal sealed record ProbeFile(string Id,string Path,byte[] Request,byte[] Expected,
        string? CertificateSha256,PinnedFile? Root);
    internal sealed record HostDocument(int Schema,string Node,PinnedFile Approval,
        string LockDirectory,string JournalDirectory,string BackupDirectory,
        BundleFiles Active,BundleFiles Candidate,string GrantFile,
        AdcNativeServiceControl.Pin GatewayService,AdcNativeServiceControl.Pin L4Service,
        Dictionary<string,string> SigningKeys,ManagementFiles Management,
        ProbeFile[] BeforeProbes,ProbeFile[] AfterProbes,bool AllowPublicL4,string? Purpose=null,
        AdcNativeUpgradeRuntime.ReleasePolicy? Upgrade=null,
        PersistenceCandidateFiles? Persistence=null);

    private static readonly JsonSerializerOptions Json=new(JsonSerializerDefaults.Web)
    {UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow};

    private static byte[] Read(string path,int limit)
    {
        if(!Path.IsPathFullyQualified(path))throw new InvalidDataException("Absolute host-provisioned path required.");
        AdcHostApproval.PrivateDirectory(Path.GetDirectoryName(path)!);
        return PrivateKeyFileSecurity.ReadPrivateFileBytes(path,"ADC operator input",limit,requireSingleLink:true);
    }
    private static byte[] ReadPinned(PinnedFile file,int limit)
    {
        if(file is null||!FleetRolloutJournal.IsDigest(file.Sha256))
            throw new InvalidDataException("Independent host file pin required.");
        var bytes=Read(file.Path,limit);
        if(!CryptographicOperations.FixedTimeEquals(SHA256.HashData(bytes),Convert.FromHexString(file.Sha256)))
        {
            CryptographicOperations.ZeroMemory(bytes);
            throw new InvalidDataException("Protected host file differs from its pin.");
        }
        return bytes;
    }
    private static T Parse<T>(byte[] bytes) where T:class
    {
        try
        {
            if(!StrictJsonPropertyNames.HasNoDuplicates(bytes))
                throw new InvalidDataException("Ambiguous or malformed protected JSON.");
            return JsonSerializer.Deserialize<T>(bytes,Json)
                ?? throw new InvalidDataException("Missing protected JSON.");
        }
        finally{CryptographicOperations.ZeroMemory(bytes);}
    }
    private static AdcDeploymentBundle Bundle(BundleFiles f,string revision,AdcProvisionedActiveStorage? active=null,
        byte[]? gatewayAuthority=null,byte[]? l4Authority=null,byte[]? gatewayCredential=null,byte[]? l4Credential=null)
    {
        byte[] Load(string path,int limit)=>active is null?Read(path,limit):active.Read(path,limit);
        return new(Load(f.Manifest,65536),Load(f.Gateway,262144),Load(f.L4,262144),revision,
            Load(f.ListenerSettings,65536),gatewayAuthority,l4Authority,gatewayCredential,l4Credential);
    }

    private static X509Certificate2 Root(PinnedFile file,List<X509Certificate2> owned)
    {
        var bytes=ReadPinned(file,65536);
        try
        {
            var cert=X509Certificate2.CreateFromPem(Encoding.UTF8.GetString(bytes));
            owned.Add(cert);
            if(!cert.Extensions.OfType<X509BasicConstraintsExtension>().Any(x=>x.CertificateAuthority))
                throw new InvalidDataException("Pinned readiness trust anchor must be a CA.");
            return cert;
        }
        finally{CryptographicOperations.ZeroMemory(bytes);}
    }
    private static X509Certificate2 Client(ManagementFiles m,List<X509Certificate2> owned)
    {
        var cert=ReadPinned(m.ClientCertificate,65536);
        byte[]? key=null;
        byte[]? pfx=null;
        try
        {
            key=ReadPinned(m.ClientKey,65536);
            using var pem=X509Certificate2.CreateFromPem(Encoding.UTF8.GetString(cert),Encoding.UTF8.GetString(key));
            pfx=pem.Export(X509ContentType.Pkcs12);
            // Windows Schannel needs an OS-backed key; avoid PersistKeySet.
            var flags=OperatingSystem.IsWindows()?X509KeyStorageFlags.UserKeySet:X509KeyStorageFlags.EphemeralKeySet;
            var client=X509CertificateLoader.LoadPkcs12(pfx,null,flags);
            owned.Add(client);
            return client;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(cert);
            if(key is not null)CryptographicOperations.ZeroMemory(key);
            if(pfx is not null)CryptographicOperations.ZeroMemory(pfx);
        }
    }
    private static AdcProtocolReadiness Probes(ProbeFile[] rows,List<X509Certificate2> owned)
    {
        if(rows is not {Length:>=1 and <=56})throw new InvalidDataException("Protected probe catalog required.");
        return new AdcProtocolReadiness(rows.Select(row=>new AdcProtocolReadiness.Probe(row.Id,row.Path,
            row.Request,row.Expected,row.CertificateSha256,row.Root is null?null:Root(row.Root,owned))),
            TimeSpan.FromSeconds(5));
    }


    private sealed record ProbeRow(string Protocol,string Listener,int MemberIndex,string Host,int Port,int Weight,
        string Status,DateTimeOffset? ObservedUtc);
    private sealed record HealthReport(int Schema,string ConfigSha256,string Instance,int ProcessId,bool Running,
        DateTimeOffset PublishedUtc,ProbeRow[] Members,string? AuthoritySha256=null,bool? AuthorityReady=null);

    // Only fixed configuration-derived endpoints are emitted. Never print
    // the role file verbatim, untrusted error text, credentials or cookies.
    private static int ReportHealth(HostDocument cfg,AdcHostApproval.Document approved,FleetQuorum quorum,
        AdcProvisionedActiveStorage storage,AdcManagementReadiness management)
    {
        const string binary="/opt/gatewaycore/adc/l4/L4Proxy";
        var timeout=TimeSpan.FromSeconds(30);
        void Majority()
        {
            using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(20));
            quorum.VerifyAvailability(deadline.Token).GetAwaiter().GetResult();
        }
        using(var checkedLock=PrivateKeyFileSecurity.OpenPrivateFileRead(Path.Combine(cfg.LockDirectory,"adc-host.lock"),
            "ADC health inspection lock",requireSingleLink:true)){}
        using var gate=new FileStream(Path.Combine(cfg.LockDirectory,"adc-host.lock"),FileMode.Open,FileAccess.ReadWrite,FileShare.None);
        Majority();
        var bundle=Bundle(cfg.Active,approved.ApprovedRevision,storage);
        if(bundle.Identity!=approved.Before&&bundle.Identity!=approved.After)
            throw new InvalidDataException("Active configuration is not covered by approved health inspection.");
        var initial=cfg.Purpose=="initial-activation";
        var l4Pin=initial?AdcNativeServiceControl.BootState(AdcNativeServiceControl.Engine.L4,cfg.L4Service,timeout).Current:cfg.L4Service;
        var gatewayPin=initial?AdcNativeServiceControl.BootState(AdcNativeServiceControl.Engine.Gateway,cfg.GatewayService,timeout).Current:cfg.GatewayService;
        var native=new AdcNativeServiceControl(AdcNativeServiceControl.Engine.L4,l4Pin,()=>{},timeout);
        var gateway=new AdcNativeServiceControl(AdcNativeServiceControl.Engine.Gateway,gatewayPin,()=>{},timeout);
        var l=native.RunningIdentity();var g=gateway.RunningIdentity();
        AdcNativeServiceControl.VerifyIndependentRunning(gatewayPin,l4Pin,timeout);
        var report=Parse<HealthReport>(OperatingSystem.IsWindows()?AdcProvisionedActiveStorage.ReadWindowsRoleHealth():
            Encoding.UTF8.GetBytes(AdcNativeServiceControl.Run("/usr/sbin/runuser",
                ["-u","gateway-l4","--","/usr/bin/env","-i","PATH=/usr/bin:/bin",binary,"--adc-role-health",quorum.Scope],timeout)));
        var now=DateTimeOffset.UtcNow;
        var digest=Convert.ToHexString(SHA256.HashData(bundle.L4Bytes()));
        if(report.Schema!=1||report.ConfigSha256!=digest||report.ProcessId!=l.Pid||!report.Running||
            !Guid.TryParseExact(report.Instance,"N",out _)||report.PublishedUtc>now.AddSeconds(1)||
            report.PublishedUtc<now.AddSeconds(-10)||report.PublishedUtc.UtcDateTime.Ticks<l.StartUtcTicks||
            report.Members is not {Length:>=1 and <=320})
            throw new InvalidDataException("L4 health evidence is stale or does not identify the running configuration.");
        var transport=JsonNode.Parse(bundle.L4Bytes())!.AsObject();
        if(!EngineConfigContract.Validate("l4",transport,cfg.AllowPublicL4))
            throw new InvalidDataException("Active transport configuration refused.");
        var rows=report.Members.ToDictionary(x=>(x.Protocol,x.Listener,x.MemberIndex));
        var output=new List<object>();
        foreach(var protocol in new[]{"TCP","UDP"})
        {
            if(transport[protocol=="TCP"?"Tcp":"Udp"] is not JsonArray listeners)continue;
            foreach(var item in listeners)
            {
                var listener=item!.AsObject();
                var id=listener["Name"]!.GetValue<string>();
                var interval=listener[protocol=="TCP"?"ProbeIntervalSeconds":"UdpProbeIntervalSeconds"]?.GetValue<int>()??2;
                var backends=listener["Backends"]!.AsArray();
                for(int index=0;index<backends.Count;index++)
                {
                    var backend=backends[index]!.AsObject();
                    var host=backend["Host"]!.GetValue<string>();var port=backend["Port"]!.GetValue<int>();
                    var weight=backend["Weight"]?.GetValue<int>()??1;
                    if(!rows.Remove((protocol,id,index),out var row)||row.Host!=host||row.Port!=port||row.Weight!=weight||
                        row.Status is not ("healthy" or "unhealthy" or "unknown" or "draining" or "not-configured"))
                        throw new InvalidDataException("L4 probe inventory differs from active configuration.");
                    var status="unknown";
                    DateTimeOffset? observed=null;
                    if(backend["DrainNewConnections"]?.GetValue<bool>()==true)status="draining";
                    else if(protocol=="UDP"&&listener["UdpProbePayload"] is null)status="not-configured";
                    else if(row.Status is "healthy" or "unhealthy"&&row.ObservedUtc is { } at&&
                        at<=report.PublishedUtc&&at.UtcDateTime.Ticks>=l.StartUtcTicks&&
                        at>=now.AddSeconds(-Math.Clamp(interval*3+5,8,185)))
                    {status=row.Status;observed=at;}
                    output.Add(new{protocol,listener=id,memberIndex=index,host,port,weight,status,observedUtc=observed});
                }
            }
        }
        if(rows.Count!=0)throw new InvalidDataException("Unexpected L4 probe evidence members.");
        using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(6));
        var gatewayReady=management.VerifyAsync(bundle,deadline.Token).GetAwaiter().GetResult();
        if(native.RunningIdentity()!=l||gateway.RunningIdentity()!=g||
            Bundle(cfg.Active,approved.ApprovedRevision,storage).Identity!=bundle.Identity)
            throw new InvalidOperationException("Engine identities or active configuration changed during health inspection.");
        Majority();
        if(!gatewayReady)throw new InvalidOperationException("Authenticated Gateway readiness not verified.");
        var sanitized=JsonSerializer.SerializeToUtf8Bytes(new{schema=1,configSha256=digest,
            gatewayConfigSha256=bundle.Identity.GatewayConfigSha256,planSha256=bundle.Identity.PlanSha256,
            l4ProcessId=l.Pid,gatewayProcessId=g.Pid,gatewayAuthenticatedReady=gatewayReady,
            observedUtc=now,members=output},Json);
        storage.PublishSharedHealth(sanitized);
        Console.WriteLine(Encoding.UTF8.GetString(sanitized));
        return 0;
    }

    private static int RunUpgrade(string[] args,HostDocument cfg,AdcHostApproval approval,FleetQuorum quorum,Action requireLicense)
    {
        Console.Error.WriteLine("ADC_UPGRADE_STAGE policy");
        if(cfg.Management.InitialCredentials is not null)throw new InvalidDataException("Upgrade requires existing authenticated administration.");
        var a=approval.Read();var release=cfg.Upgrade!;
        var authorityUpgrade=cfg.Schema==3&&cfg.Purpose=="persistence-two-version-upgrade";
        if(authorityUpgrade)AdcUpgradeCoordinator.RequireStablePersistence(a.Before,a.After);
        var splitUpgrade=authorityUpgrade&&a.Before.GatewayCredentialSha256 is not null;
        if(splitUpgrade!=(cfg.Persistence?.GatewayCredential is not null)||
            splitUpgrade!=(cfg.Persistence?.L4Credential is not null))
            throw new InvalidDataException("Upgrade credential inventory must match approved snapshot.");
        var persistence=authorityUpgrade?AdcPersistenceDeploymentFiles.Commissioned(splitUpgrade):null;
        var preparation=new AdcCustomerMigrationPreparation(cfg.BackupDirectory,args[3],quorum.Scope,approval,
            allowPersistenceUpgrade:authorityUpgrade);
        Console.Error.WriteLine("ADC_UPGRADE_STAGE storage");
        var storage=AdcNativeUpgradeRuntime.Storage(cfg);
        var intent=new AdcUpgradeCoordinator.Intent(a.Transaction,a.Sequence,quorum.Scope,args[3],
            release.PreviousSource,release.TargetSource,a.Before,a.After);
        AdcHostApproval.PrivateDirectory(cfg.LockDirectory);
        var lockPath=Path.Combine(cfg.LockDirectory,"adc-host.lock");
        using(var verified=PrivateKeyFileSecurity.OpenPrivateFileRead(lockPath,"ADC upgrade host lock",requireSingleLink:true)){}
        using var gate=new FileStream(lockPath,FileMode.Open,FileAccess.ReadWrite,FileShare.None);
        var fence=new AdcFenceLifecycle(cfg.LockDirectory,approval,new AdcRaftFence(quorum));
        bool acquired=false;
        void Require()
        {
            requireLicense();
            var bytes=ReadPinned(new(args[2],args[3]),262144);CryptographicOperations.ZeroMemory(bytes);
            if(acquired)fence.Assert();
            else
            {
                using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(20));
                quorum.VerifyAvailability(deadline.Token).GetAwaiter().GetResult();
            }
        }
        AdcDeploymentBundle ReadUpgradeBundle(bool current)
        {
            var source=current?cfg.Active:cfg.Candidate;
            var activeStorage=current?storage:null;
            if(persistence is null)return Bundle(source,a.ApprovedRevision,activeStorage);
            byte[]? gatewayAuthority=null,l4Authority=null,gatewayCredential=null,l4Credential=null;
            try
            {
                if(current)(gatewayAuthority,l4Authority)=persistence.Read();
                else
                {
                    gatewayAuthority=Read(cfg.Persistence!.Gateway,16384);
                    l4Authority=Read(cfg.Persistence.L4,16384);
                }
                if(splitUpgrade)
                {
                    if(current)(gatewayCredential,l4Credential)=persistence.ReadCredentials();
                    else
                    {
                        gatewayCredential=Read(cfg.Persistence!.GatewayCredential!,64);
                        l4Credential=Read(cfg.Persistence.L4Credential!,64);
                    }
                }
                return Bundle(source,a.ApprovedRevision,activeStorage,gatewayAuthority,l4Authority,gatewayCredential,l4Credential);
            }
            finally
            {
                if(gatewayAuthority is not null)CryptographicOperations.ZeroMemory(gatewayAuthority);
                if(l4Authority is not null)CryptographicOperations.ZeroMemory(l4Authority);
                if(gatewayCredential is not null)CryptographicOperations.ZeroMemory(gatewayCredential);
                if(l4Credential is not null)CryptographicOperations.ZeroMemory(l4Credential);
            }
        }
        AdcDeploymentBundle Active()=>ReadUpgradeBundle(true);
        AdcDeploymentBundle Candidate()=>ReadUpgradeBundle(false);
        bool VerifyUpgradeL4(AdcDeploymentBundle observed,AdcNativeServiceControl.ProcessIdentity identity)
        {
            Require();
            var bytes=OperatingSystem.IsWindows()?AdcProvisionedActiveStorage.ReadWindowsRoleHealth():
                Encoding.UTF8.GetBytes(AdcNativeServiceControl.Run("/usr/sbin/runuser",
                    ["-u","gateway-l4","--","/usr/bin/env","-i","PATH=/usr/bin:/bin",
                     "/opt/gatewaycore/adc/l4/L4Proxy","--adc-role-health",quorum.Scope],TimeSpan.FromSeconds(10)));
            var verified=AdcManagementReadiness.MatchesL4Authority(bytes,observed.Identity,identity.Pid,
                identity.StartUtcTicks,DateTimeOffset.UtcNow);
            Require();
            return verified;
        }
        void VerifyGrant(AdcDeploymentBundle before,AdcDeploymentBundle after)
        {
            Require();
            var grant=Parse<FleetConfigSignature.SignedV2>(Read(cfg.GrantFile,16384));
            var now=DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            if(before.Identity!=a.Before||after.Identity!=a.After)
            {
                Console.Error.WriteLine("ADC_UPGRADE_STAGE grant-snapshot-mismatch");
                throw new InvalidOperationException("Exact approved upgrade snapshot required.");
            }
            if(grant.Sequence!=a.Sequence)
            {
                Console.Error.WriteLine("ADC_UPGRADE_STAGE grant-sequence-mismatch");
                throw new InvalidOperationException("Exact approved upgrade sequence required.");
            }
            if(!FleetConfigSignature.ValidExpiration(grant.ExpiresUnixSeconds,now))
            {
                Console.Error.WriteLine("ADC_UPGRADE_STAGE grant-window-refused");
                throw new InvalidOperationException("Unexpired signed upgrade grant required.");
            }
            if(grant.ExpiresUnixSeconds-now<=30)Console.Error.WriteLine("ADC_UPGRADE_STAGE grant-window-low");
            if(!AdcDeploymentAuthorization.Verify(cfg.SigningKeys,a.Transaction,cfg.Node,before,after,grant,now))
            {
                Console.Error.WriteLine("ADC_UPGRADE_STAGE grant-signature-refused");
                throw new InvalidOperationException("Signed upgrade configuration grant refused.");
            }
            approval.RequireGatewayTransition(before,after);
        }
        var owned=new List<X509Certificate2>();
        try
        {
            var management=new AdcManagementReadiness(Client(cfg.Management,owned),cfg.Management.ServerSha256,
                Root(cfg.Management.Root,owned),()=>
                {
                    var session=Parse<Session>(Read(cfg.Management.SessionFile,32768));
                    return(session.SessionToken,session.PrivacyToken);
                },null);
            var beforeProbes=Probes(cfg.BeforeProbes,owned);var afterProbes=Probes(cfg.AfterProbes,owned);
            AdcNativeHostLifecycle Host(AdcDeploymentBundle b)=>new(new AdcActivationHostPolicy(approval,Require,
                b.Identity==a.Before?beforeProbes:b.Identity==a.After?afterProbes:throw new InvalidDataException("Unapproved upgrade snapshot."),
                management,GatewayChangeValidation.ValidateDeployment,cfg.AllowPublicL4,
                authorityUpgrade?VerifyUpgradeL4:null),
                cfg.GatewayService,cfg.L4Service,TimeSpan.FromSeconds(30));
            Console.Error.WriteLine("ADC_UPGRADE_STAGE runtime");
            var runtime=new AdcNativeUpgradeRuntime(release,cfg,approval,preparation,storage,Active,Candidate,Host,quorum.Scope,Require,persistence);
            var coordinator=new AdcUpgradeCoordinator(cfg.JournalDirectory,intent,runtime);
            Console.Error.WriteLine("ADC_UPGRADE_STAGE authority");
            Require();
            Console.Error.WriteLine("ADC_UPGRADE_STAGE history");
            var history=new AdcDeploymentJournal(cfg.JournalDirectory);
            Console.Error.WriteLine("ADC_UPGRADE_STAGE history-upgrade-receipt");
            var existing=coordinator.Read();
            Console.Error.WriteLine("ADC_UPGRADE_STAGE history-deployment-receipt");
            var prior=history.Read();
            var alreadyReconciled=existing is {Phase:AdcUpgradeCoordinator.Phase.Committed or AdcUpgradeCoordinator.Phase.RolledBack}&&
                prior==AdcDeploymentJournal.UpgradeBaseline(existing);
            if(!alreadyReconciled&&prior is not null&&(prior.Phase is not (AdcDeploymentJournal.Phase.Committed or AdcDeploymentJournal.Phase.RolledBack)||
                prior.Sequence>=a.Sequence||(prior.Phase==AdcDeploymentJournal.Phase.Committed?prior.After:prior.Before)!=a.Before))
            {
                Console.Error.WriteLine("ADC_UPGRADE_STAGE history-baseline-refused");
                throw new InvalidOperationException("Previous deployment is unresolved or differs from the approved baseline.");
            }
            int ReportTerminal(AdcUpgradeCoordinator.Receipt terminal)
            {
                requireLicense();
                if(coordinator.Read()!=terminal||history.Read()!=AdcDeploymentJournal.UpgradeBaseline(terminal))
                    throw new InvalidOperationException("Exact durable upgrade and deployment history required.");
                fence.RequireReleasedUpgrade(terminal);
                Console.Error.WriteLine("ADC_UPGRADE_STAGE transaction-fence-released");
                Console.WriteLine("ADC_TWO_VERSION_UPGRADE_"+terminal.Phase.ToString().ToUpperInvariant());
                return terminal.Phase==AdcUpgradeCoordinator.Phase.Committed||args[1] is "recover-upgrade" or "recover-upgrade-after-reboot"?0:78;
            }
            if(args[1]=="prepare-upgrade")
            {
                if(coordinator.Read() is not null)throw new InvalidOperationException("Upgrade already dispatched.");
                var before=Active();var after=Candidate();
                Console.Error.WriteLine("ADC_UPGRADE_STAGE grant");
                VerifyGrant(before,after);
                Console.Error.WriteLine("ADC_UPGRADE_STAGE verify-pair");
                runtime.VerifyWorkerAndPair();
                Console.Error.WriteLine("ADC_UPGRADE_STAGE observe-previous");
                var observed=runtime.Observe();
                if(observed.Source!=release.PreviousSource||observed.Configuration!=a.Before||!observed.GatewayReady||!observed.L4Ready)
                    throw new InvalidOperationException("Healthy previous release required.");
                Console.Error.WriteLine("ADC_UPGRADE_STAGE validate-candidate");
                Host(after).ValidateShippingConfigurations(after);
                Console.Error.WriteLine("ADC_UPGRADE_STAGE prepare-backup");
                preparation.Prepare(before,()=>VerifyGrant(Active(),Candidate()));
                Console.WriteLine("ADC_TWO_VERSION_UPGRADE_PREPARED");return 0;
            }
            Console.Error.WriteLine("ADC_UPGRADE_STAGE prepared-archive");
            preparation.RequirePrepared();
            if(args[1]=="verify-upgrade-reboot")
            {
                if(!alreadyReconciled||existing is null||!release.GatewayBoot||!release.L4Boot)
                    throw new InvalidOperationException("Reconciled terminal upgrade with both automatic startup policies required.");
                fence.RequireReleasedUpgrade(existing);
                var boot=coordinator.VerifyAfterReboot();
                fence.RequireReleasedUpgrade(existing);
                if(history.Read()!=prior)throw new InvalidOperationException("Deployment history changed during reboot proof.");
                Console.WriteLine("ADC_UPGRADE_POST_REBOOT_VERIFIED previous="+boot.Previous+" current="+boot.Current);
                return 0;
            }
            if(args[1]=="recover-upgrade-after-reboot")
            {
                // Must have a durable dispatch intent from an earlier OS
                // boot, not merely a service restart or a fabricated PID.
                _=coordinator.RequireChangedBoot();
            }
            if(existing is {Phase:AdcUpgradeCoordinator.Phase.Committed or AdcUpgradeCoordinator.Phase.RolledBack})
            {
                if(args[1] is not ("recover-upgrade" or "recover-upgrade-after-reboot"))throw new InvalidOperationException("Upgrade already terminal.");
                requireLicense();
                if(!alreadyReconciled)
                {
                    fence.Acquire(recoveryOnly:true);acquired=true;
                    Require();history.ReconcileUpgrade(existing,Require);
                }
                fence.CompleteUpgradeWithRecovery(existing);acquired=false;
                return ReportTerminal(existing);
            }
            if(args[1]=="upgrade")
            {
                if(existing is not null)throw new InvalidOperationException("Interrupted upgrade requires recovery.");
                Console.Error.WriteLine("ADC_UPGRADE_STAGE dispatch-grant");
                VerifyGrant(Active(),Candidate());
                Console.Error.WriteLine("ADC_UPGRADE_STAGE dispatch-pair");
                runtime.VerifyWorkerAndPair();
                Console.Error.WriteLine("ADC_UPGRADE_STAGE dispatch-candidate");
                Host(Candidate()).ValidateShippingConfigurations(Candidate());
            }
            Console.Error.WriteLine("ADC_UPGRADE_STAGE dispatch-fence");
            fence.Acquire(recoveryOnly:args[1] is "recover-upgrade" or "recover-upgrade-after-reboot");acquired=true;
            Console.Error.WriteLine("ADC_UPGRADE_STAGE dispatch-fence-held");
            try
            {
                Require();
                AdcUpgradeCoordinator.Receipt terminal;
                if(args[1]=="upgrade")
                {
                    Console.Error.WriteLine("ADC_UPGRADE_STAGE fenced-grant");
                    VerifyGrant(Active(),Candidate());
                    Console.Error.WriteLine("ADC_UPGRADE_STAGE transaction-run");
                    terminal=coordinator.Run();
                }
                else terminal=existing is null?coordinator.RecoverUndispatched():coordinator.Recover();
                Console.Error.WriteLine("ADC_UPGRADE_STAGE transaction-reconcile");
                Require();history.ReconcileUpgrade(terminal,Require);
                Console.Error.WriteLine("ADC_UPGRADE_STAGE transaction-fence-release");
                Require();fence.CompleteUpgradeWithRecovery(terminal);acquired=false;
                return ReportTerminal(terminal);
            }
            catch
            {
                var terminal=coordinator.Read();
                if(terminal is {Phase:AdcUpgradeCoordinator.Phase.Committed or AdcUpgradeCoordinator.Phase.RolledBack})
                {
                    requireLicense();
                    if(history.Read()!=AdcDeploymentJournal.UpgradeBaseline(terminal))
                    {
                        Require();history.ReconcileUpgrade(terminal,Require);
                    }
                    Console.Error.WriteLine("ADC_UPGRADE_STAGE transaction-completion-recovery");
                    fence.CompleteUpgradeWithRecovery(terminal);acquired=false;
                    // Do not discard a successfully reconciled, immutable
                    // completion by rethrowing a lost-response exception.
                    return ReportTerminal(terminal);
                }
                throw;
            }
        }
        finally{foreach(var cert in owned)cert.Dispose();}
    }

#if GATEWAYCORE_COMMERCIAL
    // Independent signed operation preflight. Deliberately never enters the
    // old licensed runtime/activation/upgrade path, never restarts services,
    // writes configuration, opens management sessions or acquires a fence.
    // Reuse the actual schema-2 host layout, exact snapshots, signed grant
    // and shipping validators instead of accepting a parallel policy format.
    internal static void VerifyIndependentPreflight(string path,GatewayCore.Licensing.AdcDeploymentOperationPermit permit)
    {
        var intent=permit.Operation;
        permit.RequireFresh(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        var cfg=Parse<HostDocument>(ReadPinned(new(path,intent.PolicySha256),262144));
        if(cfg.Schema!=2||cfg.Purpose is not null||cfg.Upgrade is not null||cfg.Persistence is not null||
            cfg.Node!=intent.Node||cfg.Approval is null||cfg.Approval.Sha256!=intent.HostApprovalSha256||
            cfg.Active is null||cfg.Candidate is null||cfg.Management is null||
            cfg.Management.InitialCredentials is not null||cfg.Management.ClientCertificate is null||
            cfg.Management.ClientKey is null||cfg.Management.Root is null||
            cfg.GatewayService is null||cfg.L4Service is null||cfg.BeforeProbes is null||cfg.AfterProbes is null||
            cfg.SigningKeys is not {Count:>=1 and <=16}||cfg.SigningKeys.Any(x=>x.Key!=FleetConfigSignature.KeyIdFromPublicKey(x.Value)))
            throw new InvalidDataException("Exact ordinary independent deployment preflight required.");
        if(AdcPersistenceDeploymentFiles.HasCommissionedInputs())
            throw new InvalidOperationException("Commissioned persistence requires a dedicated independent authority contract.");
        string[] Paths(BundleFiles b)=>[b.Manifest,b.Gateway,b.L4,b.ListenerSettings];
        var inputs=new List<string>{path,cfg.Approval.Path,cfg.GrantFile,cfg.Management.ClientCertificate.Path,
            cfg.Management.ClientKey.Path,cfg.Management.Root.Path,cfg.Management.SessionFile};
        foreach(var probe in cfg.BeforeProbes.Concat(cfg.AfterProbes))
        {
            if(probe is null)throw new InvalidDataException("Missing protected probe.");
            if(probe.Root is not null)inputs.Add(probe.Root.Path);
        }
        AdcHostPathLayout.Validate(Paths(cfg.Active),Paths(cfg.Candidate),inputs,
            [cfg.LockDirectory,cfg.JournalDirectory,cfg.BackupDirectory]);
        var approval=new AdcHostApproval(cfg.Approval.Path,cfg.Approval.Sha256);
        var approved=approval.Read();
        if(approved.Schema!=3||approved.Node!=intent.Node||approved.Transaction!=intent.Transaction||
            approved.Sequence!=intent.Sequence||approved.MinimumFenceEpoch!=intent.MinimumFenceEpoch)
            throw new InvalidDataException("Signed operation differs from protected host approval.");
        AdcHostApproval.PrivateDirectory(cfg.LockDirectory);
        var lockPath=Path.Combine(cfg.LockDirectory,"adc-host.lock");
        using(var verified=PrivateKeyFileSecurity.OpenPrivateFileRead(lockPath,"ADC independent preflight lock",requireSingleLink:true)){}
        using var gate=new FileStream(lockPath,FileMode.Open,FileAccess.ReadWrite,FileShare.None);
        // Only configured, separate permanent service principals are checked.
        // The new peer proofs validate their independent keys; normal running
        // managed-role authorization is NOT inferred from this preflight.
        var identities=AdcNativeServiceControl.VerifyIndependentConfigured(cfg.GatewayService,cfg.L4Service,TimeSpan.FromSeconds(30));
        var storage=new AdcProvisionedActiveStorage(cfg.Active.Manifest,cfg.Active.Gateway,cfg.Active.L4,cfg.Active.ListenerSettings,
            identities.Gateway,identities.L4);
        var before=Bundle(cfg.Active,approved.ApprovedRevision,storage);
        var after=Bundle(cfg.Candidate,approved.ApprovedRevision);
        if(before.Identity!=approved.Before||after.Identity!=approved.After)
            throw new InvalidDataException("Preflight snapshot differs from independently approved bytes.");
        var grant=Parse<FleetConfigSignature.SignedV2>(ReadPinned(new(cfg.GrantFile,intent.GrantSha256),16384));
        if(grant.Sequence!=intent.Sequence||
            !AdcDeploymentAuthorization.Verify(cfg.SigningKeys,intent.Transaction,intent.Node,before,after,grant,
                DateTimeOffset.UtcNow.ToUnixTimeSeconds()))
            throw new InvalidDataException("Signed configuration grant refused.");
        approval.RequireGatewayTransition(before,after);
        var owned=new List<X509Certificate2>();
        try
        {
            foreach(var (bundle,probes) in new[]{(before,cfg.BeforeProbes),(after,cfg.AfterProbes)})
            {
                if(JsonNode.Parse(bundle.L4Bytes()) is not JsonObject l4||!EngineConfigContract.Validate("l4",l4,cfg.AllowPublicL4))
                    throw new InvalidDataException("Shipping L4 validator refused signed snapshot.");
                GatewayChangeValidation.ValidateDeployment(bundle);
                Probes(probes,owned).RequireCoverage(bundle.Plan);
            }
            if(Bundle(cfg.Active,approved.ApprovedRevision,storage).Identity!=before.Identity||
                Bundle(cfg.Candidate,approved.ApprovedRevision).Identity!=after.Identity)
                throw new InvalidOperationException("Protected preflight snapshot changed.");
            _=approval.Read();
            permit.RequireFresh(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        }
        finally{foreach(var certificate in owned)certificate.Dispose();}
    }
#endif

    internal static int Run(string[] args,FleetQuorum quorum,bool requireProvisioned=false,Action? requireLicense=null,Func<bool>? activationMayProceed=null)
    {
        if(args.Length!=4||args[1] is not ("deploy" or "recover" or "verify-identities" or "activate" or "recover-activation" or "enable-boot" or "recover-boot" or "verify-reboot" or "health" or "verify-runtime-before" or "verify-runtime-after" or "prepare-migration" or "migrate-state" or "recover-migration" or "prepare-upgrade" or "upgrade" or "recover-upgrade" or "verify-upgrade-reboot" or "recover-upgrade-after-reboot"))
            throw new InvalidDataException("Expected --adc-deploy deploy|recover|verify-identities protected-policy-path SHA256.");
        if(args[1]=="activate")AdcInitialTiming.Mark("read-policy");
        var cfg=Parse<HostDocument>(ReadPinned(new(args[2],args[3]),262144));
        bool authorityInitial=cfg.Schema==3&&cfg.Purpose=="persistence-initial-activation";
        bool authorityUpgrade=cfg.Schema==3&&cfg.Purpose=="persistence-two-version-upgrade";
        bool rotation=cfg.Schema==3&&!authorityInitial&&!authorityUpgrade;
        bool enrollment=rotation&&cfg.Purpose=="persistence-enrollment";
        bool boundAuthority=rotation||authorityInitial||authorityUpgrade;
        if(authorityInitial?(!requireProvisioned||cfg.Persistence is null||
            args[1] is not ("activate" or "recover-activation" or "enable-boot" or "recover-boot" or "verify-reboot")):
            authorityUpgrade?(!requireProvisioned||cfg.Persistence is null||
                args[1] is not ("prepare-upgrade" or "upgrade" or "recover-upgrade" or "verify-upgrade-reboot" or "recover-upgrade-after-reboot")):
            rotation?(!requireProvisioned||cfg.Purpose is not ("persistence-rotation" or "persistence-enrollment" or "persistence-split-rotation")||cfg.Persistence is null||
            args[1] is not ("deploy" or "recover")):cfg.Persistence is not null)
            throw new InvalidDataException("Dedicated licensed authority operation policy required.");
        var upgrade=args[1] is "prepare-upgrade" or "upgrade" or "recover-upgrade" or "verify-upgrade-reboot" or "recover-upgrade-after-reboot";
        if(upgrade?(!requireProvisioned||requireLicense is null||cfg.Upgrade is null||
            cfg.Purpose!=(authorityUpgrade?"persistence-two-version-upgrade":"two-version-upgrade")):cfg.Upgrade is not null)
            throw new InvalidDataException("Dedicated licensed two-version upgrade policy required.");
        var health=args[1]=="health";
        var migration=args[1] is "prepare-migration" or "migrate-state" or "recover-migration";
        var preparing=args[1]=="prepare-migration";
        var runtimeProof=preparing||args[1] is "verify-runtime-before" or "verify-runtime-after";
        if((health||runtimeProof||migration)&&!requireProvisioned)
            throw new InvalidOperationException("Licensed controller health inspection required.");
        var rebootProof=args[1]=="verify-reboot";
        var boot=rebootProof||args[1] is "enable-boot" or "recover-boot";
        var activation=boot||args[1] is "activate" or "recover-activation";
        if(boundAuthority ? false : upgrade ? cfg.Schema!=2 : migration ? (cfg.Schema!=2||cfg.Purpose!="customer-state-migration") :
            health||runtimeProof ? (cfg.Schema!=2||cfg.Purpose is not (null or "initial-activation" or "customer-state-migration")) :
            activation?(!requireProvisioned||cfg.Schema!=2||cfg.Purpose!="initial-activation"):cfg.Purpose is not null)
            throw new InvalidDataException("Dedicated initial-activation policy required; cannot reuse deployment approval.");
        if((requireProvisioned&&cfg.Schema is not (2 or 3))||cfg.Schema is not (1 or 2 or 3) || cfg.SigningKeys is not {Count:>=1 and <=16} ||
            cfg.SigningKeys.Any(x=>x.Key!=FleetConfigSignature.KeyIdFromPublicKey(x.Value)) ||
            cfg.Active is null||cfg.Candidate is null||cfg.Management is null||cfg.Approval is null||
            cfg.GatewayService is null||cfg.L4Service is null)
            throw new InvalidDataException("Invalid protected operator policy.");
        // Validate the complete local layout before loading credentials or
        // acquiring the distributed fence. A candidate must never be one
        // of the files which this transaction overwrites during deployment.
        static string[] Paths(BundleFiles b)=>[b.Manifest,b.Gateway,b.L4,b.ListenerSettings];
        if(cfg.Management.ClientCertificate is null||cfg.Management.ClientKey is null||
            cfg.Management.Root is null||cfg.BeforeProbes is null||cfg.AfterProbes is null)
            throw new InvalidDataException("Incomplete protected operator inputs.");
        if(cfg.Management.InitialCredentials is not null&&!activation&&!health&&!runtimeProof)
            throw new InvalidDataException("Initial credentials forbidden for ordinary deployment.");
        var inputs=new List<string>{args[2],cfg.Approval.Path,cfg.GrantFile,
            cfg.Management.ClientCertificate.Path,cfg.Management.ClientKey.Path,
            cfg.Management.Root.Path,cfg.Management.SessionFile};
        if(cfg.Management.InitialCredentials is { } initialCredentials)inputs.Add(initialCredentials.Path);
        if(upgrade)
        {
            if(cfg.Upgrade!.Verifier is null||cfg.Upgrade.Trust is null)throw new InvalidDataException("Independent release authority required.");
            inputs.AddRange([cfg.Upgrade.Verifier.Path,cfg.Upgrade.Trust.Path]);
        }
        foreach(var probe in cfg.BeforeProbes.Concat(cfg.AfterProbes))
        {
            if(probe is null)throw new InvalidDataException("Missing protected probe.");
            if(probe.Root is not null)inputs.Add(probe.Root.Path);
        }
        if(activation)AdcInitialTiming.Mark("validate-host-layout");
        if(boot)AdcInitialTiming.Mark("boot-policy-layout");
        var splitRotation=(rotation && cfg.Purpose=="persistence-split-rotation") ||
            ((authorityInitial || authorityUpgrade) && (cfg.Persistence?.GatewayCredential is not null || cfg.Persistence?.L4Credential is not null));
        if(splitRotation && (cfg.Persistence!.GatewayCredential is null || cfg.Persistence.L4Credential is null))
            throw new InvalidDataException("Paired protected candidate credentials required.");
        if(!splitRotation && cfg.Persistence is { } pf && (pf.GatewayCredential is not null || pf.L4Credential is not null))
            throw new InvalidDataException("Credential inputs require dedicated split authority lifecycle.");
        var persistence=boundAuthority?AdcPersistenceDeploymentFiles.Commissioned(splitRotation):null;
        var activePaths=Paths(cfg.Active);
        var candidatePaths=Paths(cfg.Candidate);
        if(boundAuthority)
        {
            activePaths=activePaths.Concat(persistence!.Paths).ToArray();
            candidatePaths=candidatePaths.Concat(new[]{cfg.Persistence!.Gateway,cfg.Persistence.L4}).ToArray();
            if(splitRotation)candidatePaths=candidatePaths.Concat(new[]{cfg.Persistence.GatewayCredential!,cfg.Persistence.L4Credential!}).ToArray();
        }
        AdcHostPathLayout.Validate(activePaths,candidatePaths,inputs,
            [cfg.LockDirectory,cfg.JournalDirectory,cfg.BackupDirectory],boundAuthority,splitRotation);
        var approval=new AdcHostApproval(cfg.Approval.Path,cfg.Approval.Sha256,allowPersistence:boundAuthority,allowEnrollment:enrollment);
        var approved=approval.Read();
        if(approved.Schema!=(enrollment?5:boundAuthority?4:3)||approved.Node!=cfg.Node)
            throw new InvalidDataException("Node-bound matching deployment approval required.");
        if(authorityInitial)AdcInitialActivation.RequireStableAuthority(approved);
        if(authorityUpgrade)AdcUpgradeCoordinator.RequireStablePersistence(approved.Before,approved.After);
        // No forward legacy operation may ignore already commissioned
        // authority files. Keep recovery of previously journaled work
        // available, but require the new explicit contract for rotation.
        if(requireProvisioned&&!rotation&&!authorityUpgrade&&
            args[1] is ("deploy" or "prepare-migration" or "migrate-state" or "prepare-upgrade" or "upgrade")&&
            AdcPersistenceDeploymentFiles.HasCommissionedInputs())
            throw new InvalidOperationException("Commissioned persistence requires authority-bound deployment; legacy migration/upgrade not supported.");
        if(upgrade)return RunUpgrade(args,cfg,approval,quorum,requireLicense!);
        var migrationPreparation=migration?new AdcCustomerMigrationPreparation(cfg.BackupDirectory,args[3],quorum.Scope,approval):null;
        if(migration&&!preparing)migrationPreparation!.RequirePrepared();
        if(args[1]=="verify-identities")
        {
            AdcNativeServiceControl.VerifyIndependentRunning(cfg.GatewayService,cfg.L4Service,TimeSpan.FromSeconds(30));
            Console.WriteLine("ADC_INDEPENDENT_SERVICE_PRINCIPALS_VERIFIED");
            return 0;
        }
        AdcProvisionedActiveStorage? provisioned=null;
        var committedOnlyRecovery=false;
        if(cfg.Schema is 2 or 3)
        {
            if(boot)AdcInitialTiming.Mark("boot-service-pins");
            var allowBootMode=boot||((health||runtimeProof)&&cfg.Purpose=="initial-activation")||args[1]=="recover-activation";
            var gatewayPin=allowBootMode?AdcNativeServiceControl.BootState(AdcNativeServiceControl.Engine.Gateway,cfg.GatewayService,TimeSpan.FromSeconds(30)).Current:cfg.GatewayService;
            var l4Pin=allowBootMode?AdcNativeServiceControl.BootState(AdcNativeServiceControl.Engine.L4,cfg.L4Service,TimeSpan.FromSeconds(30)).Current:cfg.L4Service;
            committedOnlyRecovery=!authorityInitial&&args[1]=="recover-activation"&&(gatewayPin!=cfg.GatewayService||l4Pin!=cfg.L4Service);
            if(activation)AdcInitialTiming.Mark("inspect-service-pins");
            var identities=AdcNativeServiceControl.VerifyIndependentConfigured(gatewayPin,l4Pin,TimeSpan.FromSeconds(30),
                requireProvisioned?quorum.Scope:null);
            if(activation)AdcInitialTiming.Mark("inspect-active-storage");
            if(boot)AdcInitialTiming.Mark("boot-storage");
            provisioned=new(cfg.Active.Manifest,cfg.Active.Gateway,cfg.Active.L4,cfg.Active.ListenerSettings,
                identities.Gateway,identities.L4);
        }
        var owned=new List<X509Certificate2>();
        try
        {
            var management=new AdcManagementReadiness(Client(cfg.Management,owned),cfg.Management.ServerSha256,
                Root(cfg.Management.Root,owned),()=>
                {
                    var session=Parse<Session>(Read(cfg.Management.SessionFile,32768));
                    return(session.SessionToken,session.PrivacyToken);
                },!health&&!runtimeProof&&!rebootProof&&cfg.Management.InitialCredentials is { } first?
                    new AdcInitialManagementSession(()=>Parse<AdcInitialManagementSession.ApprovedInput>(ReadPinned(first,16384))):null);
            if(health)
                return ReportHealth(cfg,approved,quorum,provisioned!,management);
            var beforeProbes=Probes(cfg.BeforeProbes,owned);
            var afterProbes=Probes(cfg.AfterProbes,owned);
            AdcProtocolReadiness Select(AdcDeploymentBundle b)=>
                b.Identity==approved.Before?beforeProbes:b.Identity==approved.After?afterProbes:
                    throw new InvalidDataException("Unapproved readiness snapshot.");
            if(runtimeProof)
            {
                // A read-only post-upgrade/rollback gate. The caller must
                // separately authenticate the installed release inventories.
                // This operation never creates an administrator session,
                // acquires a rollout fence or mutates services/configuration.
                var timeout=TimeSpan.FromSeconds(30);
                void Majority()
                {
                    using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(20));
                    quorum.VerifyAvailability(deadline.Token).GetAwaiter().GetResult();
                }
                AdcHostApproval.PrivateDirectory(cfg.LockDirectory);
                var lockPath=Path.Combine(cfg.LockDirectory,"adc-host.lock");
                using(var verified=PrivateKeyFileSecurity.OpenPrivateFileRead(lockPath,"ADC runtime proof lock",requireSingleLink:true)){}
                using var gate=new FileStream(lockPath,FileMode.Open,FileAccess.ReadWrite,FileShare.None);
                Majority();
                var beforeProof=preparing||args[1]=="verify-runtime-before";
                var expected=beforeProof?approved.Before:approved.After;
                var observed=Bundle(cfg.Active,approved.ApprovedRevision,provisioned);
                if(observed.Identity!=expected)throw new InvalidDataException("Active snapshot differs from the requested runtime proof.");
                var gPin=cfg.Purpose=="initial-activation"?AdcNativeServiceControl.BootState(
                    AdcNativeServiceControl.Engine.Gateway,cfg.GatewayService,timeout).Current:cfg.GatewayService;
                var lPin=cfg.Purpose=="initial-activation"?AdcNativeServiceControl.BootState(
                    AdcNativeServiceControl.Engine.L4,cfg.L4Service,timeout).Current:cfg.L4Service;
                AdcNativeServiceControl.RequireManagedScope(AdcNativeServiceControl.Engine.Gateway,gPin,quorum.Scope,timeout);
                AdcNativeServiceControl.RequireManagedScope(AdcNativeServiceControl.Engine.L4,lPin,quorum.Scope,timeout);
                AdcNativeServiceControl.VerifyIndependentRunning(gPin,lPin,timeout);
                var gateway=new AdcNativeServiceControl(AdcNativeServiceControl.Engine.Gateway,gPin,Majority,timeout);
                var l4=new AdcNativeServiceControl(AdcNativeServiceControl.Engine.L4,lPin,Majority,timeout);
                var g=gateway.RunningIdentity();var l=l4.RunningIdentity();
                var probes=beforeProof?beforeProbes:afterProbes;
                probes.RequireCoverage(observed.Plan);
                var runtimePolicy=new AdcActivationHostPolicy(approval,Majority,probes,management,
                    GatewayChangeValidation.ValidateDeployment,cfg.AllowPublicL4);
                var verifier=new AdcNativeHostLifecycle(runtimePolicy,gPin,lPin,timeout);
                verifier.ValidateShippingConfigurations(observed);
                var result=verifier.Probe(observed);
                if(!result.GatewayReady||!result.L4Ready||
                    Bundle(cfg.Active,approved.ApprovedRevision,provisioned).Identity!=expected||
                    gateway.RunningIdentity()!=g||l4.RunningIdentity()!=l)
                    throw new InvalidOperationException("Exact authenticated runtime proof failed or changed.");
                _=approval.Read(); // independently pinned approval must remain readable
                AdcNativeServiceControl.VerifyIndependentRunning(gPin,lPin,timeout);
                Majority();
                if(preparing)
                {
                    var candidate=Bundle(cfg.Candidate,approved.ApprovedRevision);
                    var grant=Parse<FleetConfigSignature.SignedV2>(Read(cfg.GrantFile,16384));
                    void RequireUnchanged()
                    {
                        Majority();
                        if(Bundle(cfg.Active,approved.ApprovedRevision,provisioned).Identity!=approved.Before||
                           Bundle(cfg.Candidate,approved.ApprovedRevision).Identity!=approved.After||
                           gateway.RunningIdentity()!=g||l4.RunningIdentity()!=l||grant.Sequence!=approved.Sequence||
                           !AdcDeploymentAuthorization.Verify(cfg.SigningKeys,approved.Transaction,cfg.Node,observed,candidate,grant,
                               DateTimeOffset.UtcNow.ToUnixTimeSeconds()))
                            throw new InvalidOperationException("Migration approval, baseline or live identity changed.");
                        _=approval.Read();
                    }
                    RequireUnchanged();
                    approval.RequireGatewayTransition(observed,candidate);
                    var candidatePolicy=new AdcActivationHostPolicy(approval,Majority,afterProbes,management,
                        GatewayChangeValidation.ValidateDeployment,cfg.AllowPublicL4);
                    new AdcNativeHostLifecycle(candidatePolicy,gPin,lPin,timeout).ValidateShippingConfigurations(candidate);
                    migrationPreparation!.Prepare(observed,RequireUnchanged);
                    Console.WriteLine("ADC_CUSTOMER_MIGRATION_PREPARED");
                }
                else Console.WriteLine("ADC_LICENSED_RUNTIME_VERIFIED "+(beforeProof?"before":"after"));
                return 0;
            }
            AdcDeploymentBundle RotationBundle(bool current)
            {
                var source=current?cfg.Active:cfg.Candidate;
                var storage=current?provisioned:null;
                if(persistence is null)return Bundle(source,approved.ApprovedRevision,storage);
                byte[]? gw=null,l4Bytes=null,gc=null,lc=null;
                try
                {
                    if(current && splitRotation)(gc,lc)=persistence.ReadCredentials();
                    if(!current && splitRotation)
                    {
                        gc=Read(cfg.Persistence!.GatewayCredential!,64);
                        lc=Read(cfg.Persistence.L4Credential!,64);
                    }
                    if(current)(gw,l4Bytes)=persistence.Read();
                    else
                    {
                        gw=Read(cfg.Persistence!.Gateway,16384);
                        l4Bytes=Read(cfg.Persistence.L4,16384);
                    }
                    return Bundle(source,approved.ApprovedRevision,storage,gw,l4Bytes,gc,lc);
                }
                finally
                {
                    if(gc is not null)CryptographicOperations.ZeroMemory(gc);
                    if(lc is not null)CryptographicOperations.ZeroMemory(lc);
                    if(gw is not null)CryptographicOperations.ZeroMemory(gw);
                    if(l4Bytes is not null)CryptographicOperations.ZeroMemory(l4Bytes);
                }
            }
            bool VerifyLoadedL4(AdcDeploymentBundle observed,AdcNativeServiceControl.ProcessIdentity identity)
            {
                // The existing private role-health read validates ACLs,
                // actual licensed Linux role identity and fixed path.
                var bytes=OperatingSystem.IsWindows()?AdcProvisionedActiveStorage.ReadWindowsRoleHealth():
                    Encoding.UTF8.GetBytes(AdcNativeServiceControl.Run("/usr/sbin/runuser",
                        ["-u","gateway-l4","--","/usr/bin/env","-i","PATH=/usr/bin:/bin",
                         "/opt/gatewaycore/adc/l4/L4Proxy","--adc-role-health",quorum.Scope],TimeSpan.FromSeconds(10)));
                return AdcManagementReadiness.MatchesL4Authority(bytes,observed.Identity,identity.Pid,
                    identity.StartUtcTicks,DateTimeOffset.UtcNow);
            }
            if(activation)
            {
                AdcInitialTiming.Mark("verify-activation-grant");
                if(boot)AdcInitialTiming.Mark("boot-history");
                // Fresh activation consumes its own exact signed transaction;
                // no prior live deployment journal may exist.
                if(new AdcDeploymentJournal(cfg.JournalDirectory).Read() is not null)
                    throw new InvalidOperationException("Existing deployment requires upgrade lifecycle, not fresh activation.");
                using var pairGate=authorityInitial?AdcCommissioningImport.OpenPairGate():null;
                AdcDeploymentBundle Active()=>RotationBundle(true);
                if(args[1]=="activate")
                {
                    var before=Active();var after=RotationBundle(false);
                    if(before.Identity!=approved.Before||after.Identity!=approved.After)
                        throw new InvalidDataException("Initial activation approval snapshot differs.");
                    var grant=Parse<FleetConfigSignature.SignedV2>(Read(cfg.GrantFile,16384));
                    if(grant.Sequence!=approved.Sequence||
                        !AdcDeploymentAuthorization.Verify(cfg.SigningKeys,approved.Transaction,cfg.Node,before,after,grant,
                            DateTimeOffset.UtcNow.ToUnixTimeSeconds()))
                        throw new InvalidDataException("Initial activation grant refused.");
                    beforeProbes.RequireCoverage(before.Plan);
                }
                if(authorityInitial)AdcCommissioningImport.BindPairActivation(approved,args[3],args[1]=="activate",boot);
                if(boot)AdcInitialTiming.Mark("boot-receipt-context");
                AdcBootConfiguration FencedBoot(Action require)=>new(cfg.LockDirectory,approved.Transaction,args[3],
                    cfg.GatewayService,cfg.L4Service,()=>
                    {
                        require();
                        if(Active().Identity!=approved.Before)
                            throw new InvalidOperationException("Fenced boot snapshot differs.");
                    },require);
                var initial=new AdcInitialActivation(cfg.LockDirectory,args[3],quorum.Scope,approval,new AdcRaftFence(quorum),
                    require=>new AdcNativeHostLifecycle(new AdcActivationHostPolicy(approval,require,beforeProbes,management,
                        GatewayChangeValidation.ValidateDeployment,cfg.AllowPublicL4,authorityInitial?VerifyLoadedL4:null),cfg.GatewayService,cfg.L4Service,TimeSpan.FromSeconds(30)),
                    Active,()=>AdcNativeServiceControl.VerifyIndependentRunning(cfg.GatewayService,cfg.L4Service,TimeSpan.FromSeconds(30)),
                    ()=>AdcNativeServiceControl.InspectStoppedBaseline(cfg.GatewayService,cfg.L4Service,TimeSpan.FromSeconds(30)),
                    activationMayProceed,authorityInitial?(outcome,require)=>
                        AdcCommissioningImport.FinishPairActivation(approved,args[3],outcome,require):null,
                    authorityInitial?require=>FencedBoot(require).EnableWithinActivation():null,
                    authorityInitial?require=>FencedBoot(require).RestoreWithinActivation():null);
                if(boot)
                {
                    AdcInitialTiming.Mark("boot-transaction");
                    void Majority()
                    {
                        using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(20));
                        quorum.VerifyAvailability(deadline.Token).GetAwaiter().GetResult();
                    }
                    var startup=new AdcBootConfiguration(cfg.LockDirectory,approved.Transaction,args[3],
                        cfg.GatewayService,cfg.L4Service,initial.RequireCommitted,Majority);
                    if(rebootProof)
                        return startup.VerifyAfterReboot(()=>
                        {
                            // Read-only readiness: no fence acquisition,
                            // service mutation or first-administrator bootstrap.
                            var g=AdcNativeServiceControl.BootState(AdcNativeServiceControl.Engine.Gateway,cfg.GatewayService,TimeSpan.FromSeconds(30));
                            var l=AdcNativeServiceControl.BootState(AdcNativeServiceControl.Engine.L4,cfg.L4Service,TimeSpan.FromSeconds(30));
                            if(!g.Enabled||!l.Enabled)throw new InvalidOperationException("Both automatic startup definitions required.");
                            var observed=Active();
                            var runtimePolicy=new AdcActivationHostPolicy(approval,Majority,beforeProbes,management,
                                GatewayChangeValidation.ValidateDeployment,cfg.AllowPublicL4,authorityInitial?VerifyLoadedL4:null);
                            var verifier=new AdcNativeHostLifecycle(runtimePolicy,g.Current,l.Current,TimeSpan.FromSeconds(30));
                            verifier.ValidateShippingConfigurations(observed);
                            var result=verifier.Probe(observed);
                            if(!result.GatewayReady||!result.L4Ready||Active().Identity!=observed.Identity)
                                throw new InvalidOperationException("Post-reboot authenticated protocol readiness not confirmed.");
                        });
                    return startup.Run(args[1]=="recover-boot");
                }
                return initial.Run(args[1]=="recover-activation",committedOnlyRecovery);
            }
            var policy=new AdcProtectedHostPolicy(approval,quorum,cfg.LockDirectory,Select,management,
                GatewayChangeValidation.ValidateDeployment,cfg.AllowPublicL4,recoveryOnly:args[1] is "recover" or "recover-migration",
                persistenceProof:rotation?VerifyLoadedL4:null);
            var runtime=new AdcProtectedDeployment(approval,policy,cfg.JournalDirectory,cfg.BackupDirectory,
                cfg.Active.Manifest,cfg.Active.Gateway,cfg.Active.L4,cfg.Active.ListenerSettings,cfg.Node,
                cfg.SigningKeys,cfg.GatewayService,cfg.L4Service,TimeSpan.FromSeconds(30),provisioned,persistence,enrollment);
            AdcDeploymentJournal.State state;
            if(enrollment)
            {
                // No candidate is activated. The active bytes must already
                // be the exact enrolled snapshot; candidate paths remain
                // distinct and supply independently pinned matching bytes.
                var after=RotationBundle(true);
                var candidate=RotationBundle(false);
                if(after.Identity!=approved.After||candidate.Identity!=approved.After)
                    throw new InvalidDataException("Enrollment active or candidate differs from approved baseline.");
                var before=new AdcDeploymentBundle(after.PlanBytes(),after.GatewayBytes(),after.L4Bytes(),
                    after.Identity.ApprovedRevision,after.GatewayListenerSettingsBytes());
                var grant=Parse<FleetConfigSignature.SignedV2>(Read(cfg.GrantFile,16384));
                state=runtime.Enroll(approved.Transaction,before,after,grant,args[1]=="recover");
            }
            else if(args[1] is "deploy" or "migrate-state")
            {
                var before=RotationBundle(true);
                var after=RotationBundle(false);
                approval.RequireBundle(before);approval.RequireBundle(after);
                if(before.Identity!=approved.Before||after.Identity!=approved.After)
                    throw new InvalidDataException("Forward snapshots differ from approved exact identities.");
                var grant=Parse<FleetConfigSignature.SignedV2>(Read(cfg.GrantFile,16384));
                if(grant.Sequence!=approved.Sequence||
                    !AdcDeploymentAuthorization.Verify(cfg.SigningKeys,approved.Transaction,cfg.Node,before,after,grant,
                        DateTimeOffset.UtcNow.ToUnixTimeSeconds()))
                    throw new InvalidDataException("Invalid deployment grant before preflight.");
                // Run actual shipping validators before distributed acquisition
                // and repeat under authority in the protected native adapter.
                foreach(var b in new[]{before,after})
                {
                    if(JsonNode.Parse(b.L4Bytes()) is not JsonObject l4||
                        !EngineConfigContract.Validate("l4",l4,cfg.AllowPublicL4))
                        throw new InvalidDataException("Shipping L4 validator refused bundle.");
                    GatewayChangeValidation.ValidateDeployment(b);
                    Select(b).RequireCoverage(b.Plan);
                }
                state=runtime.Deploy(approved.Transaction,before,after,grant);
            }
            else state=runtime.Recover(approved.Transaction,approved.Sequence,
                ()=> (RotationBundle(true),RotationBundle(false)));
            Console.WriteLine((migration?"ADC_CUSTOMER_MIGRATION_":"ADC_DEPLOYMENT_")+state.Phase.ToString().ToUpperInvariant());
            return state.Phase is AdcDeploymentJournal.Phase.Committed or AdcDeploymentJournal.Phase.RolledBack?0:78;
        }
        finally{foreach(var cert in owned)cert.Dispose();}
    }
}
