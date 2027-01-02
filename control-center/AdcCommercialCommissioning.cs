#if GATEWAYCORE_COMMERCIAL
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;
using GatewayCore.Gslb.Contracts;
using GatewayCore.Licensing;

// Privileged controller has its own installation identity. Never copy an
// engine's installation.key or state (Windows DPAPI is user-scoped).
internal static class AdcCommercialCommissioning
{
    private static string Controller=>Path.Combine(AdcCommissioningImport.Root,"controller");
    private static string LicenseDir=>Path.Combine(Controller,"commercial-license");
    private static string QuorumDir=>Path.Combine(Controller,"quorum");
    private static string Staging=>Path.Combine(Controller,"authority-import");
    private static string QuorumConfig=>Path.Combine(QuorumDir,"quorum.json");
    private static readonly string[] QuorumNames=["quorum.json","ca.pem","client.pem","client.key"];
    private static readonly JsonSerializerOptions Json=new(JsonSerializerDefaults.Web)
    {UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow};
    private static void RequireController()
    {
        if(OperatingSystem.IsWindows())
        {
            using var id=WindowsIdentity.GetCurrent();
            if(!new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator))
                throw new InvalidDataException("Elevated permanent controller account required.");
        }
        else if(!OperatingSystem.IsLinux()||AdcNativeServiceControl.CurrentPrincipal(TimeSpan.FromSeconds(5))!="0")
            throw new InvalidDataException("Root controller required.");
        AdcHostApproval.PrivateDirectory(Controller);
    }
    private static void CreatePrivate(string path)
    {
        if(Path.Exists(path)||new DirectoryInfo(path).LinkTarget is not null)
            throw new InvalidDataException("Existing controller directory refused.");
        if(OperatingSystem.IsWindows())WindowsStateProtection.CreateNewOfflinePrivateDirectory(path);
        else Directory.CreateDirectory(path,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute);
        AdcHostApproval.PrivateDirectory(path);
    }
    private static byte[] Read(string directory,string name,int max)
    {
        AdcHostApproval.PrivateDirectory(directory);
        return PrivateKeyFileSecurity.ReadPrivateFileBytes(Path.Combine(directory,name),
            "ADC controller authority input",max,requireSingleLink:true);
    }
    private static void Write(string directory,string name,byte[] bytes)
    {
        AdcHostApproval.PrivateDirectory(directory);
        var opt=new FileStreamOptions{Mode=FileMode.CreateNew,Access=FileAccess.Write,Share=FileShare.None};
        if(!OperatingSystem.IsWindows())opt.UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite;
        using var stream=new FileStream(Path.Combine(directory,name),opt);
        stream.Write(bytes);stream.Flush(true);
    }
    private static void RequireDigest(byte[] value,string pin)
    {
        if(!FleetRolloutJournal.IsDigest(pin)||
            !CryptographicOperations.FixedTimeEquals(SHA256.HashData(value),Convert.FromHexString(pin)))
            throw new InvalidDataException("Independent authority input digest mismatch.");
    }
    private static CommercialLicenseRuntime OpenLicense()
    {
        AdcHostApproval.PrivateDirectory(LicenseDir);
        return new CommercialLicenseRuntime(LicenseDir);
    }
    private static string Scope(CommercialLicenseRuntime license)
    {
        license.Refresh();
        if(!license.Allows("l7")||!license.Allows("l4")||!license.Allows("ha")||!license.Allows("fleet"))
            throw new InvalidOperationException("Active site-bound controller ADC entitlement required.");
        return license.FleetScope();
    }

    private static void RequireControllerAllocation(VerifiedLicense candidate)
    {
        if(candidate.Validity!=LicenseValidity.Active||candidate.SiteId is null||
            !candidate.Allows("l7")||!candidate.Allows("l4")||
            !candidate.Allows("ha")||!candidate.Allows("fleet"))
            throw new InvalidOperationException("Active site-bound controller ADC entitlement required.");
        _=FleetQuorum.DeploymentScope(candidate.LicenseId,candidate.CustomerId,candidate.DeploymentId);
    }
    private static FleetQuorum OpenQuorum(string scope,bool writable)
    {
        // Validate every file before the existing TLS/peer parser opens it.
        // Directory is controller-only; neither engine can change its files.
        foreach(var name in QuorumNames)
        {
            var bytes=Read(QuorumDir,name,name=="quorum.json"?16384:65536);
            try{if(name=="quorum.json")ValidateSettings(bytes,scope);}
            finally{CryptographicOperations.ZeroMemory(bytes);}
        }
        return FleetQuorum.Open(QuorumConfig,writable)??throw new InvalidDataException("Missing commissioned quorum.");
    }
    private static void ValidateSettings(byte[] bytes,string scope)
    {
        if(!StrictJsonPropertyNames.HasNoDuplicates(bytes))
            throw new InvalidDataException("Ambiguous quorum settings.");
        var settings=JsonSerializer.Deserialize<FleetQuorum.Settings>(bytes,Json)
            ??throw new InvalidDataException("Missing quorum settings.");
        var compare=OperatingSystem.IsWindows()?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal;
        if(settings.Scope!=scope||
            !string.Equals(settings.CaFile,Path.Combine(QuorumDir,"ca.pem"),compare)||
            !string.Equals(settings.CertFile,Path.Combine(QuorumDir,"client.pem"),compare)||
            !string.Equals(settings.KeyFile,Path.Combine(QuorumDir,"client.key"),compare))
            throw new InvalidDataException("Quorum must bind to the licensed scope and fixed controller paths.");
    }
    private static void ImportQuorum(string pin)
    {
        using var license=OpenLicense();
        var scope=Scope(license);
        var manifest=Read(Staging,"quorum-import.json",16384);
        RequireDigest(manifest,pin);
        if(!StrictJsonPropertyNames.HasNoDuplicates(manifest))throw new InvalidDataException("Ambiguous quorum manifest.");
        var hashes=JsonSerializer.Deserialize<Dictionary<string,string>>(manifest)
            ??throw new InvalidDataException("Missing quorum import manifest.");
        if(!hashes.Keys.ToHashSet(StringComparer.Ordinal).SetEquals(QuorumNames))
            throw new InvalidDataException("Exact quorum inventory required.");
        var staged=new Dictionary<string,byte[]>(StringComparer.Ordinal);
        bool created=false;
        try
        {
            foreach(var name in QuorumNames)
            {
                var bytes=Read(Staging,name,name=="quorum.json"?16384:65536);
                staged.Add(name,bytes);RequireDigest(bytes,hashes[name]);
            }
            ValidateSettings(staged["quorum.json"],scope);
            CreatePrivate(QuorumDir);created=true;
            foreach(var (name,bytes) in staged)Write(QuorumDir,name,bytes);
            // Validate actual PEM pairing, three distinct endpoint pins and
            // cluster/member IDs using the shipping parser, no fence mutation.
            using var quorum=OpenQuorum(scope,false);
            Console.WriteLine("ADC_CONTROLLER_QUORUM_IMPORTED");
        }
        catch
        {
            if(created)
            {
                foreach(var name in QuorumNames)File.Delete(Path.Combine(QuorumDir,name));
                Directory.Delete(QuorumDir);
            }
            throw;
        }
        finally{foreach(var bytes in staged.Values)CryptographicOperations.ZeroMemory(bytes);}
    }
    internal static int Run(string[] args)
    {
        RequireController();
        if(args.Length>=3&&args[1]=="deployment-identity")
        {
            if(args[2] is "operation-stage" or "operation-prepare" or "operation-preflight")
            {
                AdcDeploymentIdentity Approved(string pin)=>AdcDeploymentIdentityFiles.RequireApprovedIdentity("controller",
                    Path.Combine(Controller,"deployment-identity"),pin,AdcHostApproval.PrivateDirectory);
                var commissioning=new AdcDeploymentQuorumCommissioning(Controller,Approved,CreatePrivate,Read,Write,true);
                var admission=new AdcSignedOperationAdmission(Controller,Approved,CreatePrivate,Read,Write,
                    AdcShippingOperator.VerifyIndependentPreflight,commissioning.OpenWritable);
                using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(120));
                switch(args)
                {
                    case ["--adc-controller","deployment-identity","operation-stage",var transaction,var approval]:
                        admission.Stage(transaction,approval);
                        Console.WriteLine("ADC_DEPLOYMENT_OPERATION_STAGING_READY");
                        return 0;
                    case ["--adc-controller","deployment-identity","operation-prepare",var transaction,var approval,var manifest,var permit,var signer]:
                        Console.WriteLine("ADC_DEPLOYMENT_OPERATION_CHALLENGE "+admission.Prepare(transaction,approval,manifest,permit,signer));
                        return 0;
                    case ["--adc-controller","deployment-identity","operation-preflight",var transaction,var approval,var manifest,var permit,var signer]:
                        using(var authorized=admission.Admit(transaction,approval,manifest,permit,signer,deadline.Token).GetAwaiter().GetResult())
                            authorized.Verify(deadline.Token).GetAwaiter().GetResult();
                        Console.WriteLine("ADC_SIGNED_DEPLOYMENT_OPERATION_PREFLIGHT_VERIFIED");
                        return 0;
                    default:throw new InvalidDataException("Invalid signed independent deployment operation.");
                }
            }
            // Separate deployment-bound commissioning, never the legacy
            // product entitlement store or commercial fence namespace.
            if(args[2] is "quorum-prepare" or "quorum-import" or "quorum-verify" or
                "quorum-authority-prepare" or "quorum-authority-import" or "quorum-authority-verify")
            {
                var deployment=new AdcDeploymentQuorumCommissioning(Controller,
                    pin=>AdcDeploymentIdentityFiles.RequireApprovedIdentity("controller",
                        Path.Combine(Controller,"deployment-identity"),pin,AdcHostApproval.PrivateDirectory),
                    CreatePrivate,Read,Write,args[2].StartsWith("quorum-authority-",StringComparison.Ordinal));
                using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(45));
                switch(args)
                {
                    case ["--adc-controller","deployment-identity","quorum-prepare" or "quorum-authority-prepare",var approval]:
                        deployment.Prepare(approval);
                        Console.WriteLine("ADC_DEPLOYMENT_QUORUM_STAGING_READY");
                        return 0;
                    case ["--adc-controller","deployment-identity","quorum-import" or "quorum-authority-import",var approval,var manifest]:
                        deployment.Import(approval,manifest,timeout.Token).GetAwaiter().GetResult();
                        Console.WriteLine("ADC_DEPLOYMENT_QUORUM_IMPORTED");
                        return 0;
                    case ["--adc-controller","deployment-identity","quorum-verify" or "quorum-authority-verify",var approval,var manifest]:
                        deployment.Verify(approval,manifest,timeout.Token).GetAwaiter().GetResult();
                        Console.WriteLine("ADC_DEPLOYMENT_QUORUM_VERIFIED");
                        return 0;
                    default:throw new InvalidDataException("Invalid independent deployment quorum command.");
                }
            }
            Console.WriteLine(AdcDeploymentIdentityFiles.Run(args[2..],"controller",
                Path.Combine(Controller,"deployment-identity"),CreatePrivate,AdcHostApproval.PrivateDirectory));
            return 0;
        }
        switch(args)
        {
            case ["--adc-controller","prepare"]:
                CreatePrivate(Staging);
                Console.WriteLine("ADC_CONTROLLER_AUTHORITY_STAGING_READY");
                break;
            case ["--adc-controller","license-init"]:
                CreatePrivate(LicenseDir);
                using(var license=OpenLicense())license.Initialize();
                Console.WriteLine("ADC_CONTROLLER_LICENSE_IDENTITY_READY");
                break;
            case ["--adc-controller","license-request"]:
                using(var license=OpenLicense())Write(Staging,"controller.gcr",license.Request());
                Console.WriteLine("ADC_CONTROLLER_LICENSE_REQUEST_READY");
                break;
            case ["--adc-controller","license-import",var pin]:
                var bytes=Read(Staging,"controller.lic",OfflineLicenseVerifier.MaxLicenseBytes);
                try
                {
                    RequireDigest(bytes,pin);
                    using var license=OpenLicense();
                    // Validate entitlement and site binding before the license state is published.
                    license.Import(bytes,false,RequireControllerAllocation);
                    _=Scope(license);
                }
                finally{CryptographicOperations.ZeroMemory(bytes);}
                Console.WriteLine("ADC_CONTROLLER_LICENSE_ACTIVE");
                break;
            case ["--adc-controller","quorum-import",var pin]:
                ImportQuorum(pin);
                break;
            case ["--adc-controller","license-scope"]:
                using(var license=OpenLicense())
                    Console.WriteLine("ADC_CONTROLLER_LICENSE_SCOPE "+Scope(license));
                break;
            case ["--adc-controller","verify"]:
                using(var license=OpenLicense())
                using(var quorum=OpenQuorum(Scope(license),false))
                {
                    using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(20));
                    quorum.VerifyAvailability(timeout.Token).GetAwaiter().GetResult();
                }
                Console.WriteLine("ADC_CONTROLLER_AUTHORITY_VERIFIED");
                break;
            case ["--adc-controller","complete-initial-install",var installPolicy,var installDigest]:
                AdcInitialTiming.Mark("controller-authority");
                var activationWatch=System.Diagnostics.Stopwatch.StartNew();
                using(var license=OpenLicense())
                using(var quorum=OpenQuorum(Scope(license),true))
                {
                    AdcInitialTiming.Mark("controller-activation");
                    // Reserve time for fenced rollback before the outer
                    // Windows supervisor's hard deadline. This is cooperative
                    // at stage boundaries, not cancellation of a mutation.
                    var activated=AdcShippingOperator.Run(["--adc-deploy","activate",installPolicy,installDigest],quorum,requireProvisioned:true,
                        activationMayProceed:OperatingSystem.IsWindows()?()=>activationWatch.Elapsed<TimeSpan.FromSeconds(360):null);
                    if(activated!=0)return activated;
                    AdcInitialTiming.Mark("boot-license-recheck");
                    if(Scope(license)!=quorum.Scope)
                        throw new InvalidOperationException("Initial install licensed scope changed.");
                    AdcInitialTiming.Mark("controller-boot");
                    return AdcShippingOperator.Run(["--adc-deploy","enable-boot",installPolicy,installDigest],quorum,requireProvisioned:true);
                }
            // Foreground periodic collector under the permanent controller
            // identity. Each sample reopens the licensed authority and pinned
            // policy. No cached entitlement or automatic login on expiry.
            case ["--adc-controller","health-watch",var watchPolicy,var watchDigest]:
                using(var stop=new CancellationTokenSource())
                {
                    ConsoleCancelEventHandler cancel=(_,e)=>{e.Cancel=true;stop.Cancel();};
                    Console.CancelKeyPress+=cancel;
                    try
                    {
                        while(!stop.IsCancellationRequested)
                        {
                            try
                            {
                                using var license=OpenLicense();
                                using var quorum=OpenQuorum(Scope(license),false);
                                if(AdcShippingOperator.Run(["--adc-deploy","health",watchPolicy,watchDigest],quorum,requireProvisioned:true)!=0)
                                    Console.Error.WriteLine("ADC_HEALTH_SAMPLE_REFUSED");
                            }
                            catch(Exception e) when(e is IOException or UnauthorizedAccessException or InvalidDataException or
                                InvalidOperationException or JsonException or CryptographicException or ArgumentException or
                                System.ComponentModel.Win32Exception or TimeoutException)
                            {Console.Error.WriteLine("ADC_HEALTH_SAMPLE_REFUSED "+e.GetType().Name);}
                            if(stop.Token.WaitHandle.WaitOne(TimeSpan.FromSeconds(5)))break;
                        }
                    }
                    finally{Console.CancelKeyPress-=cancel;}
                }
                break;
            case ["--adc-controller","health",var healthPolicy,var healthDigest]:
                using(var license=OpenLicense())
                using(var quorum=OpenQuorum(Scope(license),false))
                    return AdcShippingOperator.Run(["--adc-deploy","health",healthPolicy,healthDigest],quorum,requireProvisioned:true);
            case ["--adc-controller","prepare-upgrade" or "upgrade" or "recover-upgrade" or "verify-upgrade-reboot" or "recover-upgrade-after-reboot",var upgradePolicy,var upgradePin]:
                using(var license=OpenLicense())
                using(var quorum=OpenQuorum(Scope(license),true))
                    return AdcShippingOperator.Run(["--adc-deploy",args[1],upgradePolicy,upgradePin],quorum,
                        requireProvisioned:true,requireLicense:()=>
                        {
                            if(Scope(license)!=quorum.Scope)
                                throw new InvalidOperationException("Original upgrade licensed scope changed.");
                        });
            case ["--adc-controller","deploy" or "recover" or "verify-identities" or "activate" or "recover-activation" or "enable-boot" or "recover-boot" or "verify-reboot" or "verify-runtime-before" or "verify-runtime-after" or "prepare-migration" or "migrate-state" or "recover-migration",var policy,var digest]:
                using(var license=OpenLicense())
                using(var quorum=OpenQuorum(Scope(license),true))
                    return AdcShippingOperator.Run(["--adc-deploy",args[1],policy,digest],quorum,requireProvisioned:true);
            default:throw new InvalidDataException("Unsupported ADC controller commissioning command.");
        }
        return 0;
    }
}
#endif
