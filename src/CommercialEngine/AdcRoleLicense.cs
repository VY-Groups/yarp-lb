#if GATEWAYCORE_COMMERCIAL
using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.WindowsServices;
using GatewayCore.Gslb.Contracts;
using GatewayCore.Licensing;

// Identity generation and all license-store operations run under the fixed
// permanent service principal. Windows uses an SCM-hosted one-shot job, never
// the installing administrator's DPAPI identity.
internal static class AdcRoleLicense
{
    private static bool Digest(string? value)=>value is {Length:64}&&value.All(c=>c is >= '0' and <= '9' or >= 'A' and <= 'F');
    private static string ExpectedAccount(string role)=>role switch
    {
        "gateway"=>"gateway-gateway",
        "l4"=>"gateway-l4",
        _=>throw new InvalidDataException("Unknown ADC licensing role.")
    };
    private static string Service(string role)=>role switch
    {
        "gateway"=>"GatewayCoreYarp",
        "l4"=>"GatewayCoreL4",
        _=>throw new InvalidDataException("Unknown ADC role.")
    };
    private static string Root=>OperatingSystem.IsWindows()?Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"GatewayCoreADC"):"/var/lib/gatewaycore-adc";
    private static string RoleRoot(string role)=>Path.Combine(Root,OperatingSystem.IsWindows()?role:ExpectedAccount(role));
    private static string BaseState(string role)=>Path.Combine(RoleRoot(role),"state");
    private static string State(string role)=>OperatingSystem.IsWindows()&&role=="gateway"?
        Path.Combine(BaseState(role),"ControlPlane"):BaseState(role);
    private static string JobPath(string role)=>Path.Combine(RoleRoot(role),"config","license-job.json");
    private static string IdentityJobPath(string role)=>Path.Combine(RoleRoot(role),"config","identity-job.json");
    internal static bool HasWindowsIdentityJob(string role)=>OperatingSystem.IsWindows()&&
        (Path.Exists(IdentityJobPath(role))||new FileInfo(IdentityJobPath(role)).LinkTarget is not null);
    internal static bool HasWindowsJob(string role)=>OperatingSystem.IsWindows()&&
        (Path.Exists(JobPath(role))||new FileInfo(JobPath(role)).LinkTarget is not null);
    private static SecurityIdentifier RoleSid(string role)=>(SecurityIdentifier)new NTAccount("NT SERVICE",Service(role))
        .Translate(typeof(SecurityIdentifier));
    private static readonly string[] Admins=["S-1-5-18","S-1-5-32-544"];
    private static void NoLinks(string path)
    {
        for(string? current=path;current is not null;current=Path.GetDirectoryName(current))
            if((File.GetAttributes(current)&FileAttributes.ReparsePoint)!=0)
                throw new InvalidDataException("Linked role licensing path.");
    }
    private static void CheckWindowsAcl(FileSystemSecurity acl,string role,bool readOnly,bool protectedAcl)
    {
        if(protectedAcl&&!acl.AreAccessRulesProtected)
            throw new InvalidDataException("Protected role DACL required.");
        var sid=RoleSid(role).Value;
        if(acl.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner||
           (!Admins.Contains(owner.Value)&&(readOnly||owner.Value!=sid)))
            throw new InvalidDataException("Unexpected role storage owner.");
        bool found=false;
        foreach(FileSystemAccessRule rule in acl.GetAccessRules(true,true,typeof(SecurityIdentifier)))
        {
            if(rule.AccessControlType!=AccessControlType.Allow)throw new InvalidDataException("Unexpected role deny ACL.");
            if(Admins.Contains(rule.IdentityReference.Value))continue;
            if(rule.IdentityReference.Value!=sid||
                (readOnly&&(rule.FileSystemRights&~(FileSystemRights.ReadAndExecute|FileSystemRights.Synchronize))!=0))
                throw new InvalidDataException("Unapproved role ACL.");
            if((rule.PropagationFlags&PropagationFlags.InheritOnly)==0)found=true;
        }
        if(!found)throw new InvalidDataException("Permanent role ACL missing.");
    }
    private static void PrivateDirectory(string directory,string role)
    {
        if(!OperatingSystem.IsWindows())
        {
            PrivateKeyFileSecurity.ValidateLinuxPrivateStateDirectory(directory,"ADC role state");
            return;
        }
        NoLinks(directory);
        CheckWindowsAcl(new DirectoryInfo(directory).GetAccessControl(AccessControlSections.Access|AccessControlSections.Owner),
            role,false,true);
        foreach(var path in Directory.EnumerateFiles(directory))
        {
            NoLinks(path);
            CheckWindowsAcl(new FileInfo(path).GetAccessControl(AccessControlSections.Access|AccessControlSections.Owner),
                role,false,false);
        }
    }
    internal static string DirectoryFor(string role)=>Path.Combine(State(role),"commercial-license");
    [DllImport("libc",EntryPoint="geteuid")]
    private static extern uint EffectiveUid();
    private static void RequireRole(string role)
    {
        if(OperatingSystem.IsWindows())
        {
            using var id=WindowsIdentity.GetCurrent();
            if(id.User!=RoleSid(role)||!WindowsServiceHelpers.IsWindowsService())
                throw new InvalidOperationException("Permanent Windows SCM role required.");
            PrivateDirectory(BaseState(role),role);
            return;
        }
        if(!OperatingSystem.IsLinux()||EffectiveUid()==0)
            throw new InvalidOperationException("Permanent non-root Linux ADC service account required.");
        using var child=Process.Start(new ProcessStartInfo("/usr/bin/id")
        {UseShellExecute=false,RedirectStandardOutput=true,ArgumentList={"-u","--",ExpectedAccount(role)}})
            ??throw new InvalidOperationException("Role identity lookup failed.");
        var uid=child.StandardOutput.ReadToEnd();
        if(!child.WaitForExit(5000)||child.ExitCode!=0||!uint.TryParse(uid.Trim(),out var expected)||expected!=EffectiveUid())
            throw new InvalidOperationException("Unexpected ADC role identity.");
        PrivateDirectory(State(role),role);
    }
    internal static string? RequireManagedL4(string[] args)
    {
        var setting=Environment.GetEnvironmentVariable("GATEWAYCORE_ADC_MANAGED_RUNTIME");
        if(setting is null)return null;
        if(setting!="1")throw new InvalidDataException("Unsupported managed L4 mode.");
        RequireRole("l4");
        var comparison=OperatingSystem.IsWindows()?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal;
        if(args.Length!=1||!string.Equals(args[0],Path.Combine(RoleRoot("l4"),"config","l4.json"),comparison)||
           !string.Equals(Environment.GetEnvironmentVariable("GATEWAYCORE_ADC_LISTENER_PLAN_FILE"),Path.Combine(Root,"shared","manifest.json"),comparison)||
           !string.Equals(Environment.GetEnvironmentVariable("GATEWAYCORE_ENGINE_LICENSE_DIR"),DirectoryFor("l4"),comparison))
            throw new InvalidDataException("Fixed managed L4 runtime and license paths required.");
        PrivateDirectory(DirectoryFor("l4"),"l4");
        var scope=Environment.GetEnvironmentVariable("GATEWAYCORE_ADC_LICENSE_SCOPE");
        if(!Digest(scope))throw new InvalidDataException("Independently approved managed L4 deployment scope required.");
        return scope;
    }
    private static void CreatePrivate(string directory,string role)
    {
        if(Path.Exists(directory)||new DirectoryInfo(directory).LinkTarget is not null)
            throw new InvalidDataException("Existing role licensing directory refused.");
        if(OperatingSystem.IsWindows())
        {
            PrivateDirectory(Path.GetDirectoryName(directory)!,role);
            var acl=new DirectorySecurity();
            acl.SetAccessRuleProtection(true,false);
            foreach(var sid in Admins.Select(x=>new SecurityIdentifier(x)).Append(RoleSid(role)))
                acl.AddAccessRule(new FileSystemAccessRule(sid,FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
            // Parent already excludes every other role; use native ACL at creation.
            new DirectoryInfo(directory).Create(acl);
        }
        else Directory.CreateDirectory(directory,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute);
        PrivateDirectory(directory,role);
    }
    private static string ExecuteDeploymentIdentity(string[] args,string role)
    {
        RequireRole(role);
        if(args is ["init"]&&OperatingSystem.IsWindows()&&role=="gateway"&&!Directory.Exists(State(role)))
            CreatePrivate(State(role),role);
        return AdcDeploymentIdentityFiles.Run(args,role,Path.Combine(State(role),"deployment-identity"),
            path=>CreatePrivate(path,role),path=>PrivateDirectory(path,role));
    }

    internal static int RunDeploymentIdentity(string[] args,string role)
    {
        if(OperatingSystem.IsWindows())throw new InvalidOperationException("Windows identity provisioning requires an SCM job.");
        Console.WriteLine(ExecuteDeploymentIdentity(args[1..],role));
        return 0;
    }

    // A distinct, controller-owned SCM job. This never opens the product
    // license store or consumes a licensing job. Neither job may coexist.
    internal static async Task<int> RunWindowsIdentityJob(string role)
    {
        if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException();
        RequireRole(role);
        if(HasWindowsJob(role))throw new InvalidDataException("Conflicting ADC role jobs.");
        var path=IdentityJobPath(role);
        NoLinks(path);
        CheckWindowsAcl(new DirectoryInfo(Path.GetDirectoryName(path)!).GetAccessControl(
            AccessControlSections.Access|AccessControlSections.Owner),role,true,true);
        CheckWindowsAcl(new FileInfo(path).GetAccessControl(
            AccessControlSections.Access|AccessControlSections.Owner),role,true,false);
        var bytes=PrivateKeyFileSecurity.ReadPrivateFileBytes(path,"ADC SCM deployment identity job",4096,requireSingleLink:true);
        using var json=JsonDocument.Parse(bytes);
        var row=json.RootElement;
        if(row.ValueKind!=JsonValueKind.Object||
           !row.EnumerateObject().Select(x=>x.Name).Order(StringComparer.Ordinal)
               .SequenceEqual(new[]{"challenge","command","nonce","pin"}))
            throw new InvalidDataException("Invalid SCM deployment identity job.");
        var nonce=row.GetProperty("nonce").GetString();
        if(nonce is not {Length:32}||!nonce.All(c=>c is >= '0' and <= '9' or >= 'A' and <= 'F'))
            throw new InvalidDataException("Invalid job nonce.");
        var command=row.GetProperty("command").GetString();
        var pin=row.GetProperty("pin").GetString();
        var challenge=row.GetProperty("challenge").GetString();
        string[] args=command switch
        {
            "init" or "key-pin" when pin is null&&challenge is null=>[command],
            "import" or "verify" when Digest(pin)&&challenge is null=>[command,pin!],
            "proof" when Digest(pin)&&Digest(challenge)=>[command,pin!,challenge!],
            _=>throw new InvalidDataException("Unsupported SCM deployment identity operation.")
        };
        var result=Path.Combine(BaseState(role),"identity-job-"+nonce+".json");
        if(Path.Exists(result)||new FileInfo(result).LinkTarget is not null)
            throw new InvalidDataException("Replayed SCM deployment identity job.");
        var builder=Host.CreateApplicationBuilder(new HostApplicationBuilderSettings{Args=[],ContentRootPath=AppContext.BaseDirectory});
        builder.Services.AddWindowsService(o=>o.ServiceName=Service(role));
        using var host=builder.Build();
        using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(30));
        await host.StartAsync(timeout.Token);
        int code=78;
        string? output=null;
        try
        {
            try{output=ExecuteDeploymentIdentity(args,role);code=0;}
            catch(Exception ex){Console.Error.WriteLine("ADC identity job refused: "+ex.GetType().Name);}
            using var stream=new FileStream(result,FileMode.CreateNew,FileAccess.Write,FileShare.None);
            JsonSerializer.Serialize(stream,new{nonce,code,output});
            stream.Flush(true);
        }
        finally{await host.StopAsync(timeout.Token);}
        return code;
    }
    // A controller-created read-only job is consumed before normal traffic
    // startup. A leftover job never falls through into the listener path.
    internal static async Task<int> RunWindowsJob(string role)
    {
        RequireRole(role);
        var path=JobPath(role);
        NoLinks(path);
        CheckWindowsAcl(new DirectoryInfo(Path.GetDirectoryName(path)!).GetAccessControl(
            AccessControlSections.Access|AccessControlSections.Owner),role,true,true);
        CheckWindowsAcl(new FileInfo(path).GetAccessControl(
            AccessControlSections.Access|AccessControlSections.Owner),role,true,false);
        var bytes=PrivateKeyFileSecurity.ReadPrivateFileBytes(path,"ADC SCM licensing job",4096,requireSingleLink:true);
        using var json=JsonDocument.Parse(bytes);
        var row=json.RootElement;
        if(row.ValueKind!=JsonValueKind.Object||
           !row.EnumerateObject().Select(x=>x.Name).Order(StringComparer.Ordinal)
               .SequenceEqual(new[]{"command","nonce","pin","scope"}))
            throw new InvalidDataException("Invalid SCM licensing job.");
        var nonce=row.GetProperty("nonce").GetString();
        if(nonce is not {Length:32}||!nonce.All(c=>c is >= '0' and <= '9' or >= 'A' and <= 'F'))
            throw new InvalidDataException("Invalid job nonce.");
        var command=row.GetProperty("command").GetString();
        var pin=row.GetProperty("pin").GetString();
        var scope=row.GetProperty("scope").GetString();
        string[] args=command switch
        {
            "init" or "request" when pin is null&&scope is null=>["--adc-role-license",command],
            "import" when Digest(pin)&&Digest(scope)=>["--adc-role-license",command,pin!,scope!],
            "verify" when pin is null&&Digest(scope)=>["--adc-role-license",command,scope!],
            _=>throw new InvalidDataException("Unsupported SCM licensing operation.")
        };
        var result=Path.Combine(BaseState(role),"license-job-"+nonce+".json");
        if(Path.Exists(result)||new FileInfo(result).LinkTarget is not null)
            throw new InvalidDataException("Replayed SCM licensing job.");
        var builder=Host.CreateApplicationBuilder(new HostApplicationBuilderSettings{Args=[],ContentRootPath=AppContext.BaseDirectory});
        builder.Services.AddWindowsService(o=>o.ServiceName=Service(role));
        using var host=builder.Build();
        using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(30));
        await host.StartAsync(timeout.Token);
        int code=78;
        try
        {
            try{code=Execute(args,role);}
            catch(Exception ex){Console.Error.WriteLine("ADC role job refused: "+ex.GetType().Name);}
            using var stream=new FileStream(result,FileMode.CreateNew,FileAccess.Write,FileShare.None);
            JsonSerializer.Serialize(stream,new{nonce,code});
            stream.Flush(true);
        }
        finally{await host.StopAsync(timeout.Token);}
        return code;
    }
    private static OfflineLicenseVerifier Verifier()
    {
        using var stream=Assembly.GetExecutingAssembly().GetManifestResourceStream("GatewayCore.CommercialTrust")
            ??throw new InvalidDataException("Missing role issuer trust.");
        if(stream.Length is <1 or >16384)throw new InvalidDataException("Invalid role issuer trust.");
        return new OfflineLicenseVerifier(JsonSerializer.Deserialize<Dictionary<string,byte[]>>(stream)
            ??throw new InvalidDataException("Missing role issuer keys."));
    }
    private static void RequireEntitlement(VerifiedLicense? license,string role,string scope)
    {
        if(!Digest(scope)||license is not {Validity:LicenseValidity.Active}||license.SiteId is null||
            !license.Allows(role=="gateway"?"l7":"l4")||!license.Allows("ha")||!license.Allows("fleet")||
            Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(
                license.LicenseId+"\n"+license.CustomerId+"\n"+license.DeploymentId)))!=scope)
            throw new CryptographicException("Role entitlement or licensed deployment scope differs.");
    }
    // Read the single fixed, role-private health snapshot as the actual
    // non-root role. No arbitrary filename, elevated file read or SCM restart.
    internal static int ReadL4Health(string scope)
    {
        if(!OperatingSystem.IsLinux())throw new PlatformNotSupportedException();
        RequireRole("l4");
        var directory=DirectoryFor("l4");
        PrivateDirectory(directory,"l4");
        var store=new OfflineLicenseStore(directory,Verifier());
        RequireEntitlement(store.Inspect(DateTimeOffset.UtcNow),"l4",scope);
        var bytes=PrivateKeyFileSecurity.ReadPrivateFileBytes(Path.Combine(State("l4"),"l4-health.json"),
            "ADC L4 probe evidence",196608,requireSingleLink:true);
        // The controller independently validates the exact report schema.
        Console.WriteLine(new UTF8Encoding(false,true).GetString(bytes));
        return 0;
    }
    internal static int Run(string[] args,string role)
    {
        if(OperatingSystem.IsWindows())throw new InvalidOperationException("Windows licensing requires an SCM job.");
        return Execute(args,role);
    }
    private static int Execute(string[] args,string role)
    {
        RequireRole(role);
        var directory=DirectoryFor(role);
        var exchange=Path.Combine(State(role),"license-exchange");
        var verifier=Verifier();
        var store=new OfflineLicenseStore(directory,verifier);
        if(args is ["--adc-role-license","init"])
        {
            if(OperatingSystem.IsWindows()&&role=="gateway"&&!Directory.Exists(State(role)))
                CreatePrivate(State(role),role);
            CreatePrivate(directory,role);
            CreatePrivate(exchange,role);
            store.Initialize();
            Console.WriteLine("ADC_ROLE_LICENSE_IDENTITY_READY");
            return 0;
        }
        PrivateDirectory(directory,role);
        PrivateDirectory(exchange,role);
        if(args is ["--adc-role-license","request"])
        {
            var options=new FileStreamOptions{Mode=FileMode.CreateNew,Access=FileAccess.Write,Share=FileShare.None};
            if(!OperatingSystem.IsWindows())options.UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite;
            using var file=new FileStream(Path.Combine(exchange,"activation.gcr"),options);
            file.Write(store.ExportActivationRequest());file.Flush(true);
            Console.WriteLine("ADC_ROLE_LICENSE_REQUEST_READY");
        }
        else if(args is ["--adc-role-license","import",var pin,var scope])
        {
            var bytes=PrivateKeyFileSecurity.ReadPrivateFileBytes(Path.Combine(exchange,"activation.lic"),
                "ADC role signed envelope",OfflineLicenseVerifier.MaxLicenseBytes,requireSingleLink:true);
            try
            {
                if(!Digest(pin)||!CryptographicOperations.FixedTimeEquals(SHA256.HashData(bytes),Convert.FromHexString(pin)))
                    throw new CryptographicException("Role license pin differs.");
                // Validate feature and scope BEFORE publishing the signed state.
                var binding=OfflineActivationRequest.Verify(store.ExportActivationRequest()).InstallationKeySha256;
                RequireEntitlement(verifier.Verify(bytes,binding,DateTimeOffset.UtcNow),role,scope);
                RequireEntitlement(store.Import(bytes,DateTimeOffset.UtcNow),role,scope);
            }
            finally{CryptographicOperations.ZeroMemory(bytes);}
            Console.WriteLine("ADC_ROLE_LICENSE_ACTIVE");
        }
        else if(args is ["--adc-role-license","verify",var expectedScope])
        {
            RequireEntitlement(store.Inspect(DateTimeOffset.UtcNow),role,expectedScope);
            Console.WriteLine("ADC_ROLE_LICENSE_VERIFIED");
        }
        else throw new InvalidDataException("Unsupported ADC role licensing command.");
        return 0;
    }
}
#endif
