#if GATEWAYCORE_COMMERCIAL
using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using GatewayCore.Gslb.Contracts;
using GatewayCore.Licensing;

// This local command is deliberately bound to the permanent non-root Linux
// role. Windows DPAPI commissioning requires a separately verified SCM-hosted
// one-shot operation and must never use the installing administrator's key.
internal static class AdcRoleLicense
{
    private static bool Digest(string? value)=>value is {Length:64}&&value.All(c=>c is >= '0' and <= '9' or >= 'A' and <= 'F');
    private static string ExpectedAccount(string role)=>role switch
    {
        "gateway"=>"gateway-gateway",
        "l4"=>"gateway-l4",
        _=>throw new InvalidDataException("Unknown ADC licensing role.")
    };
    private static string State(string role)=>Path.Combine("/var/lib/gatewaycore-adc",ExpectedAccount(role),"state");
    internal static string DirectoryFor(string role)=>Path.Combine(State(role),"commercial-license");
    [DllImport("libc",EntryPoint="geteuid")]
    private static extern uint EffectiveUid();
    private static void RequireRole(string role)
    {
        if(!OperatingSystem.IsLinux()||EffectiveUid()==0)
            throw new InvalidOperationException("Permanent non-root Linux ADC service account required.");
        using var child=Process.Start(new ProcessStartInfo("/usr/bin/id")
        {UseShellExecute=false,RedirectStandardOutput=true,ArgumentList={"-u","--",ExpectedAccount(role)}})
            ??throw new InvalidOperationException("Role identity lookup failed.");
        var uid=child.StandardOutput.ReadToEnd();
        if(!child.WaitForExit(5000)||child.ExitCode!=0||!uint.TryParse(uid.Trim(),out var expected)||expected!=EffectiveUid())
            throw new InvalidOperationException("Unexpected ADC role identity.");
        PrivateKeyFileSecurity.ValidateLinuxPrivateStateDirectory(State(role),"ADC role state");
    }
    internal static string? RequireManagedL4(string[] args)
    {
        var setting=Environment.GetEnvironmentVariable("GATEWAYCORE_ADC_MANAGED_RUNTIME");
        if(setting is null)return null;
        if(setting!="1")throw new InvalidDataException("Unsupported managed L4 mode.");
        RequireRole("l4");
        if(args.Length!=1||args[0]!="/var/lib/gatewaycore-adc/gateway-l4/config/l4.json"||
           Environment.GetEnvironmentVariable("GATEWAYCORE_ADC_LISTENER_PLAN_FILE")!="/var/lib/gatewaycore-adc/shared/manifest.json"||
           Environment.GetEnvironmentVariable("GATEWAYCORE_ENGINE_LICENSE_DIR")!=DirectoryFor("l4"))
            throw new InvalidDataException("Fixed managed L4 runtime and license paths required.");
        PrivateKeyFileSecurity.ValidateLinuxPrivateStateDirectory(DirectoryFor("l4"),"ADC L4 license");
        var scope=Environment.GetEnvironmentVariable("GATEWAYCORE_ADC_LICENSE_SCOPE");
        if(!Digest(scope))throw new InvalidDataException("Independently approved managed L4 deployment scope required.");
        return scope;
    }
    private static void CreatePrivate(string directory)
    {
        if(Path.Exists(directory)||new DirectoryInfo(directory).LinkTarget is not null)
            throw new InvalidDataException("Existing role licensing directory refused.");
        Directory.CreateDirectory(directory,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute);
        PrivateKeyFileSecurity.ValidateLinuxPrivateStateDirectory(directory,"ADC role licensing directory");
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
    internal static int Run(string[] args,string role)
    {
        RequireRole(role);
        var directory=DirectoryFor(role);
        var exchange=Path.Combine(State(role),"license-exchange");
        var verifier=Verifier();
        var store=new OfflineLicenseStore(directory,verifier);
        if(args is ["--adc-role-license","init"])
        {
            CreatePrivate(directory);
            CreatePrivate(exchange);
            store.Initialize();
            Console.WriteLine("ADC_ROLE_LICENSE_IDENTITY_READY");
            return 0;
        }
        PrivateKeyFileSecurity.ValidateLinuxPrivateStateDirectory(directory,"ADC role license");
        PrivateKeyFileSecurity.ValidateLinuxPrivateStateDirectory(exchange,"ADC role exchange");
        if(args is ["--adc-role-license","request"])
        {
            using var file=new FileStream(Path.Combine(exchange,"activation.gcr"),new FileStreamOptions{
                Mode=FileMode.CreateNew,Access=FileAccess.Write,Share=FileShare.None,
                UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite});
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
