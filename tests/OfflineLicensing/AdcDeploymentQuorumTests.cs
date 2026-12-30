using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using GatewayCore.Gslb.Contracts;
using GatewayCore.Licensing;

internal static class AdcDeploymentQuorumTests
{
    private static string Pin()=>Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    private static string Hash(byte[] value)=>Convert.ToHexString(SHA256.HashData(value));
    private static readonly JsonSerializerOptions Json=new(JsonSerializerDefaults.Web);
    private static void Must(bool condition,string description)
    {
        if(!condition)throw new InvalidOperationException("FAIL: "+description);
        Console.WriteLine("PASS: "+description);
    }
    private static void Refuse(Action test,string description)
    {
        try { test(); }
        catch(Exception e) when(e is IOException or InvalidDataException or CryptographicException or InvalidOperationException or JsonException or ArgumentException)
        { Console.WriteLine("PASS: refuses "+description);return; }
        throw new InvalidOperationException("FAIL: accepted "+description);
    }

    internal static void Run()
    {
        var approval=AdcDeploymentIdentity.CreateApproval(Pin(),"node-a",Pin(),Pin(),Pin());
        var identity=AdcDeploymentIdentity.VerifyApproval(approval,Hash(approval));
        var root=Path.Combine(Path.GetTempPath(),"gc-deployment-quorum-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        var state=Path.Combine(root,"deployment-quorum");
        var staged=Path.Combine(root,"deployment-quorum-import");
        var names=new[]{"quorum.json","ca.pem","client.pem","client.key"};
        var settings=new FleetQuorum.Settings(identity.Scope,"1",Path.Combine(state,"ca.pem"),Path.Combine(state,"client.pem"),
            Path.Combine(state,"client.key"),[new("https://node-a:2379/",Pin(),"1"),new("https://node-b:2379/",Pin(),"2"),new("https://node-c:2379/",Pin(),"3")]);
        var files=names.ToDictionary(name=>name,name=>name=="quorum.json"?JsonSerializer.SerializeToUtf8Bytes(settings,Json):Encoding.ASCII.GetBytes("invalid test-only credential"),StringComparer.Ordinal);
        var pins=files.ToDictionary(x=>x.Key,x=>Hash(x.Value),StringComparer.Ordinal);
        var manifest=new AdcDeploymentQuorumCommissioning.Manifest(1,identity.ApprovalSha256,identity.Node,identity.Scope,pins);
        byte[] Serialize(AdcDeploymentQuorumCommissioning.Manifest m)=>JsonSerializer.SerializeToUtf8Bytes(m,Json);
        var raw=Serialize(manifest);
        var manifestPin=Hash(raw);
        void Validate(AdcDeploymentQuorumCommissioning.Manifest m)
        {var bytes=Serialize(m);_=AdcDeploymentQuorumCommissioning.ValidateManifest(bytes,Hash(bytes),identity);}
        Must(AdcDeploymentQuorumCommissioning.ValidateManifest(raw,manifestPin,identity).Scope==identity.Scope,"exact node-bound deployment quorum manifest");
        Refuse(()=>AdcDeploymentQuorumCommissioning.ValidateManifest(raw,Pin(),identity),"different quorum manifest pin");
        Refuse(()=>Validate(manifest with {Node="node-b"}),"cross-node quorum manifest");
        Refuse(()=>Validate(manifest with {Scope=Pin()}),"cross-scope quorum manifest");
        Refuse(()=>Validate(manifest with {ApprovalSha256=Pin()}),"different deployment approval pin");
        Refuse(()=>Validate(manifest with {Files=new(){{"quorum.json",Pin()}}}),"incomplete quorum inventory");
        var extra=new Dictionary<string,string>(pins){{"unexpected",Pin()}};
        Refuse(()=>Validate(manifest with {Files=extra}),"extra quorum inventory entry");
        var duplicate=Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(raw).Replace("\"schema\":1","\"schema\":1,\"schema\":1",StringComparison.Ordinal));
        Refuse(()=>AdcDeploymentQuorumCommissioning.ValidateManifest(duplicate,Hash(duplicate),identity),"duplicate quorum manifest field");
        void ValidateSettings(FleetQuorum.Settings candidate)=>
            AdcDeploymentQuorumCommissioning.ValidateSettings(JsonSerializer.SerializeToUtf8Bytes(candidate,Json),state,identity);
        ValidateSettings(settings);
        Must(true,"fixed deployment credential paths accepted");
        Refuse(()=>ValidateSettings(settings with {Scope=Pin()}),"wrong quorum setting scope");
        Refuse(()=>ValidateSettings(settings with {KeyFile=Path.Combine(root,"quorum","client.key")}),"legacy store credentials");
        Refuse(()=>ValidateSettings(settings with {VipFencePublicKeyFile="anything"}),"VIP writer trust in deployment quorum");
        Refuse(()=>FleetQuorum.OpenDeploymentReadOnly(settings,Pin()),"different deployment scope at live quorum boundary");

        var authRaw=JsonSerializer.SerializeToUtf8Bytes(new {access="writer",password=Pin()},Json);
        var access=AdcDeploymentQuorumCommissioning.ValidateAuth(authRaw,identity);
        Must(access.Writable&&access.Name=="gc-adc-"+Convert.ToBase64String(Convert.FromHexString(identity.Scope)).TrimEnd('=').Replace('+','-').Replace('/','_')+"-writer"&&access.Name.Length<=64,"writer account bound to deployment scope");
        var reader=AdcDeploymentQuorumCommissioning.ValidateAuth(JsonSerializer.SerializeToUtf8Bytes(new {access="reader",password=Pin()},Json),identity);
        Must(!reader.Writable&&reader.Name!=access.Name,"independent scoped reader and writer roles");
        Refuse(()=>AdcDeploymentQuorumCommissioning.ValidateAuth(JsonSerializer.SerializeToUtf8Bytes(new {access="root",password=Pin()},Json),identity),"root credential for deployment quorum");
        Refuse(()=>AdcDeploymentQuorumCommissioning.ValidateAuth(JsonSerializer.SerializeToUtf8Bytes(new {access="reader",password="short"},Json),identity),"unbounded quorum credential");
        Refuse(()=>AdcDeploymentQuorumCommissioning.ValidateAuth(Encoding.UTF8.GetBytes("{\"access\":\"reader\",\"access\":\"writer\",\"password\":\""+Pin()+"\"}"),identity),"duplicate authenticated access mode");
        Refuse(()=>FleetQuorum.OpenDeploymentAuthorized(settings,Pin(),access),"wrong independent writer scope");
        var authManifest=manifest with {Schema=2,Files=new(pins){{"auth.json",Hash(authRaw)}}};
        var authManifestBytes=Serialize(authManifest);
        Must(AdcDeploymentQuorumCommissioning.ValidateManifest(authManifestBytes,Hash(authManifestBytes),identity,true).Schema==2,"exact authenticated schema-2 manifest");
        Refuse(()=>Validate(authManifest),"schema-2 authority through legacy read-only import");
        Refuse(()=>AdcDeploymentQuorumCommissioning.ValidateManifest(raw,manifestPin,identity,true),"legacy manifest through authorized import");
        var incompleteAuth=Serialize(authManifest with {Files=pins});
        Refuse(()=>AdcDeploymentQuorumCommissioning.ValidateManifest(incompleteAuth,Hash(incompleteAuth),identity,true),"missing pinned auth inventory");
        string Encode(string value)=>Convert.ToBase64String(Encoding.ASCII.GetBytes(value));
        JsonElement Element(object value)=>JsonSerializer.SerializeToElement(value,Json);
        var baseKey="/gatewaycore/adc-deployment/v1/"+identity.Scope;
        object Role(string mode,string key,string start,string end)=>new {perm=new object[]{
            new {permType=mode,key=Encode(key)},new {permType=mode,key=Encode(start),range_end=Encode(end)}}};
        var writerUser=Element(new {roles=new[]{access.Name}});
        var writerRole=Element(Role("READWRITE",baseKey,baseKey+"/completed/",baseKey+"/completed0"));
        FleetQuorum.ValidateDeploymentPermissions(writerUser,writerRole,identity.Scope,access);
        Must(true,"exact server-side writer key and receipt prefix");
        FleetQuorum.ValidateDeploymentPermissions(Element(new {roles=new[]{reader.Name}}),
            Element(new {perm=new object[]{new {key=Encode(baseKey)},new {key=Encode(baseKey+"/completed/"),range_end=Encode(baseKey+"/completed0")}}}),identity.Scope,reader);
        Must(true,"exact server-side reader including omitted protobuf READ enum");
        Refuse(()=>FleetQuorum.ValidateDeploymentPermissions(Element(new {roles=new[]{access.Name,"root"}}),writerRole,identity.Scope,access),"extra root role");
        Refuse(()=>FleetQuorum.ValidateDeploymentPermissions(writerUser,Element(Role("READWRITE",baseKey,baseKey+"/",baseKey+"0")),identity.Scope,access),"broader prefix grant");
        Refuse(()=>FleetQuorum.ValidateDeploymentPermissions(writerUser,Element(Role("READ",baseKey,baseKey+"/completed/",baseKey+"/completed0")),identity.Scope,access),"writer without exact readwrite grant");
        Refuse(()=>FleetQuorum.ValidateDeploymentPermissions(Element(new {roles=new[]{reader.Name}}),writerRole,identity.Scope,reader),"reader with write permission");
        Refuse(()=>FleetQuorum.ValidateDeploymentPermissions(writerUser,Element(Role("READWRITE",baseKey,baseKey,baseKey+"0")),identity.Scope,access),"overlapping scope grants");
        Refuse(()=>FleetQuorum.ValidateDeploymentPermissions(writerUser,Element(Role("READWRITE",baseKey,baseKey+"/completed/",baseKey+"/completed1")),identity.Scope,access),"oversized receipt range");
        Refuse(()=>FleetQuorum.ValidateDeploymentPermissions(writerUser,Element(new {perm=new[]{new {permType="READWRITE",key=Encode(baseKey)}}}),identity.Scope,access),"missing receipt permission");
        Refuse(()=>FleetQuorum.ValidateDeploymentPermissions(writerUser,Element(new {perm=new[]{new {permType="READWRITE",key=Encode(baseKey)},new {permType="READWRITE",key=Encode(baseKey)}}}),identity.Scope,access),"duplicate permissions");

        // Authenticated HTTP gateway requires no CN; native gRPC cannot use
        // the OU as an account. Use real disposable certificate inputs.
        var tlsDir=Path.Combine(root,"tls");Directory.CreateDirectory(tlsDir);
        var certSettings=settings with {CaFile=Path.Combine(tlsDir,"ca.pem"),CertFile=Path.Combine(tlsDir,"client.pem"),KeyFile=Path.Combine(tlsDir,"client.key")};
        using(var rsa=RSA.Create(2048))
        {
            void WriteCertificate(string name)
            {
                var request=new CertificateRequest(name,rsa,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
                using var cert=request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1),DateTimeOffset.UtcNow.AddHours(1));
                File.WriteAllText(certSettings.CaFile,cert.ExportCertificatePem());
                File.WriteAllText(certSettings.CertFile,cert.ExportCertificatePem());
                File.WriteAllText(certSettings.KeyFile,rsa.ExportPkcs8PrivateKeyPem());
                if(!OperatingSystem.IsWindows())File.SetUnixFileMode(certSettings.KeyFile,UnixFileMode.UserRead|UnixFileMode.UserWrite);
            }
            WriteCertificate("CN=root");
            Refuse(()=>FleetQuorum.OpenDeploymentAuthorized(certSettings,identity.Scope,access),"separate privileged certificate identity");
            WriteCertificate("CN="+access.Name);
            Refuse(()=>FleetQuorum.OpenDeploymentAuthorized(certSettings,identity.Scope,access),"same-account CN refused for HTTP gateway");
            WriteCertificate("CN=root, OU="+access.Name);
            Refuse(()=>FleetQuorum.OpenDeploymentAuthorized(certSettings,identity.Scope,access),"privileged CN with scoped OU refused");
            WriteCertificate("OU="+access.Name);
            using var opened=FleetQuorum.OpenDeploymentAuthorized(certSettings,identity.Scope,access);
            Must(opened.Scope==identity.Scope,"exact scoped certificate principal can initialize pinned authority");
            Refuse(()=>FleetQuorum.OpenDeploymentAuthorized(certSettings,identity.Scope,reader),"writer certificate with reader token role");
        }

        // Regression for the actual hosted pin reader: private state is
        // accepted, but an executable directory or unsafe parent isn't.
        if(OperatingSystem.IsLinux())
        {
            var privateRoot=Path.Combine(root,"controller");
            var pinDir=Path.Combine(privateRoot,AdcDeploymentFixturePins.DirectoryName);
            var mode=UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute;
            Directory.CreateDirectory(privateRoot,mode);
            Directory.CreateDirectory(pinDir,mode);
            const string file="deployment-approval.pin";
            var pinPath=Path.Combine(pinDir,file);
            var exact=Pin();
            void WritePin(string value)
            {
                if(!OperatingSystem.IsLinux())throw new PlatformNotSupportedException();
                using var f=new FileStream(pinPath,new FileStreamOptions{Mode=FileMode.CreateNew,Access=FileAccess.Write,
                    UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite});
                f.Write(Encoding.ASCII.GetBytes(value));
            }
            WritePin(exact);
            Must(AdcDeploymentFixturePins.Read(privateRoot,file)==exact,"private controller approval pin reopens exactly");
            File.SetUnixFileMode(pinDir,mode|UnixFileMode.GroupRead|UnixFileMode.GroupExecute);
            Refuse(()=>AdcDeploymentFixturePins.Read(privateRoot,file),"approval pin under shared directory");
            File.SetUnixFileMode(pinDir,mode);
            File.SetUnixFileMode(privateRoot,mode|UnixFileMode.GroupWrite);
            Refuse(()=>AdcDeploymentFixturePins.Read(privateRoot,file),"approval pin under group-writable controller");
            File.SetUnixFileMode(privateRoot,mode);
            File.Delete(pinPath);
            WritePin(exact+"\n");
            Refuse(()=>AdcDeploymentFixturePins.Read(privateRoot,file),"approval pin with trailing bytes");
            File.Delete(pinPath);
            WritePin(new string('a',64));
            Refuse(()=>AdcDeploymentFixturePins.Read(privateRoot,file),"noncanonical approval pin");
            File.Delete(pinPath);
            var target=Path.Combine(pinDir,"target");
            File.WriteAllText(target,exact);
            File.SetUnixFileMode(target,UnixFileMode.UserRead|UnixFileMode.UserWrite);
            File.CreateSymbolicLink(pinPath,target);
            Refuse(()=>AdcDeploymentFixturePins.Read(privateRoot,file),"symlinked approval pin");
            File.Delete(pinPath);
            File.Delete(target);
            Directory.Delete(privateRoot,true);
        }

        // The durable controller path uses real files; no network fixture or
        // substitute successful quorum is provided. Invalid inputs must fail
        // before publication; an incomplete state must never allow retry.
        void Create(string path)
        {
            if(Path.Exists(path))throw new IOException("Existing fixture directory.");
            Directory.CreateDirectory(path);
        }
        byte[] Read(string directory,string name,int max)
        {
            var bytes=File.ReadAllBytes(Path.Combine(directory,name));
            if(bytes.Length<1||bytes.Length>max)throw new InvalidDataException("Invalid fixture length.");
            return bytes;
        }
        void Write(string directory,string name,byte[] bytes)
        {using var f=new FileStream(Path.Combine(directory,name),FileMode.CreateNew);f.Write(bytes);}
        var commissioning=new AdcDeploymentQuorumCommissioning(root,
            pin=>pin==identity.ApprovalSha256?identity:throw new CryptographicException("Wrong independent approval."),
            Create,Read,Write);
        try
        {
            Refuse(()=>commissioning.OpenWritable(identity.ApprovalSha256,manifestPin,CancellationToken.None).GetAwaiter().GetResult(),"legacy mTLS-only store cannot open writer");
            Refuse(()=>commissioning.Prepare(Pin()),"unapproved controller quorum staging");
            Must(!Directory.Exists(staged),"wrong controller approval creates no staging directory");
            commissioning.Prepare(identity.ApprovalSha256);
            Refuse(()=>commissioning.Prepare(identity.ApprovalSha256),"staging overwrite");
            foreach(var (name,bytes) in files)Write(staged,name,bytes);
            Write(staged,"quorum-import.json",raw);
            Refuse(()=>commissioning.Import(identity.ApprovalSha256,Pin(),CancellationToken.None).GetAwaiter().GetResult(),"unapproved quorum import");
            Write(staged,"unexpected",Encoding.ASCII.GetBytes("unexpected"));
            Refuse(()=>commissioning.Import(identity.ApprovalSha256,manifestPin,CancellationToken.None).GetAwaiter().GetResult(),"unexpected staged directory entry");
            File.Delete(Path.Combine(staged,"unexpected"));
            var keyPath=Path.Combine(staged,"client.key");
            File.WriteAllBytes(keyPath,Encoding.ASCII.GetBytes("edited"));
            Refuse(()=>commissioning.Import(identity.ApprovalSha256,manifestPin,CancellationToken.None).GetAwaiter().GetResult(),"modified staged client key");
            Must(!Directory.Exists(state),"digest refusal publishes no installed quorum");
            File.WriteAllBytes(keyPath,files["client.key"]);
            Refuse(()=>commissioning.Import(identity.ApprovalSha256,manifestPin,CancellationToken.None).GetAwaiter().GetResult(),"invalid real TLS credentials");
            Must(Directory.Exists(state)&&!File.Exists(Path.Combine(state,"commissioned")),"interrupted import cannot publish commissioning marker");
            Refuse(()=>commissioning.Verify(identity.ApprovalSha256,manifestPin,CancellationToken.None).GetAwaiter().GetResult(),"partial installation verification");
            Refuse(()=>commissioning.Import(identity.ApprovalSha256,manifestPin,CancellationToken.None).GetAwaiter().GetResult(),"partial installation overwrite");
            Must(!Directory.Exists(Path.Combine(root,"commercial-license"))&&!Directory.Exists(Path.Combine(root,"quorum")),"no legacy entitlement or quorum state created");
        }
        finally {Directory.Delete(root,true);}
    }
}
