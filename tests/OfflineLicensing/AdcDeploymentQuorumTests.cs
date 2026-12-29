using System.Security.Cryptography;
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
