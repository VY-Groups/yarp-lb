using System.Security.Cryptography;
using System.Text;
using GatewayCore.Licensing;

internal static class AdcSignedOperationTests
{
    private static string Digest(byte[] bytes)=>Convert.ToHexString(SHA256.HashData(bytes));
    private static string Pin()=>Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    private static void Must(bool condition,string description)
    {
        if(!condition)throw new InvalidOperationException("FAIL: "+description);
        Console.WriteLine("PASS: "+description);
    }
    private static void Refuse(Action action,string description)
    {
        try{action();}
        catch(Exception e) when(e is CryptographicException or InvalidDataException or IOException or InvalidOperationException or ArgumentException)
        {Console.WriteLine("PASS: refuses "+description);return;}
        throw new InvalidOperationException("FAIL: accepted "+description);
    }
    internal static void Run()
    {
        using var signer=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var controller=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var gateway=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var l4=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var foreign=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var approval=AdcDeploymentIdentity.CreateApproval(Pin(),"node-a",AdcDeploymentIdentity.KeyPin(controller),
            AdcDeploymentIdentity.KeyPin(gateway),AdcDeploymentIdentity.KeyPin(l4));
        var identity=AdcDeploymentIdentity.VerifyApproval(approval,Digest(approval));
        var now=DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var manifest=Pin();var transaction="rollout_"+Pin()[..24];
        var policy=Encoding.ASCII.GetBytes("disposable byte-bound policy test input");
        var intent=new AdcDeploymentOperationPermit.Intent(identity.Scope,identity.Node,identity.ApprovalSha256,
            manifest,transaction,7,4,Digest(policy),Pin(),Pin(),"deploy",now+240);
        var spki=signer.ExportSubjectPublicKeyInfo();var signerPin=Digest(spki);
        var raw=AdcDeploymentOperationPermit.Sign(intent,signer);var permitPin=Digest(raw);
        AdcDeploymentOperationPermit Verify(byte[] bytes,string? pin=null,string? keyPin=null,byte[]? key=null,
            string? scopeManifest=null,string? tx=null,long? time=null)=>
            AdcDeploymentOperationPermit.Verify(bytes,pin??Digest(bytes),key??spki,keyPin??signerPin,identity,
                scopeManifest??manifest,tx??transaction,time??now);
        var permit=Verify(raw);
        Must(permit.Operation==intent,"signed exact independent operation intent");
        Refuse(()=>Verify(raw,Pin()),"wrong signed permit digest");
        Refuse(()=>Verify(raw,keyPin:Pin()),"wrong independent signer pin");
        Refuse(()=>Verify(raw,key:foreign.ExportSubjectPublicKeyInfo()),"foreign signer public key");
        Refuse(()=>Verify(raw,scopeManifest:Pin()),"wrong scoped quorum manifest");
        Refuse(()=>Verify(raw,tx:"rollout_"+Pin()[..24]),"wrong signed transaction");
        Refuse(()=>Verify(raw,time:now+240),"expired signed operation");
        Refuse(()=>Verify(AdcDeploymentOperationPermit.Sign(intent with {ExpiresUnixSeconds=now+301},signer)),"overlong operation expiry");
        Refuse(()=>Verify(AdcDeploymentOperationPermit.Sign(intent with {Node="node-b"},signer)),"different node");
        Refuse(()=>Verify(AdcDeploymentOperationPermit.Sign(intent with {Scope=Pin()},signer)),"different deployment scope");
        Refuse(()=>Verify(AdcDeploymentOperationPermit.Sign(intent with {IdentityApprovalSha256=Pin()},signer)),"different identity approval digest");
        Refuse(()=>AdcDeploymentOperationPermit.Sign(intent with {Operation="recover"},signer),"unimplemented recovery permit");
        Refuse(()=>AdcDeploymentOperationPermit.Sign(intent with {MinimumFenceEpoch=-1},signer),"negative minimum fence epoch");
        Refuse(()=>AdcDeploymentOperationPermit.Sign(intent with {Sequence=0},signer),"zero sequence");
        Refuse(()=>Verify(AdcDeploymentOperationPermit.Sign(intent,controller),key:controller.ExportSubjectPublicKeyInfo(),
            keyPin:AdcDeploymentIdentity.KeyPin(controller)),"controller key as independent signer");
        var tampered=raw.ToArray();tampered[^2]=tampered[^2]==(byte)'A'?(byte)'B':(byte)'A';
        Refuse(()=>Verify(tampered),"modified permit signature");
        var nonce=Pin();var challenge=permit.Challenge(nonce);
        var gatewayProof=identity.CreateRoleProof("gateway",gateway,challenge);
        var l4Proof=identity.CreateRoleProof("l4",l4,challenge);
        permit.VerifyPeers(identity,nonce,gatewayProof,l4Proof,now);
        Must(true,"fresh paired role proofs bind exact signed operation");
        Refuse(()=>permit.VerifyPeers(identity,Pin(),gatewayProof,l4Proof,now),"replayed role proof against changed challenge");
        Refuse(()=>permit.VerifyPeers(identity,nonce,l4Proof,gatewayProof,now),"swapped role proofs");
        var changed=Verify(AdcDeploymentOperationPermit.Sign(intent with {GrantSha256=Pin()},signer));
        Refuse(()=>changed.VerifyPeers(identity,nonce,gatewayProof,l4Proof,now),"peer proof replay for different signed configuration grant");
        changed=Verify(AdcDeploymentOperationPermit.Sign(intent with {PolicySha256=Pin()},signer));
        Refuse(()=>changed.VerifyPeers(identity,nonce,gatewayProof,l4Proof,now),"peer proof replay for different policy");
        changed=Verify(AdcDeploymentOperationPermit.Sign(intent with {Sequence=8},signer));
        Refuse(()=>changed.VerifyPeers(identity,nonce,gatewayProof,l4Proof,now),"peer proof replay for different sequence");
        changed=Verify(AdcDeploymentOperationPermit.Sign(intent with {MinimumFenceEpoch=5},signer));
        Refuse(()=>changed.VerifyPeers(identity,nonce,gatewayProof,l4Proof,now),"peer proof replay for different minimum fence epoch");

        var root=Path.Combine(Path.GetTempPath(),"gc-signed-operation-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        var staging=Path.Combine(root,"deployment-operation-"+transaction);
        var opened=0;var inspected=0;
        void Create(string path)
        {if(Path.Exists(path))throw new IOException("Existing operation staging.");Directory.CreateDirectory(path);}
        byte[] Read(string path,string name,int max)
        {
            var bytes=File.ReadAllBytes(Path.Combine(path,name));
            if(bytes.Length<1||bytes.Length>max)throw new InvalidDataException("Invalid operation fixture size.");
            return bytes;
        }
        void Write(string path,string name,byte[] bytes)
        {using var file=new FileStream(Path.Combine(path,name),FileMode.CreateNew);file.Write(bytes);file.Flush(true);}
        // This isolated local test intentionally refuses the writer; it
        // asserts authorization/consumption ordering, not live Raft success.
        var admission=new AdcSignedOperationAdmission(root,pin=>pin==identity.ApprovalSha256?identity:
            throw new CryptographicException("Wrong approved controller."),Create,Read,Write,
            (_,p)=>{if(p.Operation.PolicySha256!=Digest(policy))throw new InvalidDataException("Wrong policy.");inspected++;},
            (_,_,_)=>{opened++;throw new InvalidOperationException("No local Raft fixture.");});
        try
        {
            Refuse(()=>admission.Stage(transaction,Pin()),"unapproved operation staging");
            Must(!Directory.Exists(staging),"wrong approval publishes no operation directory");
            admission.Stage(transaction,identity.ApprovalSha256);
            Refuse(()=>admission.Stage(transaction,identity.ApprovalSha256),"operation staging overwrite");
            Write(staging,"permit",raw);Write(staging,"signer.spki",spki);Write(staging,"host-policy.json",policy);
            string Prepare(string pin)=>admission.Prepare(transaction,identity.ApprovalSha256,manifest,pin,signerPin);
            Refuse(()=>Prepare(Pin()),"wrong permit pin before challenge");
            File.WriteAllBytes(Path.Combine(staging,"host-policy.json"),Encoding.ASCII.GetBytes("changed policy"));
            Refuse(()=>Prepare(permitPin),"changed signed policy before challenge");
            Must(!File.Exists(Path.Combine(staging,"challenge"))&&opened==0,"refused staging creates no challenge or writer");
            File.WriteAllBytes(Path.Combine(staging,"host-policy.json"),policy);
            var actual=Prepare(permitPin);
            Refuse(()=>Prepare(permitPin),"overwrite existing operation challenge");
            Write(staging,"gateway.proof",gatewayProof);Write(staging,"l4.proof",l4Proof);
            void Admit()=>admission.Admit(transaction,identity.ApprovalSha256,manifest,permitPin,signerPin,CancellationToken.None).GetAwaiter().GetResult();
            Refuse(Admit,"old proofs against freshly generated controller challenge");
            Must(opened==0&&!File.Exists(Path.Combine(staging,"consumed")),"bad peer proofs never open writer or consume challenge");
            File.WriteAllBytes(Path.Combine(staging,"gateway.proof"),identity.CreateRoleProof("gateway",gateway,actual));
            File.WriteAllBytes(Path.Combine(staging,"l4.proof"),identity.CreateRoleProof("l4",l4,actual));
            Refuse(Admit,"writer unavailable after valid signed admission");
            Must(opened==1&&inspected>=3&&File.Exists(Path.Combine(staging,"consumed")),"consume exactly once before attempting writer open");
            Refuse(Admit,"replay admission after unavailable writer");
            Must(opened==1,"replayed operation never reopens writer");
        }
        finally{Directory.Delete(root,true);}
    }
}
