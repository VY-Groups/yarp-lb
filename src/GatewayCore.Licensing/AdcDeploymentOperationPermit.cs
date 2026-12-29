using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace GatewayCore.Licensing;

/// <summary>Independent, short-lived signature for one exact deployment
/// operation. Never use a product entitlement or a self-selected signing
/// key as a substitute for an independently supplied signer pin.</summary>
public sealed class AdcDeploymentOperationPermit
{
    public const int MaximumBytes=2048;
    public sealed record Intent(string Scope,string Node,string IdentityApprovalSha256,
        string QuorumManifestSha256,string Transaction,long Sequence,long MinimumFenceEpoch,
        string PolicySha256,string HostApprovalSha256,string GrantSha256,string Operation,long ExpiresUnixSeconds);
    public Intent Operation { get; }
    public string PermitSha256 { get; }
    private AdcDeploymentOperationPermit(Intent intent,string digest){Operation=intent;PermitSha256=digest;}
    private static bool Digest(string? value)=>value is {Length:64}&&value.All(OfflineActivationRequest.IsHex);
    public static bool ValidTransaction(string? value)=>value is {Length:32}&&value.StartsWith("rollout_",StringComparison.Ordinal)&&
        value[8..].All(OfflineActivationRequest.IsHex);
    private static string Scalar(long value)=>value.ToString(CultureInfo.InvariantCulture);
    private static long Number(string value)
    {
        if(!long.TryParse(value,NumberStyles.None,CultureInfo.InvariantCulture,out var n)||Scalar(n)!=value)
            throw new InvalidDataException("Noncanonical deployment operation number.");
        return n;
    }

    private static string Payload(Intent i,string signerPin)
    {
        if(!Digest(i.Scope)||!Digest(i.IdentityApprovalSha256)||!Digest(i.QuorumManifestSha256)||
            !Digest(i.PolicySha256)||!Digest(i.HostApprovalSha256)||!Digest(i.GrantSha256)||!Digest(signerPin)||
            i.Node is not {Length:>=1 and <=64}||i.Node.Any(c=>!char.IsAsciiLetterOrDigit(c)&&c is not ('-' or '_'))||
            !ValidTransaction(i.Transaction)||i.Sequence<=0||i.MinimumFenceEpoch<0||i.ExpiresUnixSeconds<=0||
            i.Operation!="deploy")
            throw new InvalidDataException("Invalid independent deployment operation.");
        return string.Join(".","GCDO1",i.Scope,i.Node,i.IdentityApprovalSha256,i.QuorumManifestSha256,i.Transaction,
            Scalar(i.Sequence),Scalar(i.MinimumFenceEpoch),i.PolicySha256,i.HostApprovalSha256,i.GrantSha256,i.Operation,
            Scalar(i.ExpiresUnixSeconds),signerPin);
    }

    public static byte[] Sign(Intent intent,ECDsa key)=>
        OfflineActivationRequest.Sign(Payload(intent,AdcDeploymentIdentity.KeyPin(key)),key);

    public static AdcDeploymentOperationPermit Verify(ReadOnlySpan<byte> raw,string expectedPermitPin,
        ReadOnlySpan<byte> signerSpki,string independentSignerPin,AdcDeploymentIdentity identity,
        string manifestPin,string transaction,long now)
    {
        if(!Digest(expectedPermitPin)||!CryptographicOperations.FixedTimeEquals(SHA256.HashData(raw),Convert.FromHexString(expectedPermitPin))||
            !Digest(independentSignerPin)||signerSpki.Length is <1 or >256||
            !CryptographicOperations.FixedTimeEquals(SHA256.HashData(signerSpki),Convert.FromHexString(independentSignerPin)))
            throw new CryptographicException("Independent permit or signer pin differs.");
        var p=OfflineActivationRequest.Split(raw,MaximumBytes,15,"GCDO1");
        var intent=new Intent(p[1],p[2],p[3],p[4],p[5],Number(p[6]),Number(p[7]),p[8],p[9],p[10],p[11],Number(p[12]));
        _=Payload(intent,p[13]);
        if(p[13]!=independentSignerPin||intent.Scope!=identity.Scope||intent.Node!=identity.Node||
            intent.IdentityApprovalSha256!=identity.ApprovalSha256||intent.QuorumManifestSha256!=manifestPin||intent.Transaction!=transaction)
            throw new CryptographicException("Permit deployment, authority or transaction differs.");
        // Signing authority must be separate from all three runtime role keys.
        if(identity.IsRoleKeyPin(independentSignerPin))
            throw new CryptographicException("Independent operation signer must not be a runtime role.");
        using var key=ECDsa.Create();
        key.ImportSubjectPublicKeyInfo(signerSpki,out var read);
        if(read!=signerSpki.Length||AdcDeploymentIdentity.KeyPin(key)!=independentSignerPin||
            !key.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(signerSpki))
            throw new CryptographicException("Canonical independent P-256 signer required.");
        OfflineActivationRequest.VerifySignature(p,key);
        var result=new AdcDeploymentOperationPermit(intent,expectedPermitPin);
        result.RequireFresh(now);
        return result;
    }

    public void RequireFresh(long now)
    {
        if(now<0||Operation.ExpiresUnixSeconds<=now||Operation.ExpiresUnixSeconds-now>300)
            throw new InvalidOperationException("Signed operation expired or exceeds five-minute validity.");
    }

    // The nonce is generated by the controller, never supplied by the peer.
    // Domain separation binds proof to the exact signed transaction/policy.
    public string Challenge(string nonce)
    {
        if(!Digest(nonce))throw new InvalidDataException("Invalid operation challenge nonce.");
        return Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes("GatewayCore/ADC/operation-proof/v1\n"+PermitSha256+"\n"+nonce)));
    }

    public void VerifyPeers(AdcDeploymentIdentity identity,string nonce,ReadOnlySpan<byte> gatewayProof,ReadOnlySpan<byte> l4Proof,long now)
    {
        RequireFresh(now);
        if(identity.Scope!=Operation.Scope||identity.Node!=Operation.Node||identity.ApprovalSha256!=Operation.IdentityApprovalSha256)
            throw new CryptographicException("Operation role approval differs.");
        var challenge=Challenge(nonce);
        identity.VerifyRoleProof(gatewayProof,"gateway",challenge);
        identity.VerifyRoleProof(l4Proof,"l4",challenge);
    }
}
