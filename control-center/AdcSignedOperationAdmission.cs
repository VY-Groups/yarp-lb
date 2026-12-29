using System.Security.Cryptography;
using System.Text;
using GatewayCore.Licensing;

// Protected transaction admission. Never reuse a staged transaction directory
// or accept a peer-selected challenge. An unsuccessful or interrupted final
// admission leaves its exclusive consumption marker for reviewed recovery.
// The shipping command only preflights; it does not dispatch service changes.
internal sealed class AdcSignedOperationAdmission(
    string controllerDirectory,Func<string,AdcDeploymentIdentity> requireIdentity,
    Action<string> createPrivate,Func<string,string,int,byte[]> read,
    Action<string,string,byte[]> write,Action<string,AdcDeploymentOperationPermit> validatePolicy,
    Func<string,string,CancellationToken,Task<FleetQuorum>> openWritable)
{
    private string DirectoryFor(string transaction)
    {
        if(!AdcDeploymentOperationPermit.ValidTransaction(transaction))
            throw new InvalidDataException("Exact rollout transaction required.");
        return Path.Combine(controllerDirectory,"deployment-operation-"+transaction);
    }
    internal void Stage(string transaction,string approvalPin)
    {
        _=requireIdentity(approvalPin);
        createPrivate(DirectoryFor(transaction));
    }
    private static string Digest(byte[] bytes)=>Convert.ToHexString(SHA256.HashData(bytes));
    private static long Now()=>DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    private static void RequireInventory(string directory,params string[] entries)
    {
        var observed=Directory.EnumerateFileSystemEntries(directory).Select(Path.GetFileName).ToArray();
        if(observed.Length!=entries.Length||!entries.ToHashSet(StringComparer.Ordinal).SetEquals(observed!))
            throw new InvalidDataException("Unexpected scoped operation staging inventory.");
    }
    private AdcDeploymentOperationPermit Permit(string directory,string transaction,string approvalPin,
        string manifestPin,string permitPin,string signerPin,out AdcDeploymentIdentity identity)
    {
        identity=requireIdentity(approvalPin);
        var permit=AdcDeploymentOperationPermit.Verify(read(directory,"permit",AdcDeploymentOperationPermit.MaximumBytes),
            permitPin,read(directory,"signer.spki",256),signerPin,identity,manifestPin,transaction,Now());
        var policy=read(directory,"host-policy.json",262144);
        try
        {
            if(Digest(policy)!=permit.Operation.PolicySha256)
                throw new CryptographicException("Signed host policy bytes differ.");
        }
        finally{CryptographicOperations.ZeroMemory(policy);}
        validatePolicy(Path.Combine(directory,"host-policy.json"),permit);
        permit.RequireFresh(Now());
        return permit;
    }

    internal string Prepare(string transaction,string approvalPin,string manifestPin,string permitPin,string signerPin)
    {
        var directory=DirectoryFor(transaction);
        // Existing challenge/consumption or unexpected file refuses preparation.
        RequireInventory(directory,"permit","signer.spki","host-policy.json");
        var permit=Permit(directory,transaction,approvalPin,manifestPin,permitPin,signerPin,out _);
        var nonce=Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        write(directory,"challenge",Encoding.ASCII.GetBytes("GCDOC1."+permit.PermitSha256+"."+nonce));
        return permit.Challenge(nonce);
    }

    internal async Task<AuthorizedOperation> Admit(string transaction,string approvalPin,string manifestPin,
        string permitPin,string signerPin,CancellationToken token)
    {
        var directory=DirectoryFor(transaction);
        RequireInventory(directory,"permit","signer.spki","host-policy.json","challenge","gateway.proof","l4.proof");
        var permit=Permit(directory,transaction,approvalPin,manifestPin,permitPin,signerPin,out var identity);
        var challenge=Encoding.ASCII.GetString(read(directory,"challenge",160)).Split('.');
        if(challenge.Length!=3||challenge[0]!="GCDOC1"||challenge[1]!=permit.PermitSha256)
            throw new InvalidDataException("Exact signed operation challenge required.");
        permit.VerifyPeers(identity,challenge[2],read(directory,"gateway.proof",AdcDeploymentIdentity.MaxProofBytes),
            read(directory,"l4.proof",AdcDeploymentIdentity.MaxProofBytes),Now());
        token.ThrowIfCancellationRequested();
        // Exclusive, durable write BEFORE opening distributed authority. Two
        // simultaneous callers cannot both use the signed transaction proof.
        // Never silently remove it if majority/validation subsequently fails.
        write(directory,"consumed",Encoding.ASCII.GetBytes("GCDOU1."+permit.PermitSha256+"."+challenge[2]));
        var quorum=await openWritable(approvalPin,manifestPin,token);
        try
        {
            if(quorum.Scope!=identity.Scope)
                throw new CryptographicException("Opened writer differs from signed deployment scope.");
            void Revalidate()
            {
                RequireInventory(directory,"permit","signer.spki","host-policy.json","challenge","gateway.proof","l4.proof","consumed");
                if(!read(directory,"challenge",160).AsSpan().SequenceEqual(Encoding.ASCII.GetBytes(string.Join(".",challenge))))
                    throw new CryptographicException("Operation challenge receipt differs.");
                var current=Permit(directory,transaction,approvalPin,manifestPin,permitPin,signerPin,out var reopened);
                current.VerifyPeers(reopened,challenge[2],read(directory,"gateway.proof",AdcDeploymentIdentity.MaxProofBytes),
                    read(directory,"l4.proof",AdcDeploymentIdentity.MaxProofBytes),Now());
                if(!read(directory,"consumed",160).AsSpan().SequenceEqual(
                    Encoding.ASCII.GetBytes("GCDOU1."+permit.PermitSha256+"."+challenge[2])))
                    throw new CryptographicException("Operation consumption receipt differs.");
            }
            Revalidate();
            return new AuthorizedOperation(permit,quorum,Revalidate);
        }
        catch{quorum.Dispose();throw;}
    }

    // Only this exact approved transaction can acquire/assert the fence.
    // The shipping CLI calls Verify only, not Acquire. A subsequent native
    // coordinator must own terminal/recovery handling, not an arbitrary
    // public release or force-unlock command.
    internal sealed class AuthorizedOperation:IDisposable
    {
        private readonly AdcDeploymentOperationPermit permit;
        private readonly FleetQuorum quorum;
        private readonly Action revalidate;
        private long epoch;
        private int dispatched;
        internal AuthorizedOperation(AdcDeploymentOperationPermit permit,FleetQuorum quorum,Action revalidate)
        {this.permit=permit;this.quorum=quorum;this.revalidate=revalidate;}
        internal async Task Verify(CancellationToken token)
        {
            revalidate();
            await quorum.VerifyAvailability(token);
            revalidate();
        }
        internal async Task<long> Acquire(CancellationToken token)
        {
            revalidate();
            token.ThrowIfCancellationRequested();
            if(Interlocked.Exchange(ref dispatched,1)!=0)throw new InvalidOperationException("Signed operation acquisition is single-dispatch.");
            var acquired=await quorum.Acquire(permit.Operation.Transaction,permit.Operation.MinimumFenceEpoch,token);
            epoch=acquired.Epoch;
            await Assert(token);
            return epoch;
        }
        internal async Task Assert(CancellationToken token)
        {
            if(epoch<=permit.Operation.MinimumFenceEpoch)throw new InvalidOperationException("No exact signed operation fence.");
            revalidate();
            await quorum.Assert(permit.Operation.Transaction,epoch,token);
            revalidate();
        }
        public void Dispose()=>quorum.Dispose();
    }
}
