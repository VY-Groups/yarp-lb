using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using GatewayCore.Gslb.Contracts;
using GatewayCore.Licensing;

// The independent deployment controller owns a separate, protected store.
// The approved identity and exact manifest digest are required on EVERY
// operation. The new namespace has no mutation or traffic authorization.
internal sealed class AdcDeploymentQuorumCommissioning(
    string controllerDirectory, Func<string,AdcDeploymentIdentity> requireIdentity,
    Action<string> createPrivate, Func<string,string,int,byte[]> read,
    Action<string,string,byte[]> write, bool authorizedProfile=false)
{
    private static readonly string[] Names=["quorum.json","ca.pem","client.pem","client.key"];
    private const string ManifestName="quorum-import.json", ReadyName="commissioned";
    private readonly string staging=Path.Combine(controllerDirectory,authorizedProfile?"deployment-quorum-authority-import":"deployment-quorum-import");
    private readonly string installed=Path.Combine(controllerDirectory,authorizedProfile?"deployment-quorum-authority":"deployment-quorum");
    private static string[] InventoryNames(bool authorized)=>authorized?[..Names,"auth.json"]:Names;
    private static readonly JsonSerializerOptions Json=new(JsonSerializerDefaults.Web)
    {
        UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow,
        PropertyNameCaseInsensitive=false
    };
    internal sealed record Manifest(int Schema,string ApprovalSha256,string Node,string Scope,Dictionary<string,string> Files);

    private static bool Digest(string? value)=>value is {Length:64}&&value.All(c=>c is >= 'A' and <= 'F' or >= '0' and <= '9');
    private static void RequireDigest(byte[] bytes,string pin)
    {
        if(!Digest(pin)||!CryptographicOperations.FixedTimeEquals(SHA256.HashData(bytes),Convert.FromHexString(pin)))
            throw new CryptographicException("Independent quorum manifest or credential digest differs.");
    }
    private byte[] Ready(AdcDeploymentIdentity identity,string pin)=>
        Encoding.ASCII.GetBytes((authorizedProfile?"GCDQ2.":"GCDQ1.")+identity.ApprovalSha256+"."+pin);

    internal static Manifest ValidateManifest(byte[] bytes,string pin,AdcDeploymentIdentity identity,bool authorizedProfile=false)
    {
        RequireDigest(bytes,pin);
        if(!StrictJsonPropertyNames.HasNoDuplicates(bytes))throw new InvalidDataException("Ambiguous deployment quorum manifest.");
        var manifest=JsonSerializer.Deserialize<Manifest>(bytes,Json)??throw new InvalidDataException("Missing deployment quorum manifest.");
        if(manifest.Schema!=(authorizedProfile?2:1)||manifest.ApprovalSha256!=identity.ApprovalSha256||manifest.Node!=identity.Node||
            manifest.Scope!=identity.Scope||manifest.Files is null||
            !manifest.Files.Keys.ToHashSet(StringComparer.Ordinal).SetEquals(InventoryNames(authorizedProfile))||manifest.Files.Values.Any(pin=>!Digest(pin)))
            throw new InvalidDataException("Exact approved node, scope and quorum inventory required.");
        return manifest;
    }

    internal static FleetQuorum.Settings ValidateSettings(byte[] bytes,string directory,AdcDeploymentIdentity identity)
    {
        if(!StrictJsonPropertyNames.HasNoDuplicates(bytes))throw new InvalidDataException("Ambiguous deployment quorum settings.");
        var settings=JsonSerializer.Deserialize<FleetQuorum.Settings>(bytes,Json)??throw new InvalidDataException("Missing deployment quorum settings.");
        var compare=OperatingSystem.IsWindows()?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal;
        if(settings.Scope!=identity.Scope||settings.VipFencePublicKeyFile is not null||settings.VipFencePublicKeySha256 is not null||
            !string.Equals(settings.CaFile,Path.Combine(directory,"ca.pem"),compare)||
            !string.Equals(settings.CertFile,Path.Combine(directory,"client.pem"),compare)||
            !string.Equals(settings.KeyFile,Path.Combine(directory,"client.key"),compare))
            throw new InvalidDataException("Independent deployment quorum scope and fixed private credential paths required.");
        return settings;
    }

    private sealed record AuthSettings(string Access,string Password);
    internal static FleetQuorum.DeploymentAccess ValidateAuth(byte[] bytes,AdcDeploymentIdentity identity)
    {
        if(!StrictJsonPropertyNames.HasNoDuplicates(bytes))throw new InvalidDataException("Ambiguous quorum auth settings.");
        var auth=JsonSerializer.Deserialize<AuthSettings>(bytes,Json)??throw new InvalidDataException("Missing quorum auth settings.");
        return FleetQuorum.DeploymentAccess.Create(identity.Scope,auth.Access,auth.Password);
    }

    internal void Prepare(string approvalPin)
    {
        _=requireIdentity(approvalPin);
        RefuseExistingInstallation();
        createPrivate(staging);
    }

    private void RefuseExistingInstallation()
    {
        if(Path.Exists(installed)||new DirectoryInfo(installed).LinkTarget is not null)
            throw new InvalidDataException("Existing or interrupted deployment quorum commissioning; preserve it for reviewed recovery.");
    }

    private void RequireExactDirectory(string directory,bool commissioned)
    {
        var expected=InventoryNames(authorizedProfile).Append(ManifestName).ToHashSet(StringComparer.Ordinal);
        if(commissioned)expected.Add(ReadyName);
        var observed=Directory.EnumerateFileSystemEntries(directory).Select(Path.GetFileName).ToArray();
        if(observed.Length!=expected.Count||!expected.SetEquals(observed!))
            throw new InvalidDataException("Unexpected deployment quorum directory inventory.");
    }

    private sealed class Inventory : IDisposable
    {
        internal Dictionary<string,byte[]> Files { get; }=new(StringComparer.Ordinal);
        public void Dispose()
        {
            foreach(var bytes in Files.Values)CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private Inventory ReadInventory(string directory,Manifest manifest)
    {
        var result=new Inventory();
        try
        {
            foreach(var name in InventoryNames(authorizedProfile))
            {
                var bytes=read(directory,name,name is "quorum.json" or "auth.json"?16384:65536);
                result.Files.Add(name,bytes);
                RequireDigest(bytes,manifest.Files[name]);
            }
            return result;
        }
        catch {result.Dispose();throw;}
    }

    internal async Task Import(string approvalPin,string manifestPin,CancellationToken token)
    {
        var identity=requireIdentity(approvalPin);
        RefuseExistingInstallation();
        // Read the bounded private manifest first, then independently require
        // every directory entry and verify each file's pinned bytes.
        var raw=read(staging,ManifestName,16384);
        RequireExactDirectory(staging,false);
        var manifest=ValidateManifest(raw,manifestPin,identity,authorizedProfile);
        using var inventory=ReadInventory(staging,manifest);
        _=ValidateSettings(inventory.Files["quorum.json"],installed,identity);
        if(authorizedProfile)_=ValidateAuth(inventory.Files["auth.json"],identity);
        // A partial installation remains uncommissioned. Do not delete or
        // silently overwrite protected state after interruption or refusal.
        createPrivate(installed);
        foreach(var (name,bytes) in inventory.Files)write(installed,name,bytes);
        write(installed,ManifestName,raw);
        await VerifyFilesAndMajority(identity,manifestPin,false,token);
        // The readiness marker is last, exclusive and exact. Verify cannot
        // accept a partial install or a manifest approved for a different node.
        token.ThrowIfCancellationRequested();
        _=requireIdentity(approvalPin);
        write(installed,ReadyName,Ready(identity,manifestPin));
    }

    internal async Task Verify(string approvalPin,string manifestPin,CancellationToken token)
    {
        var identity=requireIdentity(approvalPin);
        if(!Digest(manifestPin)||!read(installed,ReadyName,256).AsSpan().SequenceEqual(Ready(identity,manifestPin)))
            throw new InvalidDataException("Exact independent deployment quorum commissioning marker required.");
        await VerifyFilesAndMajority(identity,manifestPin,true,token);
        token.ThrowIfCancellationRequested();
        _=requireIdentity(approvalPin);
    }

    // Future signed controller operations must use this path, never an
    // arbitrary config or the legacy mTLS-only deployment store. No
    // shipping command exposes mutation until the signed runtime policy is
    // integrated. Verify current protected state and obtain majority first.
    internal async Task<FleetQuorum> OpenWritable(string approvalPin,string manifestPin,CancellationToken token)
    {
        if(!authorizedProfile)throw new InvalidOperationException("Independent authorized quorum store required.");
        var identity=requireIdentity(approvalPin);
        if(!Digest(manifestPin)||!read(installed,ReadyName,256).AsSpan().SequenceEqual(Ready(identity,manifestPin)))
            throw new InvalidDataException("Exact independent authority commissioning marker required.");
        var manifest=ValidateManifest(read(installed,ManifestName,16384),manifestPin,identity,true);
        RequireExactDirectory(installed,true);
        using var inventory=ReadInventory(installed,manifest);
        var settings=ValidateSettings(inventory.Files["quorum.json"],installed,identity);
        var access=ValidateAuth(inventory.Files["auth.json"],identity);
        if(!access.Writable)throw new InvalidOperationException("Scoped writer authority required.");
        var quorum=FleetQuorum.OpenDeploymentAuthorized(settings,identity.Scope,access);
        try
        {
            await quorum.VerifyAvailability(token);
            token.ThrowIfCancellationRequested();
            _=requireIdentity(approvalPin);
            return quorum;
        }
        catch {quorum.Dispose();throw;}
    }

    private async Task VerifyFilesAndMajority(AdcDeploymentIdentity identity,string manifestPin,bool commissioned,CancellationToken token)
    {
        var manifest=ValidateManifest(read(installed,ManifestName,16384),manifestPin,identity,authorizedProfile);
        RequireExactDirectory(installed,commissioned);
        using var inventory=ReadInventory(installed,manifest);
        var settings=ValidateSettings(inventory.Files["quorum.json"],installed,identity);
        using var quorum=authorizedProfile?FleetQuorum.OpenDeploymentAuthorized(settings,identity.Scope,ValidateAuth(inventory.Files["auth.json"],identity)):
            FleetQuorum.OpenDeploymentReadOnly(settings,identity.Scope);
        await quorum.VerifyAvailability(token);
    }
}
