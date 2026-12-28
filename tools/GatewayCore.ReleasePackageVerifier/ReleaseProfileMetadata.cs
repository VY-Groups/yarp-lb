using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;

namespace GatewayCore.ReleasePackageVerifier;

// Inspect the already signature-verified PE inventory without loading or
// executing candidate assemblies. The embedded profile prevents an accidental
// re-signing of a standalone build without its external profile marker from
// turning it into a managed installation candidate. Pre-profile managed
// releases are accepted only with an exact independently approved inventory
// pin compiled into the separately authenticated verifier.
internal static class ReleaseProfileMetadata
{
    internal static bool RequireManaged(string assemblyPath, string source, string role, string manifestSha256)
    {
        using var file=new FileStream(assemblyPath,FileMode.Open,FileAccess.Read,FileShare.Read);
        using var pe=new PEReader(file);
        var metadata=pe.GetMetadataReader();
        string? profile=null;
        string? historicalSource=null;
        var sourceCount=0;
        foreach(var handle in metadata.GetAssemblyDefinition().GetCustomAttributes())
        {
            var attribute=metadata.GetCustomAttribute(handle);
            if(attribute.Constructor.Kind!=HandleKind.MemberReference)continue;
            var constructor=metadata.GetMemberReference((MemberReferenceHandle)attribute.Constructor);
            if(constructor.Parent.Kind!=HandleKind.TypeReference||
               metadata.GetString(constructor.Name)!=".ctor")continue;
            var type=metadata.GetTypeReference((TypeReferenceHandle)constructor.Parent);
            if(metadata.GetString(type.Namespace)!="System.Reflection"||
               metadata.GetString(type.Name)!="AssemblyMetadataAttribute")continue;
            var value=metadata.GetBlobReader(attribute.Value);
            if(value.ReadUInt16()!=1)throw new ReleaseProfileException("invalid-metadata");
            var name=value.ReadSerializedString();
            var setting=value.ReadSerializedString();
            if(value.ReadUInt16()!=0||value.RemainingBytes!=0)
                throw new ReleaseProfileException("invalid-metadata");
            if(name=="GatewayCoreReleaseSourceCommit")
            {
                sourceCount++;
                historicalSource=setting;
            }
            if(name!="GatewayCoreReleaseProfile")continue;
            if(profile is not null||setting is null)
                throw new ReleaseProfileException("ambiguous-profile");
            profile=setting;
        }
        var expectedAssembly=role switch
        {
            "gateway"=>"GatewayCoreYarp",
            "l4"=>"L4Proxy",
            _=>throw new ReleaseProfileException("invalid-role")
        };
        if(metadata.GetString(metadata.GetAssemblyDefinition().Name)!=expectedAssembly)
            throw new ReleaseProfileException("invalid-role");
        if(profile == "commercial-managed-v1") return false;
        if(profile is not null)
            throw new ReleaseProfileException("not-managed");
        // No command-line, environment, or candidate-controlled approval. The
        // separately authenticated verifier must have been built with the
        // independently approved historical source and exact role inventories.
        var approvals=typeof(ReleaseProfileMetadata).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
            .Where(a=>a.Key.StartsWith("GatewayCoreLegacyManaged",StringComparison.Ordinal))
            .ToDictionary(a=>a.Key,a=>a.Value,StringComparer.Ordinal);
        if(approvals.Count==3 &&
           approvals.GetValueOrDefault("GatewayCoreLegacyManagedSourceCommit")==source &&
           approvals.GetValueOrDefault(role switch
           {
               "gateway"=>"GatewayCoreLegacyManagedGatewayManifestSha256",
               "l4"=>"GatewayCoreLegacyManagedL4ManifestSha256",
               _=>throw new ReleaseProfileException("invalid-role")
           }) is {} pin &&
           string.Equals(pin,manifestSha256,StringComparison.OrdinalIgnoreCase))
        {
            // Reviewed pre-profile managed engines also carry the exact
            // embedded release source and both historical trust resources.
            // Even mistakenly pinning an ordinary build cannot authorize it.
            var resources=metadata.ManifestResources
                .Select(handle=>metadata.GetManifestResource(handle))
                .Where(resource=>resource.Implementation.IsNil)
                .Select(resource=>metadata.GetString(resource.Name)).ToArray();
            if(sourceCount!=1||historicalSource!=source||
               resources.Count(name=>name=="GatewayCore.ReleaseTrust")!=1||
               resources.Count(name=>name=="GatewayCore.CommercialTrust")!=1)
                throw new ReleaseProfileException("legacy-identity-refused");
            return true;
        }
        throw new ReleaseProfileException("missing-managed-profile");
    }
}

// Fixed diagnostics only: never include candidate-controlled metadata.
internal sealed class ReleaseProfileException(string reason) : InvalidOperationException(reason)
{
    internal string Reason { get; } = reason;
}
