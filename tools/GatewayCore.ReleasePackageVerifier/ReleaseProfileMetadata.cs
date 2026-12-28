using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;

namespace GatewayCore.ReleasePackageVerifier;

// Inspect the already signature-verified PE inventory without loading or
// executing candidate assemblies. The embedded profile prevents an accidental
// re-signing of a standalone build without its external profile marker from
// turning it into a managed installation candidate. Pre-profile managed
// releases remain valid for the reviewed two-version compatibility baseline.
internal static class ReleaseProfileMetadata
{
    internal static void RequireManaged(string assemblyPath)
    {
        using var file=new FileStream(assemblyPath,FileMode.Open,FileAccess.Read,FileShare.Read);
        using var pe=new PEReader(file);
        var metadata=pe.GetMetadataReader();
        string? profile=null;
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
            if(value.ReadUInt16()!=1)throw new InvalidDataException("Invalid assembly metadata.");
            var name=value.ReadSerializedString();
            var setting=value.ReadSerializedString();
            if(value.ReadUInt16()!=0||value.RemainingBytes!=0)
                throw new InvalidDataException("Invalid assembly metadata arguments.");
            if(name!="GatewayCoreReleaseProfile")continue;
            if(profile is not null||setting is null)
                throw new InvalidDataException("Ambiguous assembly release profile.");
            profile=setting;
        }
        if(profile is not null&&profile!="commercial-managed-v1")
            throw new InvalidDataException("Assembly release profile is not commissioned ADC.");
    }
}
