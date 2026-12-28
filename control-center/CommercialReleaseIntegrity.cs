#if GATEWAYCORE_RELEASE_PACKAGE
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using GatewayCore.Licensing;

internal static class CommercialReleaseIntegrity
{
    internal static string Verify()
    {
        var assembly = Assembly.GetExecutingAssembly();
        var releaseKeys = ReadTrust(assembly, "GatewayCore.ReleaseTrust");
#if GATEWAYCORE_COMMERCIAL
        var entitlementKeys = ReadTrust(assembly, "GatewayCore.CommercialTrust");
        // Compare normalized public key fingerprints, not just key identifiers.
        var entitlementFingerprints = entitlementKeys.Values.Select(Fingerprint).ToHashSet(StringComparer.Ordinal);
        if (releaseKeys.Values.Any(key => entitlementFingerprints.Contains(Fingerprint(key))))
            throw new CryptographicException("Release trust must be independent of entitlement trust.");
#endif
        var commit = assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
            .Single(x => x.Key == "GatewayCoreReleaseSourceCommit").Value
            ?? throw new InvalidDataException("Missing pinned release source.");
        var verified = new ReleaseIntegrityVerifier(releaseKeys).Verify(AppContext.BaseDirectory, commit);
        var marker = Path.Combine(AppContext.BaseDirectory, ReleaseIntegrityVerifier.StandaloneProfileName);
        var profile=assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
            .Single(x=>x.Key=="GatewayCoreReleaseProfile").Value;
#if GATEWAYCORE_COMMERCIAL
        if(profile!="commercial-managed-v1"||Path.Exists(marker)||new FileInfo(marker).LinkTarget is not null)
            throw new InvalidDataException("Standalone profile cannot be used for a commercial release.");
#else
        if(profile!="standalone-no-activation-v1"||!File.Exists(marker)||new FileInfo(marker).Length>128||
           File.ReadAllText(marker).TrimEnd('\r','\n')!=profile)
            throw new InvalidDataException("Missing signed standalone release profile.");
#endif
        return verified;
    }

#if GATEWAYCORE_COMMERCIAL
    private static string Fingerprint(byte[] value)
    {
        using var key = ECDsa.Create();
        key.ImportSubjectPublicKeyInfo(value, out var read);
        if (read != value.Length) throw new CryptographicException("Invalid public key.");
        return Convert.ToHexString(SHA256.HashData(key.ExportSubjectPublicKeyInfo()));
    }

#endif

    // All signed profiles verify before handling any local command, mutable
    // state or listener startup. Commercial package marker stays compatible.
    internal static bool VerifyOrExit(string[] args,out int code)
    {
        code=0;
        try
        {
            var commit=Verify();
            if(args is ["--verify-release"])
            {
#if GATEWAYCORE_COMMERCIAL
                Console.WriteLine("COMMERCIAL_RELEASE_INTEGRITY_PASS "+commit);
#else
                Console.WriteLine("STANDALONE_RELEASE_INTEGRITY_PASS "+commit);
#endif
                return true;
            }
#if !GATEWAYCORE_COMMERCIAL
            // Separate release profile, not a runtime opt-out for managed
            // installations. Never run it with commissioned role/quorum inputs.
            if(Environment.GetEnvironmentVariable("GATEWAYCORE_ADC_MANAGED_RUNTIME") is not null||
               Environment.GetEnvironmentVariable("GATEWAYCORE_ADC_LICENSE_SCOPE") is not null||
               Environment.GetEnvironmentVariable("GATEWAYCORE_AGENT_QUORUM_CONFIG") is not null||
               Environment.GetEnvironmentVariable("GATEWAYCORE_FLEET_QUORUM_CONFIG") is not null||
               (args.Length>0&&(args[0].StartsWith("--license-",StringComparison.Ordinal)||
                 args[0] is "--adc-controller" or "--adc-deploy" or "--adc-role-license" or "--adc-role-health" or "--fleet-tls-lock")))
                throw new InvalidOperationException("Standalone release does not support commissioned ADC or license commands.");
#endif
        }
        catch(Exception ex) when(ex is IOException or CryptographicException or InvalidDataException or
            JsonException or FormatException or ArgumentException or InvalidOperationException or UnauthorizedAccessException)
        {
#if GATEWAYCORE_COMMERCIAL
            Console.Error.WriteLine("Commercial package integrity rejected: "+ex.GetType().Name);
#else
            Console.Error.WriteLine("Standalone package integrity or profile rejected: "+ex.GetType().Name);
#endif
            code=78;return true;
        }
        return false;
    }

    private static Dictionary<string,byte[]> ReadTrust(Assembly assembly, string resource)
    {
        using var stream = assembly.GetManifestResourceStream(resource)
            ?? throw new InvalidDataException("Missing pinned public trust resource.");
        if (stream.Length is < 1 or > 16384) throw new InvalidDataException("Invalid public trust size.");
        return JsonSerializer.Deserialize<Dictionary<string,byte[]>>(stream)
            ?? throw new InvalidDataException("Missing public trust keys.");
    }
}
#endif
