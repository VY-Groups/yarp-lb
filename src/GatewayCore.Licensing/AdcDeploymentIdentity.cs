using System.Security.Cryptography;
using System.Text;

namespace GatewayCore.Licensing;

/// <summary>
/// Independent ADC deployment authority. This contract has no entitlement,
/// issuer, validity period, seat count, or product feature flags. The operator
/// must obtain the exact approval digest through an independent trusted path.
/// </summary>
public sealed class AdcDeploymentIdentity
{
    public const int MaxApprovalBytes = 1024;
    public const int MaxProofBytes = 2048;
    private readonly string controller, gateway, l4;
    public string Scope { get; }
    public string Node { get; }
    public string ApprovalSha256 { get; }

    private AdcDeploymentIdentity(string deployment, string node, string controller, string gateway, string l4, string digest)
    {
        Scope = Digest(Encoding.ASCII.GetBytes("GatewayCore/ADC/deployment/v1\n" + deployment));
        Node = node;
        ApprovalSha256 = digest;
        this.controller = controller; this.gateway = gateway; this.l4 = l4;
    }

    private static bool Hex(string? value) => value is { Length: 64 } && value.All(OfflineActivationRequest.IsHex);
    private static bool ValidNode(string? value) => value is { Length: >= 1 and <= 64 } &&
        value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
    private static string Digest(ReadOnlySpan<byte> bytes) => Convert.ToHexString(SHA256.HashData(bytes));

    // Exact printable ASCII format: no parser-dependent canonicalization,
    // duplicate names, delimiters within values or optional fields.
    public static byte[] CreateApproval(string deployment, string node, string controller, string gateway, string l4)
    {
        if (!Hex(deployment) || deployment.All(c => c == '0') || !ValidNode(node) ||
            !Hex(controller) || !Hex(gateway) || !Hex(l4) ||
            new[] { controller, gateway, l4 }.Distinct(StringComparer.Ordinal).Count() != 3)
            throw new InvalidDataException("Three distinct role identities and an explicit deployment/node are required.");
        return Encoding.ASCII.GetBytes(string.Join(".", "GCDI1", deployment, node, controller, gateway, l4));
    }

    public static AdcDeploymentIdentity VerifyApproval(ReadOnlySpan<byte> bytes, string expectedSha256)
    {
        if (!Hex(expectedSha256) || bytes.Length is < 1 or > MaxApprovalBytes ||
            !CryptographicOperations.FixedTimeEquals(SHA256.HashData(bytes), Convert.FromHexString(expectedSha256)))
            throw new CryptographicException("Independent deployment approval digest differs.");
        var parts = OfflineActivationRequest.Split(bytes, MaxApprovalBytes, 6, "GCDI1");
        _ = CreateApproval(parts[1], parts[2], parts[3], parts[4], parts[5]);
        return new(parts[1], parts[2], parts[3], parts[4], parts[5], expectedSha256);
    }

    internal bool IsRoleKeyPin(string pin)=>pin==controller||pin==gateway||pin==l4;

    private string RolePin(string role) => role switch
    {
        "controller" => controller,
        "gateway" => gateway,
        "l4" => l4,
        _ => throw new InvalidDataException("Unknown ADC deployment role.")
    };

    private static void RequireP256(ECDsa key)
    {
        if (key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7")
            throw new CryptographicException("ADC deployment identity requires P-256.");
    }

    public static string KeyPin(ECDsa key)
    {
        RequireP256(key);
        return Digest(key.ExportSubjectPublicKeyInfo());
    }

    public void RequireRole(string role, ECDsa key)
    {
        if (RolePin(role) != KeyPin(key))
            throw new CryptographicException("Role key differs from independent deployment approval.");
    }

    // The caller must supply a fresh challenge from the verifier and enforce
    // single-use consumption at the protocol boundary. Proofs do not authorize
    // configuration mutations or acquire fences.
    public byte[] CreateRoleProof(string role, ECDsa key, string challenge)
    {
        if (!Hex(challenge)) throw new InvalidDataException("Invalid deployment challenge.");
        RequireRole(role, key);
        return OfflineActivationRequest.Sign(string.Join(".", "GCDP1", ApprovalSha256, Scope, role, challenge,
            OfflineActivationRequest.Encode(key.ExportSubjectPublicKeyInfo())), key);
    }

    public void VerifyRoleProof(ReadOnlySpan<byte> proof, string expectedRole, string expectedChallenge)
    {
        if (!Hex(expectedChallenge)) throw new InvalidDataException("Invalid deployment challenge.");
        var parts = OfflineActivationRequest.Split(proof, MaxProofBytes, 7, "GCDP1");
        if (parts[1] != ApprovalSha256 || parts[2] != Scope || parts[3] != expectedRole || parts[4] != expectedChallenge)
            throw new CryptographicException("Deployment approval, scope, role or challenge differs.");
        var spki = OfflineActivationRequest.Decode(parts[5], 256);
        using var key = ECDsa.Create();
        key.ImportSubjectPublicKeyInfo(spki, out var read);
        if (read != spki.Length || !key.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(spki))
            throw new CryptographicException("Noncanonical deployment public key.");
        RequireRole(expectedRole, key);
        OfflineActivationRequest.VerifySignature(parts, key);
    }

    // These helpers protect key contents, not the filesystem. Call only
    // inside a permanent-principal, locally ACL-protected private store.
    public static byte[] CreateProtectedKey()
    {
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var raw = key.ExportPkcs8PrivateKey();
        if (!OperatingSystem.IsWindows()) return raw;
        try { return WindowsInstallationProtection.Transform(raw, true); }
        finally { CryptographicOperations.ZeroMemory(raw); }
    }

    public static ECDsa OpenProtectedKey(byte[] protectedBytes)
    {
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        var key = ECDsa.Create();
        byte[]? raw = null;
        try
        {
            raw = OperatingSystem.IsWindows() ? WindowsInstallationProtection.Transform(protectedBytes, false) : protectedBytes.ToArray();
            key.ImportPkcs8PrivateKey(raw, out var read);
            if (read != raw.Length) throw new CryptographicException("Invalid deployment private key.");
            RequireP256(key);
            return key;
        }
        catch { key.Dispose(); throw; }
        finally { if (raw is not null) CryptographicOperations.ZeroMemory(raw); }
    }
}
