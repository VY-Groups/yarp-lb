using System.Security.Cryptography;
using System.Text.Json;
using GatewayCore.Licensing;

if (args.Length != 5 || args[0] != "verify-adc")
{
    Console.Error.WriteLine("Usage: verify-adc <payload-directory> <source-commit> <trust-json> <trust-sha256>");
    return 64;
}

var installRoot = args[1];
var commit = args[2];
var trustFile = args[3];
var trustSha256 = args[4];

try
{
    if (commit.Length != 40 || commit.Any(c => c is not (>= 'a' and <= 'f' or >= '0' and <= '9')) ||
        trustSha256.Length != 64 || trustSha256.Any(c => !char.IsAsciiHexDigit(c)))
        throw new ArgumentException("Invalid source commit or release trust digest.");

    var root = Path.GetFullPath(installRoot);
    var trustPath = Path.GetFullPath(trustFile);
    var relative = Path.GetRelativePath(root, trustPath);
    if (!Path.IsPathFullyQualified(relative) &&
        !relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal))
        throw new InvalidDataException("Release trust must be outside the payload directory.");

    RejectLinkedPath(root);
    RejectLinkedPath(trustPath);
    var attributes = File.GetAttributes(trustPath);
    if ((attributes & FileAttributes.Directory) != 0)
        throw new InvalidDataException("Expected a release trust file.");
    using var input = new FileStream(trustPath, FileMode.Open, FileAccess.Read, FileShare.Read);
    if (input.Length is < 1 or > 16384)
        throw new InvalidDataException("Invalid release trust size.");
    var bytes = new byte[(int)input.Length];
    input.ReadExactly(bytes);
    if (input.ReadByte() != -1 ||
        !CryptographicOperations.FixedTimeEquals(SHA256.HashData(bytes), Convert.FromHexString(trustSha256)))
        throw new CryptographicException("Release trust digest mismatch.");

    using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 2 });
    var keys = new Dictionary<string, byte[]>(StringComparer.Ordinal);
    foreach (var entry in document.RootElement.EnumerateObject())
    {
        if (keys.Count == 16 || !keys.TryAdd(entry.Name, entry.Value.GetBytesFromBase64()))
            throw new InvalidDataException("Invalid or duplicate release trust key.");
    }
    var verifier = new ReleaseIntegrityVerifier(keys);
    var executable = OperatingSystem.IsWindows() ? ".exe" : "";
    VerifyRole("gateway", "GatewayCoreYarp");
    VerifyRole("l4", "L4Proxy");
    Console.WriteLine("ADC_RELEASE_PACKAGES_VERIFIED " + commit);
    return 0;

    void VerifyRole(string role, string entryPoint)
    {
        var package = Path.Combine(root, role);
        verifier.Verify(package, commit);
        if (!File.Exists(Path.Combine(package, entryPoint + executable)) ||
            !File.Exists(Path.Combine(package, entryPoint + ".dll")))
            throw new InvalidDataException("Release inventory lacks the expected engine entry points.");
    }
}
catch (Exception error) when (error is InvalidDataException or IOException or UnauthorizedAccessException or CryptographicException
    or JsonException or ArgumentException or FormatException or InvalidOperationException)
{
    Console.Error.WriteLine("ADC release package verification failed: " + error.GetType().Name);
    return 78;
}

static void RejectLinkedPath(string path)
{
    for (string? current = path; current is not null; current = Path.GetDirectoryName(current))
    {
        if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
            throw new InvalidDataException("Linked release paths are forbidden.");
    }
}
