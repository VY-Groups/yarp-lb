using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using GatewayCore.Gslb.Contracts;

// Managed Linux roles consume only the controller-owned, role-readable
// authority and pin. Neither file is an editable routing object or shared
// fleet credential. An absent pair is opt-out; an incomplete pair is refusal.
internal static class AdcManagedPersistenceAuthority
{
    internal const string SettingsName = "persistence.json";
    internal const string PinName = "persistence.sha256";

    private static string DirectoryFor(string role) => role switch
    {
        "gateway" => "/var/lib/gatewaycore-adc/gateway-gateway/config",
        "l4" => "/var/lib/gatewaycore-adc/gateway-l4/config",
        _ => throw new InvalidDataException("Unknown managed persistence role.")
    };

    internal static (string? Path,string? Pin) Resolve(string role,string? path,string? pin)
    {
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        if (path is not null || pin is not null)
            throw new InvalidDataException("Managed Linux persistence requires controller-owned fixed inputs.");
        var directory = DirectoryFor(role);
        // Enumeration observes dangling symlinks as present and does not
        // interpret an unreadable directory as an unconfigured authority.
        var names = Directory.EnumerateFileSystemEntries(directory)
            .Select(Path.GetFileName).ToHashSet(StringComparer.Ordinal);
        var hasSettings = names.Contains(SettingsName);
        var hasPin = names.Contains(PinName);
        if (!hasSettings && !hasPin) return (null,null);
        if (!hasSettings || !hasPin)
            throw new InvalidDataException("Incomplete managed persistence authority.");
        var bytes = Read(Path.Combine(directory,PinName),64);
        try
        {
            var digest = Encoding.ASCII.GetString(bytes);
            if (digest.Length != 64 || !digest.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'F'))
                throw new InvalidDataException("Invalid managed persistence pin.");
            return (Path.Combine(directory,SettingsName),digest);
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    internal static byte[] Read(string path,int max)
    {
        // The caller already proved the dedicated role identity. Its
        // primary group must match the controller-owned 0750/0640 layout.
        using var stream = PrivateKeyFileSecurity.OpenLinuxManagedConfiguration(path,EffectiveGroup());
        if (stream.Length < 1 || stream.Length > max)
            throw new InvalidDataException("Managed persistence input size refused.");
        var bytes = new byte[checked((int)stream.Length)];
        try
        {
            stream.ReadExactly(bytes);
            if (stream.ReadByte() != -1)
                throw new InvalidDataException("Managed persistence input changed.");
            return bytes;
        }
        catch { CryptographicOperations.ZeroMemory(bytes); throw; }
    }

    [DllImport("libc",EntryPoint="getegid")]
    private static extern uint EffectiveGroup();
}
