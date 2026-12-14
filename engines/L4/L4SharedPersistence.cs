using System.Globalization;
using System.Net;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using GatewayCore.Gslb.Contracts;
using StackExchange.Redis;

// Independent protected host opt-in. Only new flows are selected through
// this authority. No local fallback or redistribution of a live binding.
internal sealed class L4SharedPersistence : IDisposable
{
    private sealed class Options
    {
        public string? FleetScope { get; set; }
        public string? ConfigurationSha256 { get; set; }
        public string? Redis { get; set; }
        // Optional split credential mode. The pinned settings contain a
        // salted, expensive verifier, never the Redis authentication secret.
        public string? RedisCredentialSaltBase64 { get; set; }
        public string? RedisCredentialVerifierBase64 { get; set; }
        public string? HmacKeyBase64 { get; set; }
        public string[]? ListenerNames { get; set; }
        public int Capacity { get; set; }
        public int LifetimeSeconds { get; set; }
    }

    private readonly ConnectionMultiplexer connection;
    internal string AuthoritySha256 { get; }
    private readonly byte[] secret;
    private readonly Dictionary<string, (string Scope, BoundedDistributedPersistence Store)> listeners;
    private readonly SemaphoreSlim admission = new(64, 64);

    private L4SharedPersistence(ConnectionMultiplexer connection, byte[] secret,
        Dictionary<string, (string, BoundedDistributedPersistence)> listeners,string authoritySha256)
    {
        this.connection = connection;
        AuthoritySha256 = authoritySha256;
        this.secret = secret;
        this.listeners = listeners;
    }

    private static bool Digest(string? value) => value is { Length: 64 } &&
        value.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'F');
    private static bool Id(string? value) => value is { Length: >= 1 and <= 64 } &&
        value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    // The local config bytes must be independently pinned. Fleet identity
    // includes the complete selected listener policy except local bind IP/port,
    // so the same logical listener can bind different addresses on two nodes.
    private static string Scope(Options options, L4Listener listener, string protocol)
    {
        var policy = JsonSerializer.Serialize(listener with { ListenHost = "", ListenPort = 0 });
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(
            "native-v1\n" + options.FleetScope + "\n" + protocol + "\n" + policy + "\n" +
            options.Capacity.ToString(CultureInfo.InvariantCulture) + "\n" +
            options.LifetimeSeconds.ToString(CultureInfo.InvariantCulture))));
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void CheckWindows(string path)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var sid = identity.User?.Value ?? throw new InvalidDataException();
        var allowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { sid, "S-1-5-18", "S-1-5-32-544" };
        for (string? p = path; p is not null; p = Path.GetDirectoryName(p))
            if ((File.GetAttributes(p) & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException();
        foreach (var acl in new FileSystemSecurity[] {
            new FileInfo(path).GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner),
            new DirectoryInfo(Path.GetDirectoryName(path)!).GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner) })
        {
            if (acl.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || !allowed.Contains(owner.Value))
                throw new InvalidDataException();
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                if (rule.AccessControlType == AccessControlType.Allow &&
                    !allowed.Contains(rule.IdentityReference.Value)) throw new InvalidDataException();
        }
    }

    private const int RedisCredentialIterations = 600_000;

    private static void BindRedisCredential(Options options, ConfigurationOptions settings, string path)
    {
        if (options.RedisCredentialSaltBase64 is null && options.RedisCredentialVerifierBase64 is null)
        {
            // Preserve the existing independently pinned legacy format.
            if (string.IsNullOrEmpty(settings.Password)) throw new InvalidDataException();
            return;
        }
        if (options.RedisCredentialSaltBase64 is null || options.RedisCredentialVerifierBase64 is null ||
            !string.IsNullOrEmpty(settings.Password)) throw new InvalidDataException();
        var salt = Convert.FromBase64String(options.RedisCredentialSaltBase64);
        var expected = Convert.FromBase64String(options.RedisCredentialVerifierBase64);
        if (salt.Length != 16 || expected.Length != 32) throw new InvalidDataException();
        // No caller-selected secondary path. Apply the same private-file
        // and single-link checks as the settings. A changed secret cannot
        // authenticate to Redis without matching the independently pinned verifier.
        var credentialPath = path + ".redis-credential";
        if (OperatingSystem.IsWindows()) CheckWindows(credentialPath);
        byte[]? credential = null, derived = null;
        try
        {
            credential = PrivateKeyFileSecurity.ReadPrivateFileBytes(credentialPath,
                "native Redis credential", 64, requireSingleLink: true);
            // Require a 32-byte random-token representation; no whitespace
            // normalization, truncation or alternate encoding is accepted.
            if (credential.Length != 64 || credential.Any(c =>
                !(c >= (byte)'0' && c <= (byte)'9' || c >= (byte)'a' && c <= (byte)'f')))
                throw new InvalidDataException();
            derived = Rfc2898DeriveBytes.Pbkdf2(credential, salt, RedisCredentialIterations,
                HashAlgorithmName.SHA256, 32);
            if (!CryptographicOperations.FixedTimeEquals(derived, expected))
                throw new InvalidDataException();
            settings.Password = Encoding.ASCII.GetString(credential);
        }
        finally
        {
            if (credential is not null) CryptographicOperations.ZeroMemory(credential);
            if (derived is not null) CryptographicOperations.ZeroMemory(derived);
        }
    }

    internal static L4SharedPersistence? FromFile(string? path, string? pin, byte[] configurationBytes, L4Config config, bool managedNative = false)
    {
        if (managedNative) (path,pin) = AdcManagedPersistenceAuthority.Resolve("l4",path,pin);
        var required = config.Tcp.Concat(config.Udp).Where(l => l.RequireSharedPersistence)
            .Select(l => l.Name).ToHashSet(StringComparer.Ordinal);
        if (path is null && pin is null && required.Count == 0) return null;
        if (path is null || !Digest(pin)) throw new InvalidDataException("Native shared persistence requires independent settings pin.");
        byte[]? bytes = null, key = null;
        ConnectionMultiplexer? redis = null;
        try
        {
            if (OperatingSystem.IsWindows() && !managedNative) CheckWindows(path);
            bytes = managedNative ? AdcManagedPersistenceAuthority.Read("l4",path,16384)
                : PrivateKeyFileSecurity.ReadPrivateFileBytes(path, "native persistence settings", 16384, requireSingleLink: true);
            if (Convert.ToHexString(SHA256.HashData(bytes)) != pin ||
                !StrictJsonPropertyNames.HasNoDuplicates(bytes)) throw new InvalidDataException();
            var options = JsonSerializer.Deserialize<Options>(bytes, new JsonSerializerOptions(JsonSerializerDefaults.Web)
            {
                UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, PropertyNameCaseInsensitive = false
            }) ?? throw new InvalidDataException();
            if (!Id(options.FleetScope) || options.ConfigurationSha256 != Convert.ToHexString(SHA256.HashData(configurationBytes)) ||
                options.ListenerNames is not { Length: >= 1 and <= 20 } || options.ListenerNames.Any(n => !Id(n)) ||
                options.ListenerNames.Distinct(StringComparer.Ordinal).Count() != options.ListenerNames.Length ||
                !required.SetEquals(options.ListenerNames) ||
                options.Capacity is < 1 or > 4096 || options.LifetimeSeconds is < 1 or > 86400 ||
                string.IsNullOrEmpty(options.Redis) || string.IsNullOrEmpty(options.HmacKeyBase64)) throw new InvalidDataException();
            key = Convert.FromBase64String(options.HmacKeyBase64);
            if (key.Length != 32) throw new InvalidDataException();
            var selected = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var name in options.ListenerNames)
            {
                var listener = config.Tcp.Concat(config.Udp).SingleOrDefault(l => l.Name == name);
                if (listener is null || listener.BalancingPolicy != "SourceIpHash" ||
                    listener.Backends.Select(EndpointId).Distinct(StringComparer.Ordinal).Count() != listener.Backends.Length)
                    throw new InvalidDataException();
                bool udp = config.Udp.Contains(listener);
                if (udp && (string.IsNullOrWhiteSpace(listener.UdpProbePayload) || string.IsNullOrWhiteSpace(listener.UdpProbeExpectedResponse)))
                    throw new InvalidDataException();
                selected.Add(name, Scope(options, listener, udp ? "UDP" : "TCP"));
            }
            var settings = ConfigurationOptions.Parse(options.Redis);
            if (!settings.Ssl || settings.EndPoints.Count != 1 || !string.IsNullOrEmpty(settings.ServiceName))
                throw new InvalidDataException();
            // A managed transaction inventories only its signed authority files.
            // Refuse an unjournaled sidecar in that mode until its lifecycle is
            // explicitly commissioned, rotated and recovered by the controller.
            if (managedNative && (options.RedisCredentialSaltBase64 is not null ||
                options.RedisCredentialVerifierBase64 is not null)) throw new InvalidDataException();
            BindRedisCredential(options, settings, path);
            settings.AbortOnConnectFail = true;
            settings.ConnectTimeout = 3000;
            settings.AsyncTimeout = settings.SyncTimeout = 1000;
            settings.BacklogPolicy = BacklogPolicy.FailFast;
            redis = ConnectionMultiplexer.Connect(settings);
            var server = redis.GetServer(settings.EndPoints[0]);
            if (server.ServerType != ServerType.Standalone || server.IsReplica) throw new InvalidDataException();
            var stores = selected.ToDictionary(p => p.Key,
                p => (p.Value, new BoundedDistributedPersistence(redis.GetDatabase(), p.Value, options.Capacity,
                    TimeSpan.FromSeconds(options.LifetimeSeconds))), StringComparer.Ordinal);
            var result = new L4SharedPersistence(redis, key, stores, pin!);
            redis = null;
            key = null;
            return result;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or
            InvalidOperationException or JsonException or FormatException or RedisException or TimeoutException)
        { throw new InvalidDataException("Native protected persistence authority configuration refused."); }
        finally
        {
            redis?.Dispose();
            if (bytes is not null) CryptographicOperations.ZeroMemory(bytes);
            if (key is not null) CryptographicOperations.ZeroMemory(key);
        }
    }

    // Called serially by the existing private evidence publisher. No
    // mutation, fallback or detached timeout task.
    internal async Task<bool> ProbeAuthorityAsync(CancellationToken cancellation)
    {
        if(cancellation.IsCancellationRequested||!connection.IsConnected)return false;
        try
        {
            await connection.GetDatabase().PingAsync().ConfigureAwait(false);
            return !cancellation.IsCancellationRequested&&connection.IsConnected;
        }
        catch(Exception ex) when(ex is RedisException or TimeoutException or InvalidOperationException)
        {return false;}
    }

    internal bool Applies(L4Listener listener) => listeners.ContainsKey(listener.Name);

    private static string EndpointId(L4Backend backend) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(
            new IPEndPoint(IPAddress.Parse(backend.Host), backend.Port).ToString())));

    internal async Task<T?> SelectAsync<T>(L4Listener listener, IPAddress source, T[] ranked,
        Func<T, L4Backend> backend, CancellationToken cancellation) where T : class
    {
        if (ranked.Length == 0 || cancellation.IsCancellationRequested || !admission.Wait(0)) return null;
        try
        {
            var entry = listeners[listener.Name];
            var key = Convert.ToHexString(HMACSHA256.HashData(secret,
                Encoding.UTF8.GetBytes(entry.Scope + "\n" + source.MapToIPv6().ToString())));
            var result = await entry.Store.ResolveOrAssignAsync(key, EndpointId(backend(ranked[0]))).ConfigureAwait(false);
            if (cancellation.IsCancellationRequested || result.State == BoundedDistributedPersistence.Outcome.Full)
                return null;
            return ranked.SingleOrDefault(target => EndpointId(backend(target)) == result.Destination);
        }
        catch (Exception ex) when (ex is RedisException or TimeoutException or InvalidDataException or InvalidOperationException)
        { return null; }
        finally { admission.Release(); }
    }

    public void Dispose()
    {
        connection.Dispose();
        CryptographicOperations.ZeroMemory(secret);
        // Do not dispose the semaphore while a shutdown-aborted flow might
        // still release its reservation.
    }
}
