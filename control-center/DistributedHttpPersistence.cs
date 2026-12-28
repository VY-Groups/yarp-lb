using System.Globalization;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using StackExchange.Redis;
using Yarp.ReverseProxy;
using Yarp.ReverseProxy.Model;
using Yarp.ReverseProxy.Configuration;

/// <summary>Explicit protected host opt-in for one reviewed source-IP profile.
/// An unavailable authority, mismatched policy or ineligible stored origin refuses
/// traffic; this never bypasses existing destination admission or replays a request.</summary>
internal sealed class DistributedHttpPersistence : IDisposable
{
    private sealed class Options
    {
        public string? ClusterId { get; set; }
        public string? ClusterSha256 { get; set; }
        public string? FleetScope { get; set; }
        public string? Redis { get; set; }
        public string? RedisCredentialSaltBase64 { get; set; }
        public string? RedisCredentialVerifierBase64 { get; set; }
        public string? HmacKeyBase64 { get; set; }
        public int Capacity { get; set; }
        public int LifetimeMinutes { get; set; }
    }

    private readonly ConnectionMultiplexer connection;
    internal string AuthoritySha256 { get; }
    private readonly SemaphoreSlim readiness = new(1,1);
    private readonly BoundedDistributedPersistence store;
    private readonly HttpPersistenceAdmission admission = new();
    internal HttpPersistenceAdmission Admission => admission;
    private readonly byte[] secret;
    private readonly string clusterId, clusterPin, scope;
    private readonly ConditionalWeakTable<ClusterConfig, Match> matches = new();
    private sealed record Match(bool Valid);

    private DistributedHttpPersistence(ConnectionMultiplexer connection, Options options, byte[] secret, string authoritySha256)
    {
        this.connection = connection;
        AuthoritySha256 = authoritySha256;
        this.secret = secret;
        clusterId = options.ClusterId!;
        clusterPin = options.ClusterSha256!;
        scope = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(
            options.FleetScope + "\n" + clusterId + "\n" + clusterPin + "\n" +
            options.Capacity.ToString(CultureInfo.InvariantCulture) + "\n" +
            options.LifetimeMinutes.ToString(CultureInfo.InvariantCulture))));
        store = new(connection.GetDatabase(), scope, options.Capacity, TimeSpan.FromMinutes(options.LifetimeMinutes));
    }

    private static bool Digest(string? value) => value is { Length: 64 } &&
        value.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'F');
    private static bool Id(string? value, int max) => value is not null &&
        value.Length >= 1 && value.Length <= max &&
        value.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '.' or '-');

    internal static DistributedHttpPersistence? FromFile(string? path, string? pin, bool managedNative = false)
    {
        if (managedNative) (path,pin) = AdcManagedPersistenceAuthority.Resolve("gateway",path,pin,allowCredential:true);
        if (path is null && pin is null) return null;
        if (path is null || !Digest(pin)) throw new InvalidOperationException("Persistence requires a private file and independent digest.");
        byte[]? bytes = null, key = null;
        ConnectionMultiplexer? redis = null;
        try
        {
            bytes = managedNative ? AdcManagedPersistenceAuthority.Read("gateway",path,16384,allowCredential:true)
                : OperatingSystem.IsLinux()
                    ? GatewayCore.Gslb.Contracts.PrivateKeyFileSecurity.ReadPrivateFileBytes(path,"HTTP persistence settings",16384,requireSingleLink:true)
                    : EnterpriseOidcPolicy.ReadPrivate(path, 16384);
            if (Convert.ToHexString(SHA256.HashData(bytes)) != pin ||
                !GatewayCore.Gslb.Contracts.StrictJsonPropertyNames.HasNoDuplicates(bytes))
                throw new InvalidDataException();
            var options = JsonSerializer.Deserialize<Options>(bytes, new JsonSerializerOptions(JsonSerializerDefaults.Web)
            {
                UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
                PropertyNameCaseInsensitive = false
            }) ?? throw new InvalidDataException();
            if (!Id(options.ClusterId,80) || !Digest(options.ClusterSha256) || !Id(options.FleetScope,80) ||
                options.Capacity is < 1 or > 4096 || options.LifetimeMinutes is < 1 or > 1440 ||
                string.IsNullOrEmpty(options.Redis) || string.IsNullOrEmpty(options.HmacKeyBase64)) throw new InvalidDataException();
            key = Convert.FromBase64String(options.HmacKeyBase64);
            if (key.Length != 32) throw new InvalidDataException();
            var config = ConfigurationOptions.Parse(options.Redis);
            if (!config.Ssl || config.EndPoints.Count != 1 || !string.IsNullOrEmpty(config.ServiceName))
                throw new InvalidDataException();
            if(options.RedisCredentialSaltBase64 is null && options.RedisCredentialVerifierBase64 is null)
            {
                if(managedNative) AdcManagedPersistenceAuthority.RequireNoUnjournaledCredential(
                    AdcManagedPersistenceAuthority.DirectoryFor("gateway"));
                if(string.IsNullOrEmpty(config.Password))throw new InvalidDataException();
            }
            else
            {
                if(!managedNative || !string.IsNullOrEmpty(config.Password))throw new InvalidDataException();
                var verifier=AdcRedisCredentialVerifier.Parse(options.RedisCredentialSaltBase64,options.RedisCredentialVerifierBase64);
                var credential=AdcManagedPersistenceAuthority.ReadCredential("gateway");
                try { verifier.Verify(credential); config.Password=Encoding.ASCII.GetString(credential); }
                finally { CryptographicOperations.ZeroMemory(credential); }
            }
            config.AbortOnConnectFail = true;
            config.ConnectTimeout = config.SyncTimeout = config.AsyncTimeout = 3000;
            config.BacklogPolicy = BacklogPolicy.FailFast;
            redis = ConnectionMultiplexer.Connect(config);
            var server = redis.GetServer(config.EndPoints[0]);
            if (server.ServerType != ServerType.Standalone || server.IsReplica) throw new InvalidDataException();
            var result = new DistributedHttpPersistence(redis, options, key, pin!);
            redis = null;
            key = null;
            return result;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or
            InvalidOperationException or JsonException or FormatException or RedisException or TimeoutException)
        {
            // Never include connection strings, credentials or file contents in logs.
            throw new InvalidOperationException("Protected persistence authority configuration refused.");
        }
        finally
        {
            redis?.Dispose();
            if (bytes is not null) CryptographicOperations.ZeroMemory(bytes);
            if (key is not null) CryptographicOperations.ZeroMemory(key);
        }
    }

    internal bool Applies(ClusterConfig cluster) => cluster.ClusterId == clusterId;
    internal static bool Required(ClusterConfig cluster) =>
        cluster.Metadata?.ContainsKey(SecureAffinityDraft.SharedRequired) == true;
    internal static bool Reviewed(ClusterConfig cluster) =>
        cluster.Metadata is { } meta &&
        meta.TryGetValue(SecureAffinityDraft.SharedRequired,out var shared) &&
        meta.TryGetValue(SecureAffinityDraft.Marker,out var mode) &&
        SecureAffinityDraft.ValidShared(shared,mode,cluster.SessionAffinity?.Policy,
            cluster.SessionAffinity?.Enabled==true,cluster.SessionAffinity?.FailurePolicy);

    // Exact typed snapshot digest: mismatch fails closed rather than silently
    // attaching old bindings to a newly reviewed configuration.
    internal static string ClusterDigest(ClusterConfig cluster) =>
        Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(cluster)));

    private bool Valid(ClusterConfig cluster) => matches.GetValue(cluster, snapshot => new Match(
        Reviewed(snapshot) && ClusterDigest(snapshot) == clusterPin)).Valid;

    // One diagnostic operation at a time. Check the actual loaded cluster
    // fingerprint, not the staged file; never create an affinity binding here.
    internal async Task<bool> ProbeAuthorityAsync(IProxyStateLookup runtime, CancellationToken cancellation)
    {
        if(cancellation.IsCancellationRequested||!readiness.Wait(0))return false;
        try
        {
            var required=runtime.GetClusters().Select(x=>x.Model.Config).Where(Required).ToArray();
            if(required.Length!=1||!Applies(required[0])||!Valid(required[0])||!connection.IsConnected)
                return false;
            await connection.GetDatabase().PingAsync().ConfigureAwait(false);
            return !cancellation.IsCancellationRequested&&connection.IsConnected;
        }
        catch(Exception ex) when(ex is RedisException or TimeoutException or InvalidOperationException)
        {return false;}
        finally{readiness.Release();}
    }

    internal async Task<bool> SelectAsync(HttpContext context)
    {
        var feature = context.GetReverseProxyFeature();
        var snapshot = feature.Cluster.Config;
        if (!Valid(snapshot) || !context.Request.IsHttps || context.RequestAborted.IsCancellationRequested)
            return false;
        var peer = context.Connection.RemoteIpAddress;
        if (peer is null) return false;
        var eligible = feature.AvailableDestinations.Where(d => !TrafficLifecycle.IsDraining(d)).ToArray();
        if (eligible.Length == 0 || eligible.Any(d => !Id(d.DestinationId,128))) return false;
        var key = Convert.ToHexString(HMACSHA256.HashData(secret,
            Encoding.UTF8.GetBytes(scope + "\n" + peer.MapToIPv6().ToString())));
        var ids = eligible.Select(d => d.DestinationId).ToArray();
        var weights = new int[eligible.Length];
        for (var i = 0; i < weights.Length; i++)
        {
            var metadata = eligible[i].Model.Config.Metadata;
            weights[i] = 1;
            if (metadata is not null && metadata.TryGetValue("Weight", out var raw) &&
                !LoadBalancingCore.TryWeight(raw, out weights[i])) return false;
        }
        var proposed = ids[LoadBalancingCore.PickRendezvousIndex(key, ids, weights)];
        try
        {
            return await admission.TryRunAsync(async () =>
            {
                var resolved = await store.ResolveOrAssignAsync(key, proposed).ConfigureAwait(false);
                if (resolved.State == BoundedDistributedPersistence.Outcome.Full ||
                    context.RequestAborted.IsCancellationRequested) return false;
                var chosen = eligible.SingleOrDefault(d => d.DestinationId == resolved.Destination);
                if (chosen is null || TrafficLifecycle.IsDraining(chosen) ||
                    !feature.AvailableDestinations.Contains(chosen)) return false;
                feature.AvailableDestinations = new[] { chosen };
                return true;
            }, context.RequestAborted).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is RedisException or TimeoutException or InvalidDataException or InvalidOperationException)
        {
            return false;
        }
    }

    public void Dispose()
    {
        connection.Dispose();
        CryptographicOperations.ZeroMemory(secret);
    }
}
