using StackExchange.Redis;

/// <summary>
/// Bounded, first-writer-wins affinity storage for one independently reviewed
/// policy revision on a single authoritative Redis primary. No local fallback.
/// Callers must check returned destinations against current runtime eligibility.
/// This component is not registered as a shipping traffic policy yet.
/// </summary>
internal sealed class BoundedDistributedPersistence
{
    // Redis TIME defines fixed (non-sliding) entry expiry. Both indexes are
    // updated in one atomic script. At most 128 expired entries are cleaned
    // per call, plus the requested entry if necessary. A full table refuses
    // new bindings; it never evicts a still-live binding to admit another.
    public const string ResolveScript = """
        local hash, expiry = KEYS[1], KEYS[2]
        local key, dest = ARGV[1], ARGV[2]
        local cap, ttl = tonumber(ARGV[3]), tonumber(ARGV[4])
        if not cap or cap < 1 or cap > 4096 or cap ~= math.floor(cap) or
           not ttl or ttl < 1000 or ttl > 86400000 or ttl ~= math.floor(ttl) or
           #key ~= 64 or not string.match(key, '^[0-9A-F]+$') or
           #dest < 1 or #dest > 128 or not string.match(dest, '^[%w_.-]+$') then return 'I' end
        local policy = ARGV[3] .. ':' .. ARGV[4]
        local prior = redis.call('HGET', hash, '__policy')
        local count = redis.call('ZCARD', expiry)
        local fields = redis.call('HLEN', hash)
        if prior then
            if prior ~= policy or fields ~= count + 1 or count > cap then return 'I' end
        elseif fields ~= 0 or count ~= 0 then return 'I' end
        local tm = redis.call('TIME')
        local now = tonumber(tm[1]) * 1000 + math.floor(tonumber(tm[2]) / 1000)
        local old = redis.call('HGET', hash, key)
        local score = redis.call('ZSCORE', expiry, key)
        if (old and not score) or (score and not old) then return 'I' end
        if old and (#old < 1 or #old > 128 or not string.match(old, '^[%w_.-]+$')) then return 'I' end
        local expired = redis.call('ZRANGEBYSCORE', expiry, '-inf', now, 'LIMIT', 0, 128)
        for _, member in ipairs(expired) do
            if #member ~= 64 or not string.match(member, '^[0-9A-F]+$') then return 'I' end
            if redis.call('HEXISTS', hash, member) ~= 1 then return 'I' end
        end
        for _, member in ipairs(expired) do
            redis.call('HDEL', hash, member)
            redis.call('ZREM', expiry, member)
        end
        if old and tonumber(score) > now then return 'E:' .. old end
        if old then
            redis.call('HDEL', hash, key)
            redis.call('ZREM', expiry, key)
        end
        if redis.call('ZCARD', expiry) >= cap then return 'F' end
        redis.call('HSET', hash, '__policy', policy, key, dest)
        redis.call('ZADD', expiry, now + ttl, key)
        -- Whole-table reclamation after inactivity even if no new requests arrive.
        -- Fixed TTL is pinned per revision, so the newest write expires last.
        redis.call('PEXPIRE', hash, ttl + 60000)
        redis.call('PEXPIRE', expiry, ttl + 60000)
        return 'C:' .. dest
        """;

    private readonly IDatabase database;
    private readonly RedisKey bindings;
    private readonly RedisKey expirations;
    private readonly int capacity;
    private readonly long lifetimeMs;

    internal enum Outcome { Existing, Created, Full }
    internal sealed record Resolution(Outcome State, string? Destination);

    internal BoundedDistributedPersistence(IDatabase database, string policyRevision,
        int capacity, TimeSpan lifetime)
    {
        ArgumentNullException.ThrowIfNull(database);
        if (!Digest(policyRevision)) throw new ArgumentException("A pinned policy revision digest is required.", nameof(policyRevision));
        if (capacity is < 1 or > 4096) throw new ArgumentOutOfRangeException(nameof(capacity));
        if (lifetime < TimeSpan.FromSeconds(1) || lifetime > TimeSpan.FromDays(1) ||
            lifetime.Ticks % TimeSpan.TicksPerMillisecond != 0) throw new ArgumentOutOfRangeException(nameof(lifetime));
        this.database = database;
        this.capacity = capacity;
        lifetimeMs = lifetime.Ticks / TimeSpan.TicksPerMillisecond;
        var prefix = "gatewaycore:persistence:v1:{" + policyRevision + "}:";
        bindings = prefix + "bindings";
        expirations = prefix + "expiry";
    }

    private static bool Digest(string value) => value is { Length: 64 } &&
        value.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'F');

    private static bool Destination(string value) => value is { Length: >= 1 and <= 128 } &&
        value.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '.' or '-');

    // keyDigest is a caller-derived, scope-bound HMAC; never pass raw client keys.
    // Redis errors and inconsistent state propagate as failures, not local affinity.
    internal async Task<Resolution> ResolveOrAssignAsync(string keyDigest, string proposedDestination)
    {
        if (!Digest(keyDigest)) throw new ArgumentException("A scoped HMAC digest is required.", nameof(keyDigest));
        if (!Destination(proposedDestination)) throw new ArgumentException("Invalid destination ID.", nameof(proposedDestination));
        var reply = (string?)await database.ScriptEvaluateAsync(ResolveScript,
            new[] { bindings, expirations },
            new RedisValue[] { keyDigest, proposedDestination, capacity, lifetimeMs }).ConfigureAwait(false);
        if (reply == "F") return new(Outcome.Full, null);
        if (reply is { Length: > 2 } && reply[1] == ':' && Destination(reply[2..]))
        {
            if (reply[0] == 'E') return new(Outcome.Existing, reply[2..]);
            if (reply[0] == 'C' && reply[2..] == proposedDestination) return new(Outcome.Created, reply[2..]);
        }
        throw new InvalidDataException("Distributed persistence authority returned inconsistent state.");
    }
}
