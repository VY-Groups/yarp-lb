using System.Text.Json;

// Shared signed-schema/runtime contract. A TCP stream has no message boundary:
// match a bounded prefix, not an assumed complete response or a single read.
internal sealed class L4TcpApplicationMonitor
{
    internal const string Key = "TcpApplicationProbe";
    private const int MaxBytes = 512;
    private readonly byte[] request;
    private readonly byte[] expectedPrefix;

    private L4TcpApplicationMonitor(byte[] request, byte[] expectedPrefix)
    {
        this.request = request;
        this.expectedPrefix = expectedPrefix;
    }

    internal static bool TryCreate(JsonElement node, out L4TcpApplicationMonitor? monitor)
    {
        monitor = null;
        if (node.ValueKind != JsonValueKind.Object) return false;
        byte[]? request = null, expected = null;
        foreach (var property in node.EnumerateObject())
        {
            if (property.Name == "RequestBase64" && request is null)
            {
                if (!Decode(property.Value, allowEmpty: true, out request)) return false;
            }
            else if (property.Name == "ExpectedPrefixBase64" && expected is null)
            {
                if (!Decode(property.Value, allowEmpty: false, out expected)) return false;
            }
            else return false;
        }
        if (request is null || expected is null) return false;
        monitor = new(request, expected);
        return true;
    }

    private static bool Decode(JsonElement value, bool allowEmpty, out byte[]? bytes)
    {
        bytes = null;
        if (value.ValueKind != JsonValueKind.String || value.GetString() is not { Length: <= 684 } literal)
            return false;
        Span<byte> buffer = stackalloc byte[MaxBytes];
        if (!Convert.TryFromBase64String(literal, buffer, out var count) ||
            (!allowEmpty && count == 0)) return false;
        // Require a single canonical representation: no ignored whitespace,
        // alternative padding or silent truncation of signed probe bytes.
        if (Convert.ToBase64String(buffer[..count]) != literal) return false;
        bytes = buffer[..count].ToArray();
        return true;
    }

    // Reject aliases and repeated new-field properties before the native engine's
    // case-insensitive typed deserializer can collapse or ignore them.
    internal static bool HasCanonicalProperties(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object) return false;
        var sections = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        bool duplicateSection = false, hasProbe = false;
        foreach (var section in root.EnumerateObject())
        {
            if (!section.Name.Equals("Tcp", StringComparison.OrdinalIgnoreCase) &&
                !section.Name.Equals("Udp", StringComparison.OrdinalIgnoreCase)) continue;
            duplicateSection |= !sections.Add(section.Name);
            if (section.Value.ValueKind != JsonValueKind.Array) return false;
            foreach (var listener in section.Value.EnumerateArray())
            {
                if (listener.ValueKind != JsonValueKind.Object) return false;
                var properties = listener.EnumerateObject().Where(p =>
                    p.Name.Equals(Key, StringComparison.OrdinalIgnoreCase)).ToArray();
                if (properties.Length > 1 ||
                    (properties.Length == 1 && properties[0].Name != Key)) return false;
                if (properties.Length == 1)
                {
                    hasProbe = true;
                    foreach (string setting in new[] { "ProbeIntervalSeconds", "SendProxyProtocolV1" })
                    {
                        var matches = listener.EnumerateObject().Where(p =>
                            p.Name.Equals(setting, StringComparison.OrdinalIgnoreCase)).ToArray();
                        if (matches.Length > 1 || (matches.Length == 1 && matches[0].Name != setting)) return false;
                    }
                }
            }
        }
        return !hasProbe || !duplicateSection;
    }

    // Caller owns the single connect + write + read deadline, and the dedicated
    // connection. Do not retry, replay, consume client traffic or read beyond
    // the configured prefix.
    internal async Task<bool> MatchAsync(Stream stream, CancellationToken token)
    {
        if (request.Length != 0) await stream.WriteAsync(request.AsMemory(), token);
        var buffer = new byte[expectedPrefix.Length];
        var offset = 0;
        while (offset < buffer.Length)
        {
            int count = await stream.ReadAsync(buffer.AsMemory(offset), token);
            if (count == 0 || !buffer.AsSpan(offset, count).SequenceEqual(expectedPrefix.AsSpan(offset, count)))
                return false;
            offset += count;
        }
        return !token.IsCancellationRequested;
    }

    internal static long ValidUntil(long now, int intervalSeconds, int backendCount) =>
        now + intervalSeconds * 1000L + backendCount * 500L + 1000L;
}
