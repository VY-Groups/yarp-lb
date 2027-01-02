using System.Net.Sockets;
using System.Text.Json.Nodes;

public sealed record CompoundProbeSettings(string Mode, string? SecondaryPath)
{
    public const string ModeKey = "ADC.Diagnostics.CompoundMode";
    public const string SecondaryPathKey = "ADC.Diagnostics.SecondaryPath";

    public static bool TryRead(JsonObject cluster, out CompoundProbeSettings? settings)
    {
        settings = null;
        if (cluster["Metadata"] is not JsonObject metadata) return true;
        if (!metadata.ContainsKey(ModeKey)) return !metadata.ContainsKey(SecondaryPathKey);
        if (metadata[ModeKey] is not JsonValue modeValue ||
            !modeValue.TryGetValue<string>(out var mode) || mode is not ("AND" or "OR"))
            return false;
        var active = (cluster["HealthCheck"] as JsonObject)?["Active"] as JsonObject;
        if (active?["Path"] is not JsonValue primary || !primary.TryGetValue<string>(out var primaryPath) ||
            !ValidPath(primaryPath)) return false;
        string? secondary = null;
        if (metadata.ContainsKey(SecondaryPathKey))
        {
            if (metadata[SecondaryPathKey] is not JsonValue value ||
                !value.TryGetValue<string>(out secondary) || !ValidPath(secondary) ||
                string.Equals(primaryPath, secondary, StringComparison.Ordinal)) return false;
        }
        settings = new(mode, secondary);
        return true;
    }

    public static bool ValidPath(string? path) =>
        !string.IsNullOrEmpty(path) && path.Length <= 300 && path.StartsWith('/') &&
        !path.StartsWith("//", StringComparison.Ordinal) && !path.Contains('\\') &&
        !path.Contains('#') && !path.Any(char.IsControl);

    // Preserve the existing destination base-path behavior for ordinary HTTP
    // diagnostics, while preventing an absolute URI from replacing its origin.
    public static bool TryDiagnosticTarget(Uri origin, string? path, out Uri? target)
    {
        target = null;
        if (!origin.IsAbsoluteUri || origin.Scheme is not ("http" or "https") ||
            origin.UserInfo.Length != 0 || !ValidPath(path)) return false;
        if (!Uri.TryCreate(origin, path!.TrimStart('/'), out var candidate) ||
            candidate.Scheme != origin.Scheme || candidate.Port != origin.Port ||
            !string.Equals(candidate.IdnHost, origin.IdnHost, StringComparison.OrdinalIgnoreCase) ||
            candidate.UserInfo.Length != 0) return false;
        target = candidate;
        return true;
    }

    public static bool TryTarget(Uri origin, string? path, out Uri? target)
    {
        target = null;
        if (!origin.IsAbsoluteUri || origin.Scheme is not ("http" or "https") ||
            origin.UserInfo.Length != 0 || !ValidPath(path)) return false;
        if (!Uri.TryCreate(origin, path, out var candidate) || candidate.Scheme != origin.Scheme ||
            !string.Equals(candidate.IdnHost, origin.IdnHost, StringComparison.OrdinalIgnoreCase) ||
            candidate.Port != origin.Port || candidate.UserInfo.Length != 0) return false;
        target = candidate;
        return true;
    }
}

public sealed record CompoundProbeObservation(string Check, bool Passed, int? HttpStatus);
public sealed record CompoundProbeResult(bool Passed, IReadOnlyList<CompoundProbeObservation> Checks);

public static class CompoundDiagnostics
{
    public static async Task<CompoundProbeResult> EvaluateAsync(HttpClient client, Uri origin, string primaryPath,
        CompoundProbeSettings settings, CancellationToken cancellationToken)
    {
        if (settings.Mode is not ("AND" or "OR") ||
            !CompoundProbeSettings.TryTarget(origin, primaryPath, out var primary) ||
            (settings.SecondaryPath is not null &&
             !CompoundProbeSettings.TryTarget(origin, settings.SecondaryPath, out _)))
            throw new ArgumentException("Invalid compound diagnostic configuration");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(3));
        var tasks = new List<Task<CompoundProbeObservation>>(3)
        {
            TcpAsync(origin, deadline.Token),
            HttpAsync(client, primary!, "http-primary", deadline.Token)
        };
        if (settings.SecondaryPath is not null)
        {
            CompoundProbeSettings.TryTarget(origin, settings.SecondaryPath, out var secondary);
            tasks.Add(HttpAsync(client, secondary!, "http-secondary", deadline.Token));
        }
        var results = await Task.WhenAll(tasks);
        cancellationToken.ThrowIfCancellationRequested();
        // TCP connectivity is mandatory. AND/OR combines only HTTP readiness
        // outcomes, matching the active compound health contract.
        var httpReady = settings.Mode == "AND"
            ? results.Skip(1).All(r => r.Passed)
            : results.Skip(1).Any(r => r.Passed);
        return new(results[0].Passed && httpReady, results);
    }

    private static async Task<CompoundProbeObservation> TcpAsync(Uri origin, CancellationToken token)
    {
        try
        {
            using var socket = new TcpClient();
            await socket.ConnectAsync(origin.IdnHost, origin.Port, token);
            return new("tcp-connect", true, null);
        }
        catch (Exception e) when (e is SocketException or OperationCanceledException or ArgumentException)
        { return new("tcp-connect", false, null); }
    }

    private static async Task<CompoundProbeObservation> HttpAsync(HttpClient client, Uri uri, string name, CancellationToken token)
    {
        try
        {
            using var response = await client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, token);
            return new(name, response.IsSuccessStatusCode, (int)response.StatusCode);
        }
        catch (Exception e) when (e is HttpRequestException or OperationCanceledException)
        { return new(name, false, null); }
    }
}

/// <summary>Pure JSON active-health contract shared by controller and signed agent.</summary>
// Opt-in connection establishment budget, distinct from forwarding activity
// timeout. No default change for existing clusters.
public static class BackendConnectBudget
{
    public const string Key="ADC.Transport.ConnectTimeoutMs";
    public static bool TryParse(string? raw,out TimeSpan timeout)
    {
        timeout=Timeout.InfiniteTimeSpan;
        if(!int.TryParse(raw,System.Globalization.NumberStyles.None,System.Globalization.CultureInfo.InvariantCulture,out var ms) ||
            ms is <100 or >30000)return false;
        timeout=TimeSpan.FromMilliseconds(ms);
        return true;
    }
    public static bool Validate(JsonObject metadata)=>
        !metadata.ContainsKey(Key) || metadata[Key] is JsonValue v &&
        v.TryGetValue<string>(out var raw) && TryParse(raw,out _);
}

/// <summary>Opt-in status and raw response-body prefix criteria. The
/// same bounded, canonical metadata is enforced by the signed contract and runtime.</summary>
public sealed record HttpResponseMatch(int? Status, byte[] Prefix)
{
    public const string StatusKey = "ADC.Health.ExpectedStatus";
    public const string PrefixKey = "ADC.Health.ExpectedBodyPrefixBase64";
    internal static readonly HttpRequestOptionsKey<HttpResponseMatch> ProbeKey = new("GatewayCore.HttpResponseMatch");
    public static bool IsKey(string key) =>
        string.Equals(key, StatusKey, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(key, PrefixKey, StringComparison.OrdinalIgnoreCase);

    public static bool HasCriteria(IReadOnlyDictionary<string,string>? metadata) =>
        metadata?.Keys.Any(IsKey) == true;

    public static bool TryRead(IReadOnlyDictionary<string,string>? metadata, out HttpResponseMatch? match)
    {
        match = null;
        if (metadata is null) return true;
        int? status = null;
        byte[] prefix = [];
        foreach (var (key, value) in metadata)
        {
            if (!IsKey(key)) continue;
            if (key == StatusKey)
            {
                if (value is null || value.Length != 3 ||
                    !int.TryParse(value, System.Globalization.NumberStyles.None,
                        System.Globalization.CultureInfo.InvariantCulture, out var code) ||
                    code is < 200 or > 299) return false;
                status = code;
            }
            else if (key == PrefixKey)
            {
                if (string.IsNullOrEmpty(value) || value.Length > 684) return false;
                var bytes = new byte[512];
                if (!Convert.TryFromBase64String(value, bytes, out var count) || count == 0 ||
                    Convert.ToBase64String(bytes, 0, count) != value) return false;
                prefix = bytes[..count];
            }
            else return false; // do not allow case aliases through the configuration binder
        }
        if (status.HasValue || prefix.Length > 0) match = new(status, prefix);
        return true;
    }

    public static bool ValidateDraft(JsonObject cluster, JsonObject metadata)
    {
        var fields = new Dictionary<string,string>(StringComparer.Ordinal);
        foreach (var (key, node) in metadata)
        {
            if (!IsKey(key)) continue;
            if (node is not JsonValue v || !v.TryGetValue<string>(out var value) || value is null)
                return false;
            fields.Add(key, value);
        }
        if (!TryRead(fields, out var match)) return false;
        if (match is null) return true;
        var active = (cluster["HealthCheck"] as JsonObject)?["Active"] as JsonObject;
        return active?["Enabled"] is JsonValue enabled && enabled.TryGetValue<bool>(out var on) && on &&
            active["Path"] is JsonValue path && path.TryGetValue<string>(out var text) &&
            CompoundProbeSettings.ValidPath(text) &&
            cluster["HealthCheck"]?["AvailableDestinationsPolicy"]?.ToString() == "HealthyAndUnknown" &&
            cluster["HttpClient"]?["WebProxy"] is null &&
            cluster["Destinations"] is JsonObject destinations &&
            destinations.All(x => x.Value is JsonObject d && d["Health"] is null);
    }

    public async Task<bool> MatchesAsync(HttpResponseMessage response, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (!response.IsSuccessStatusCode || (Status.HasValue && (int)response.StatusCode != Status)) return false;
        if (Prefix.Length == 0) return true;
        // No decompression, regex, text decoding or complete-body buffering.
        if (response.Content.Headers.ContentEncoding.Any(x =>
            !string.Equals(x, "identity", StringComparison.OrdinalIgnoreCase))) return false;
        if (response.Content.Headers.ContentLength is long length && length < Prefix.Length) return false;
        using var stream = await response.Content.ReadAsStreamAsync(token);
        var actual = new byte[Prefix.Length];
        var offset = 0;
        while (offset < actual.Length)
        {
            var count = await stream.ReadAsync(actual.AsMemory(offset), token);
            if (count == 0) return false;
            if (!actual.AsSpan(offset, count).SequenceEqual(Prefix.AsSpan(offset, count))) return false;
            offset += count;
        }
        token.ThrowIfCancellationRequested();
        return true;
    }
}

public static class CompoundActiveDraft
{
    private const string ModeKey = "ADC.Health.CompoundMode";
    private const string PathKey = "ADC.Health.SecondaryPath";
    public static bool Validate(JsonObject cluster)
    {
        if (cluster["Metadata"] is not JsonObject metadata) return true;
        if (!BackendConnectBudget.Validate(metadata) || !HttpResponseMatch.ValidateDraft(cluster, metadata)) return false;
        if (!metadata.ContainsKey(ModeKey)) return !metadata.ContainsKey(PathKey);
        if (metadata[ModeKey] is not JsonValue mode || !mode.TryGetValue<string>(out var modeText) ||
            metadata[PathKey] is not JsonValue path || !path.TryGetValue<string>(out var pathText) ||
            modeText is null || pathText is null ||
            modeText is not ("AND" or "OR") || !CompoundProbeSettings.ValidPath(pathText)) return false;
        var active = (cluster["HealthCheck"] as JsonObject)?["Active"] as JsonObject;
        if (active?["Enabled"] is not JsonValue enabled || !enabled.TryGetValue<bool>(out var on) || !on ||
            active["Path"] is not JsonValue primary || !primary.TryGetValue<string>(out var primaryPath) ||
            !CompoundProbeSettings.ValidPath(primaryPath) || primaryPath == pathText ||
            cluster["HttpClient"]?["WebProxy"] is not null ||
            cluster["HealthCheck"]?["AvailableDestinationsPolicy"]?.ToString() != "HealthyAndUnknown")
            return false;
        return cluster["Destinations"] is JsonObject destinations &&
            destinations.All(x => x.Value is JsonObject d && d["Health"] is null);
    }
}
