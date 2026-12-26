using System.Globalization;
using System.Text.Json.Nodes;

/// <summary>Pure reviewed and signed-agent validation for secure affinity.</summary>
public static class SecureAffinityDraft
{
    public const string Marker = "ADC.Persistence.Profile";
    public const string SharedRequired = "ADC.Persistence.SharedRequired";
    public static bool ValidShared(string? value, string? mode, string? policy, bool enabled, string? failure) =>
        value == "true" && mode == SourceIp && policy == KeyPolicy && enabled && failure == "Return503Error";
    public const string SecureCookie = "SecureCookie";
    public static string KeyName(string id) => "__Host-GatewayCore-" + id;
    public const string SecureHeader = "SecureHeader", SourceIp = "SourceIp", HeaderKey = "HeaderKey", QueryKey = "QueryKey";
    public const string HeaderPolicy = "GatewayCoreExpiringHeader", KeyPolicy = "GatewayCoreKeyHash";
    public const string LifetimeKey = "ADC.Persistence.LifetimeMinutes";
    public const string HeaderPrefix = "X-GatewayCore-Affinity-", RoutingHeader = "X-GatewayCore-Route-Key";
    public const string RoutingQuery = "gc_route_key", PeerKey = "GatewayCorePeerIp";

    // Consume only the routing key. Preserve the original encoding and order
    // of all other query components when forwarding to the selected origin.
    public static string? StripRoutingQuery(string? query)
    {
        if (string.IsNullOrEmpty(query) || query[0] != '?') return query;
        var parts = query[1..].Split('&');
        var retained = new List<string>(parts.Length);
        var removed = false;
        foreach (var part in parts)
        {
            var equals = part.IndexOf('=');
            var rawName = equals < 0 ? part : part[..equals];
            var name = System.Net.WebUtility.UrlDecode(rawName);
            if (string.Equals(name, RoutingQuery, StringComparison.OrdinalIgnoreCase))
                removed = true;
            else
                retained.Add(part);
        }
        if (!removed) return query;
        var remainder = string.Join("&", retained);
        return remainder.Length == 0 ? null : "?" + remainder;
    }
    public static bool Advanced(string? mode) => mode is SecureHeader or SourceIp or HeaderKey or QueryKey;
    public static bool AdvancedPolicy(string? policy) => policy is HeaderPolicy or KeyPolicy;
    public static bool ReservedHeader(string? name) =>
        name?.StartsWith(HeaderPrefix,StringComparison.OrdinalIgnoreCase)==true ||
        string.Equals(name,RoutingHeader,StringComparison.OrdinalIgnoreCase);
    public static string? AdvancedKey(string id,string? mode) => mode switch
    {
        SecureHeader => HeaderPrefix+id, SourceIp => PeerKey, HeaderKey => RoutingHeader, QueryKey => RoutingQuery, _ => null
    };
    public static bool TryLifetime(string? raw,out int minutes) =>
        int.TryParse(raw,NumberStyles.None,CultureInfo.InvariantCulture,out minutes) &&
        minutes is >= 1 and <= 1440 && raw == minutes.ToString(CultureInfo.InvariantCulture);
    public static bool ValidRoutingKey(string? key) => key is { Length: >= 1 and <= 128 } &&
        key.All(c=>char.IsAsciiLetterOrDigit(c)||c is '-' or '_' or '.' or '~');
    public static bool ValidAdvanced(string id,string? mode,string? policy,bool enabled,
        string? key,string? failure,bool cookiePresent,string? lifetime)
    {
        if(!Advanced(mode)||!enabled||cookiePresent||id.Length is < 1 or > 80 ||
            !id.All(c=>char.IsAsciiLetterOrDigit(c)||c is '-' or '_') ||
            key!=AdvancedKey(id,mode)||failure is not ("Redistribute" or "Return503Error"))return false;
        return mode==SecureHeader ? policy==HeaderPolicy&&TryLifetime(lifetime,out _) :
            policy==KeyPolicy&&lifetime is null;
    }

    public static string? Validate(JsonObject clusters)
    {
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (id, node) in clusters)
        {
            if (node is not JsonObject cluster) continue;
            var affinity = cluster["SessionAffinity"] as JsonObject;
            var key = affinity?["AffinityKeyName"]?.ToString();
            var enabled = affinity?["Enabled"]?.ToString()?.Equals("true", StringComparison.OrdinalIgnoreCase) == true;
            var mode=cluster["Metadata"]?[Marker]?.ToString();
            var selectedPolicy=affinity?["Policy"]?.ToString();
            var lifetime=cluster["Metadata"]?[LifetimeKey]?.ToString();
            if(cluster["Metadata"] is JsonObject metadata && metadata.TryGetPropertyValue(SharedRequired,out var shared) &&
                (shared is not JsonValue v || !v.TryGetValue<string>(out var rawShared) ||
                 !ValidShared(rawShared,mode,selectedPolicy,enabled,affinity?["FailurePolicy"]?.ToString())))
                return "Shared persistence requires the reviewed SourceIp profile and Return503Error.";
            if(Advanced(mode)||AdvancedPolicy(selectedPolicy)||ReservedHeader(key)||lifetime is not null)
            {
                if(!ValidAdvanced(id,mode,selectedPolicy,enabled,key,affinity?["FailurePolicy"]?.ToString(),
                    affinity?.ContainsKey("Cookie")==true,lifetime))
                    return "Invalid advanced persistence profile.";
                continue;
            }
            // Enforce the reserved namespace, even if a hand-edited draft omits the marker.
            var marked = mode == SecureCookie;
            if (!marked && affinity?["Policy"]?.ToString() != "GatewayCoreExpiringCookie" &&
                !(key?.StartsWith("__Host-GatewayCore-", StringComparison.Ordinal) ?? false)) continue;
            var cookie = affinity?["Cookie"] as JsonObject;
            if (!marked || !enabled || key != KeyName(id) || !names.Add(key) ||
                affinity?["Policy"]?.ToString() is not ("Cookie" or "GatewayCoreExpiringCookie") ||
                affinity?["FailurePolicy"]?.ToString() is not ("Redistribute" or "Return503Error") ||
                cookie is null || cookie.ContainsKey("Domain") ||
                cookie["Path"]?.ToString() != "/" ||
                cookie["HttpOnly"]?.ToString()?.Equals("true", StringComparison.OrdinalIgnoreCase) != true ||
                cookie["SecurePolicy"]?.ToString() != "Always" ||
                cookie["SameSite"]?.ToString() is not ("Lax" or "Strict") ||
                !TimeSpan.TryParseExact(cookie["MaxAge"]?.ToString(), "c", CultureInfo.InvariantCulture, out var age) ||
                !ValidAge(age))
                return "Invalid secure persistence profile: require encrypted host-only HTTPS cookie, bounded lifetime, unique cluster name and explicit failure policy.";
        }
        return null;
    }

    public static bool ValidAge(TimeSpan age) =>
        age >= TimeSpan.FromMinutes(1) && age <= TimeSpan.FromHours(24) &&
        age.Ticks % TimeSpan.TicksPerMinute == 0;

}
