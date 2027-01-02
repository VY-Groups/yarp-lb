using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

/// <summary>Reviewed native monitor profile snapshots. Profiles never supply
/// runtime settings implicitly: linked listeners must carry the exact approved
/// inline settings. Unlinking retains those settings as an independent copy.</summary>
internal static class L4MonitorProfileRegistry
{
    internal const string Catalog = "MonitorProfiles";
    internal const string Link = "MonitorProfile";
    private static readonly HashSet<string> Settings = new(StringComparer.OrdinalIgnoreCase)
    {
        "ProbeIntervalSeconds", "TcpApplicationProbe", "UdpProbeIntervalSeconds",
        "UdpProbePayload", "UdpProbeExpectedResponse", "UdpDnsProbe"
    };

    private static bool Id(string? value) =>
        value is not null && Regex.IsMatch(value, @"\A[A-Za-z0-9_-]{1,80}\z");

    private static bool Object(JsonElement value, out Dictionary<string,JsonElement> properties)
    {
        properties = new(StringComparer.Ordinal);
        if (value.ValueKind != JsonValueKind.Object) return false;
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var row in value.EnumerateObject())
            if (!names.Add(row.Name) || !properties.TryAdd(row.Name,row.Value)) return false;
        return true;
    }

    private static bool Text(JsonElement value, out string text)
    {
        text = "";
        if (value.ValueKind != JsonValueKind.String || value.GetString() is not { } literal) return false;
        text = literal;
        return true;
    }

    private static bool Interval(JsonElement value) =>
        value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out var number) && number is >= 1 and <= 60;

    private static bool ProbeText(JsonElement value) =>
        Text(value,out var text) && !string.IsNullOrWhiteSpace(text) && Encoding.UTF8.GetByteCount(text) is >= 1 and <= 512;

    private static bool Profile(JsonElement value, out string protocol, out Dictionary<string,JsonElement> settings)
    {
        protocol = ""; settings = new(StringComparer.Ordinal);
        if (!Object(value,out var row) || row.Count != 2 ||
            !row.TryGetValue("Protocol",out var proto) || !Text(proto,out protocol) ||
            !row.TryGetValue("Settings",out var snapshot) || !Object(snapshot,out settings)) return false;
        if (protocol == "TCP")
            return settings.Count == 2 && settings.TryGetValue("ProbeIntervalSeconds",out var tcpInterval) && Interval(tcpInterval) &&
                settings.TryGetValue("TcpApplicationProbe",out var tcp) && L4TcpApplicationMonitor.TryCreate(tcp,out _);
        if (protocol != "UDP" || !settings.TryGetValue("UdpProbeIntervalSeconds",out var udpInterval) || !Interval(udpInterval)) return false;
        if (settings.Count == 2 && settings.TryGetValue("UdpDnsProbe",out var dns))
            return Object(dns,out var fields) && fields.Count == 2 && fields.ContainsKey("Name") && fields.ContainsKey("ExpectedAddress") &&
                L4DnsMonitor.TryCreate(JsonNode.Parse(dns.GetRawText()),out _);
        return settings.Count == 3 && settings.TryGetValue("UdpProbePayload",out var request) && ProbeText(request) &&
            settings.TryGetValue("UdpProbeExpectedResponse",out var response) && ProbeText(response);
    }

    internal static bool Validate(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object) return false;
        // Preserve legacy configs that do not use the opt-in profile lifecycle.
        // Never accept a case alias or duplicate profile field as legacy.
        var catalogs = root.EnumerateObject().Where(p=>p.Name.Equals(Catalog,StringComparison.OrdinalIgnoreCase)).ToArray();
        var sections = root.EnumerateObject().Where(p=>p.Name.Equals("Tcp",StringComparison.OrdinalIgnoreCase) ||
            p.Name.Equals("Udp",StringComparison.OrdinalIgnoreCase)).ToArray();
        var linked = sections.Any(s=>s.Value.ValueKind == JsonValueKind.Array && s.Value.EnumerateArray().Any(l=>
            l.ValueKind == JsonValueKind.Object && l.EnumerateObject().Any(p=>p.Name.Equals(Link,StringComparison.OrdinalIgnoreCase))));
        if (catalogs.Length == 0) return !linked;
        if (catalogs.Length != 1 || catalogs[0].Name != Catalog || !Object(root,out _) ||
            !Object(catalogs[0].Value,out var profiles) || profiles.Count > 100 ||
            sections.Length != 2 || sections.Any(s=>s.Name is not ("Tcp" or "Udp") || s.Value.ValueKind != JsonValueKind.Array)) return false;
        var validated = new Dictionary<string,(string Protocol,Dictionary<string,JsonElement> Settings)>(StringComparer.Ordinal);
        foreach (var (id,value) in profiles)
        {
            if (!Id(id) || !Profile(value,out var protocol,out var settings)) return false;
            validated.Add(id,(protocol,settings));
        }
        foreach (var section in sections)
        foreach (var listener in section.Value.EnumerateArray())
        {
            if (!Object(listener,out var fields)) return false;
            var links = fields.Where(p=>p.Key.Equals(Link,StringComparison.OrdinalIgnoreCase)).ToArray();
            if (links.Length == 0) continue;
            if (links.Length != 1 || links[0].Key != Link || !Text(links[0].Value,out var id) || !Id(id) ||
                !validated.TryGetValue(id,out var profile) || profile.Protocol != section.Name.ToUpperInvariant()) return false;
            var snapshot = fields.Where(p=>Settings.Contains(p.Key)).ToArray();
            if (snapshot.Length != profile.Settings.Count || snapshot.Any(p=>
                !profile.Settings.TryGetValue(p.Key,out var expected) || !JsonElement.DeepEquals(p.Value,expected))) return false;
        }
        return true;
    }
}
