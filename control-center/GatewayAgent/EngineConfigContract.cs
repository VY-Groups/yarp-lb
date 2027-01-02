using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

/// <summary>Strict allowlisted engine schemas and engine-ID-bound v2 signatures.
/// The agent uses this only after mandatory TLS client certificate authentication.</summary>
public static class EngineConfigContract
{
    public static bool ValidEngineId(string id) => id is "l4" or "gslb";

    // Called under the agent's revision lock. The transaction directory is
    // private host state, not a path accepted from a management request.
    public static bool IsRollbackFenced(string transactionDirectory) =>
        Path.Exists(Path.Combine(transactionDirectory, "rollback-fence"));

    public static void MarkRollback(string transactionDirectory)
    {
        var path = Path.Combine(transactionDirectory, "rollback-fence");
        if (File.Exists(path)) return;
        using var journal = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        journal.WriteByte(1);
        journal.Flush(flushToDisk: true);
    }

    private static JsonObject Envelope(string engineId, JsonObject payload)
    {
        if (!ValidEngineId(engineId)) throw new ArgumentException("Unknown engine");
        return new JsonObject { ["EngineId"] = engineId, ["Config"] = payload.DeepClone() };
    }

    public static FleetConfigSignature.SignedV2 Sign(string privateKey, string engineId,
        string transaction, string revision, JsonObject payload, long expiry, long sequence) =>
        FleetConfigSignature.SignV2(privateKey, transaction, revision,
            Envelope(engineId, payload), expiry, sequence);

    public static bool Verify(IReadOnlyDictionary<string,string> pinnedPublicKeys,
        string engineId, string transaction, string revision, JsonObject payload,
        FleetConfigSignature.SignedV2 signed, long now) =>
        ValidEngineId(engineId) && FleetConfigSignature.VerifyV2(pinnedPublicKeys,
            transaction, revision, Envelope(engineId, payload), signed, now);

    private static bool Str(JsonNode? n, out string value)
    {
        value = "";
        if (n is not JsonValue v || !v.TryGetValue<string>(out var literal) ||
            string.IsNullOrWhiteSpace(literal)) return false;
        value = literal;
        return true;
    }
    private static bool Num(JsonNode? n, int min, int max) =>
        n is JsonValue v && v.TryGetValue<int>(out var num) && num >= min && num <= max;
    private static bool Serial(JsonNode? n, out uint value)
    {
        value = 0;
        return n is JsonValue v && v.TryGetValue<uint>(out value) && value != 0;
    }
    private static bool Bool(JsonNode? n) =>
        n is JsonValue v && v.TryGetValue<bool>(out _);
    private static bool Ip(JsonNode? n, out IPAddress address, bool allowIpv6 = false)
    {
        address = IPAddress.None;
        if (!Str(n, out var literal) || !IPAddress.TryParse(literal, out var parsed) ||
            (parsed.AddressFamily != AddressFamily.InterNetwork &&
             !(allowIpv6 && parsed.AddressFamily == AddressFamily.InterNetworkV6 && !parsed.IsIPv4MappedToIPv6))) return false;
        address = parsed;
        return true;
    }

    // Keep signed staging consistent with the DNS process' published-address
    // safety contract: an address used in an A/AAAA backend or NS/glue record
    // is not equivalent to a valid listener/bind address. Private RFC1918/ULA
    // and isolated test loopback remain supported.
    private static bool PublishedUnicast(JsonNode? node, bool allowDocumentationTestRange)
    {
        if (!Ip(node, out var address, allowIpv6: true) ||
            address.IsIPv4MappedToIPv6 ||
            address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any) ||
            address.Equals(IPAddress.Broadcast) || address.IsIPv6Multicast)
            return false;
        if (IPAddress.IsLoopback(address) && !allowDocumentationTestRange)
            return false; // Publishing a loopback target is only safe in isolated lab mode.
        var bytes = address.GetAddressBytes();
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            var documentation = bytes[0] == 0x20 && bytes[1] == 0x01 &&
                bytes[2] == 0x0d && bytes[3] == 0xb8;
            return address.ScopeId == 0 && !address.IsIPv6LinkLocal &&
                   !address.IsIPv6SiteLocal && (allowDocumentationTestRange || !documentation);
        }
        var documentationIpv4 = bytes[0] == 192 && bytes[1] == 0 && bytes[2] == 2 ||
            bytes[0] == 198 && bytes[1] == 51 && bytes[2] == 100 ||
            bytes[0] == 203 && bytes[1] == 0 && bytes[2] == 113;
        return bytes[0] != 0 && bytes[0] < 224 &&
               !(bytes[0] == 169 && bytes[1] == 254) &&
               (allowDocumentationTestRange || !documentationIpv4);
    }

    // Same bounded peer-CIDR grammar as the authoritative DNS listener.
    private static bool ValidBlockedResolvers(JsonNode? node)
    {
        if (node is not JsonArray entries || entries.Count > 128) return false;
        var networks = new HashSet<IPNetwork>();
        foreach (var entry in entries)
        {
            if (!Str(entry, out var text) || text.Length is < 3 or > 64 ||
                !text.All(c => char.IsAsciiHexDigit(c) || c is '.' or ':' or '/') ||
                !IPNetwork.TryParse(text, out var network) || network.PrefixLength == 0 ||
                network.BaseAddress.IsIPv4MappedToIPv6 ||
                (network.BaseAddress.AddressFamily == AddressFamily.InterNetworkV6 && network.BaseAddress.ScopeId != 0) ||
                !networks.Add(network)) return false;
        }
        return true;
    }

    public static bool Validate(string engineId, JsonObject config, bool allowPublicBind)
    {
        if (!ValidEngineId(engineId) || config.ToJsonString().Length > 524288) return false;
        if (!Ip(config["ListenHost"], out var bind, allowIpv6: true) && engineId == "gslb") return false;
        if (config["AllowNonLoopbackListeners"] is not null &&
            !Bool(config["AllowNonLoopbackListeners"])) return false;
        var publicOptIn = config["AllowNonLoopbackListeners"] is JsonValue v &&
                          v.TryGetValue<bool>(out var opted) && opted;
        if (engineId == "gslb")
        {
            if (config["AllowDocumentationAddressesForTesting"] is not null &&
                !Bool(config["AllowDocumentationAddressesForTesting"])) return false;
            var allowDocumentationTestRange = config["AllowDocumentationAddressesForTesting"]
                is JsonValue docValue && docValue.TryGetValue<bool>(out var allowDoc) && allowDoc;
            if (allowDocumentationTestRange && (!IPAddress.IsLoopback(bind) || publicOptIn))
                return false; // Never stage fixture addresses for an externally bindable DNS node.
            var listenPortAllowed = Num(config["ListenPort"],1025,65535) ||
                Num(config["ListenPort"],53,53) && allowPublicBind && publicOptIn && !IPAddress.IsLoopback(bind);
            if (!listenPortAllowed ||
                !Num(config["ProbeIntervalSeconds"],1,60) ||
                (config.TryGetPropertyValue("MaxUdpQueriesPerSecond", out var aggregate) &&
                 !Num(aggregate,0,0) && !Num(aggregate,20,200000)) ||
                (config.TryGetPropertyValue("MaxTcpSessionsPerClient", out var tcpPeerLimit) && !Num(tcpPeerLimit,0,32)) ||
                (config.TryGetPropertyValue("BlockedResolverCidrs", out var blockedResolvers) &&
                 !ValidBlockedResolvers(blockedResolvers)) ||
                (config.TryGetPropertyValue("GroupIpv6UdpClientsByPrefix", out var groupIpv6) &&
                 !Bool(groupIpv6)) ||
                (config["MaxResponsesPerSecondPerClient"] is not null &&
                 !Num(config["MaxResponsesPerSecondPerClient"],20,20000)) ||
                (!IPAddress.IsLoopback(bind) && (!allowPublicBind || !publicOptIn)) ||
                config["Zones"] is not JsonArray zones || zones.Count is < 1 or > 64)
                return false;
            foreach (var item in zones)
            {
                if (item is not JsonObject zone || !Str(zone["Name"],out var name) ||
                    name.Length > 253 || !Num(zone["TtlSeconds"],5,300) ||
                    (zone["SoaSerial"] is not null && !Serial(zone["SoaSerial"],out _)) ||
                    zone["Sites"] is not JsonArray sites || sites.Count is < 1 or > 16)
                    return false;
                foreach (var s in sites)
                {
                    if (s is not JsonObject site || !PublishedUnicast(site["Address"], allowDocumentationTestRange) ||
                        !Num(site["Weight"],1,100)) return false;
                    var probeType = "Http";
                    if (site["HealthCheckType"] is not null &&
                        !Str(site["HealthCheckType"], out probeType)) return false;
                    if (probeType == "Tcp")
                    {
                        if (!Num(site["TcpPort"],1,65535) ||
                            (site["HealthUrl"] is not null &&
                             !(site["HealthUrl"] is JsonValue text && text.TryGetValue<string>(out var empty) &&
                               string.IsNullOrWhiteSpace(empty)))) return false;
                    }
                    else if (probeType != "Http" ||
                             (site["TcpPort"] is not null && !Num(site["TcpPort"],0,0)) ||
                             !Str(site["HealthUrl"],out var url) ||
                             !Uri.TryCreate(url,UriKind.Absolute,out var uri) ||
                             (uri.Scheme!="http" && uri.Scheme!="https") ||
                             !string.IsNullOrEmpty(uri.UserInfo)) return false;
                }
                if (zone["NameServers"] is not null)
                {
                    if (zone["NameServers"] is not JsonArray nameServers) return false;
                    foreach (var server in nameServers)
                        if (server is not JsonObject row || !Str(row["Host"], out _) ||
                            !PublishedUnicast(row["Address"], allowDocumentationTestRange)) return false;
                }
                if (zone["Delegations"] is not null)
                {
                    if (zone["Delegations"] is not JsonArray delegations) return false;
                    foreach (var cut in delegations)
                    {
                        if (cut is not JsonObject delegation || !Str(delegation["Name"], out _) ||
                            delegation["NameServers"] is not JsonArray childServers) return false;
                        foreach (var server in childServers)
                            if (server is not JsonObject row || !Str(row["Host"], out _) ||
                                !PublishedUnicast(row["Address"], allowDocumentationTestRange)) return false;
                    }
                }
            }
            return true;
        }
        if (!L4MonitorProfileRegistry.Validate(JsonSerializer.SerializeToElement(config))) return false;
        if (config["Tcp"] is not JsonArray tcp || config["Udp"] is not JsonArray udp ||
            tcp.Count+udp.Count is < 1 or > 20) return false;
        var used = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var section in new[] {tcp,udp})
        foreach (var item in section)
        {
            if (item is not JsonObject listener ||
                !Str(listener["Name"],out var name) ||
                !Regex.IsMatch(name, "^[A-Za-z0-9_-]{1,64}$") ||
                !used.Add(name) || !Ip(listener["ListenHost"],out var address) ||
                !Num(listener["ListenPort"],1025,65535) ||
                (!IPAddress.IsLoopback(address) && (!allowPublicBind || !publicOptIn)) ||
                (listener.TryGetPropertyValue("BalancingPolicy", out var balancing) &&
                 (!Str(balancing, out var policy) || policy is not ("RoundRobin" or "WeightedRoundRobin" or "WeightedRandom" or "SourceIpHash" or "WeightedLeastConnections" or "PrimaryBackup" or "FastestResponse" or "Adaptive") ||
                  (ReferenceEquals(section, udp) && policy == "WeightedLeastConnections"))) ||
                (listener.TryGetPropertyValue("TcpMaxConnections", out var tcpLimit) &&
                 !Num(tcpLimit,1,4096)) ||
                (listener.TryGetPropertyValue("UdpMaxSessions", out var udpLimit) &&
                 !Num(udpLimit,1,4096)) ||
                (listener["TcpIdleTimeoutSeconds"] is not null &&
                 !Num(listener["TcpIdleTimeoutSeconds"],1,3600)) ||
                (listener.TryGetPropertyValue("UdpIdleTimeoutSeconds", out var udpIdle) &&
                 !Num(udpIdle,1,3600)) ||
                (listener["ProbeIntervalSeconds"] is not null &&
                 !Num(listener["ProbeIntervalSeconds"],1,60)) ||
                (listener["SendProxyProtocolV1"] is not null &&
                 !Bool(listener["SendProxyProtocolV1"])) ||
                listener["Backends"] is not JsonArray backends || backends.Count is < 1 or > 16)
                return false;
            var hashEndpoints = new HashSet<IPEndPoint>();
            Str(listener["BalancingPolicy"], out var selectedPolicy);
            var sharedRequired = false;
            if (listener.TryGetPropertyValue("RequireSharedPersistence",out var sharedValue) &&
                (sharedValue is not JsonValue sharedFlag || !sharedFlag.TryGetValue<bool>(out sharedRequired)))
                return false;
            if (sharedRequired && selectedPolicy != "SourceIpHash") return false;
            var primaryBackup = selectedPolicy == "PrimaryBackup";
            var latencyPolicy = selectedPolicy is "FastestResponse" or "Adaptive";
            var distinctEndpoints = selectedPolicy is "SourceIpHash" or "PrimaryBackup" or "FastestResponse" or "Adaptive" ||
                backends.Any(b=>b is JsonObject backendRow && Num(backendRow["MaxActiveFlows"],1,4096));
            if (listener.TryGetPropertyValue("SlowStartSeconds", out var slowStart) &&
                !Num(slowStart,0,latencyPolicy ? 600 : 0)) return false;
            // Typed L4 settings are case-insensitive; never allow aliases of
            // the new protocol field to escape the signed validation path.
            if (listener.Any(p => p.Key != "UdpDnsProbe" && p.Key.Equals("UdpDnsProbe", StringComparison.OrdinalIgnoreCase)))
                return false;
            if (listener.Any(p => p.Key != L4TcpApplicationMonitor.Key &&
                    p.Key.Equals(L4TcpApplicationMonitor.Key, StringComparison.OrdinalIgnoreCase))) return false;
            if (listener.TryGetPropertyValue(L4TcpApplicationMonitor.Key, out var tcpProbe) &&
                (!ReferenceEquals(section, tcp) ||
                 listener.Any(p => p.Key != "ProbeIntervalSeconds" &&
                     p.Key.Equals("ProbeIntervalSeconds", StringComparison.OrdinalIgnoreCase)) ||
                 (listener.TryGetPropertyValue("ProbeIntervalSeconds", out var appInterval) && !Num(appInterval,1,60)) ||
                 listener.Any(p => p.Key.Equals("SendProxyProtocolV1", StringComparison.OrdinalIgnoreCase) &&
                     (p.Key != "SendProxyProtocolV1" || p.Value is not JsonValue flag || !flag.TryGetValue<bool>(out var proxy) || proxy)) ||
                 listener.Any(p => p.Key.Equals("UdpProbePayload", StringComparison.OrdinalIgnoreCase) ||
                     p.Key.Equals("UdpProbeExpectedResponse", StringComparison.OrdinalIgnoreCase)) ||
                 !L4TcpApplicationMonitor.TryCreate(JsonSerializer.SerializeToElement(tcpProbe), out _))) return false;
            var hasDns = listener.TryGetPropertyValue("UdpDnsProbe", out var dnsProbe);
            if (hasDns && (!ReferenceEquals(section, udp) ||
                listener.Any(p => p.Key.Equals("UdpProbePayload", StringComparison.OrdinalIgnoreCase) ||
                    p.Key.Equals("UdpProbeExpectedResponse", StringComparison.OrdinalIgnoreCase)) ||
                !L4DnsMonitor.TryCreate(dnsProbe, out _))) return false;
            if (ReferenceEquals(section, udp))
            {
                var hasRequest = listener.TryGetPropertyValue("UdpProbePayload", out var requestNode);
                var hasResponse = listener.TryGetPropertyValue("UdpProbeExpectedResponse", out var responseNode);
                if (hasRequest != hasResponse ||
                    (hasRequest && (!Str(requestNode, out var request) || !Str(responseNode, out var response) ||
                        System.Text.Encoding.UTF8.GetByteCount(request) > 512 ||
                        System.Text.Encoding.UTF8.GetByteCount(response) > 512)) ||
                    (listener.TryGetPropertyValue("UdpProbeIntervalSeconds", out var interval) &&
                        (!hasRequest && !hasDns || !Num(interval,1,60))) ||
                    ((primaryBackup || latencyPolicy || sharedRequired) && !hasRequest && !hasDns)) return false;
            }
            foreach(var b in backends)
            {
                if (b is not JsonObject backend || !Ip(backend["Host"],out var backendIp) ||
                    !Num(backend["Port"],1,65535) ||
                    (backend.TryGetPropertyValue("Weight", out var weight) && !Num(weight,1,100)) ||
                    (backend.TryGetPropertyValue("MaxActiveFlows",out var maxFlows) && !Num(maxFlows,0,4096)) ||
                    (backend["DrainNewConnections"] is not null &&
                     !Bool(backend["DrainNewConnections"]))) return false;
                if (backend.TryGetPropertyValue("Priority", out var priority) &&
                    !Num(priority,0,primaryBackup ? 15 : 0)) return false;
                if (distinctEndpoints && !hashEndpoints.Add(new IPEndPoint(backendIp, backend["Port"]!.GetValue<int>())))
                    return false;
            }
        }
        return true;
    }

    /// <summary>
    /// Requires an RFC 1982 serial advance when a signed GSLB update changes an
    /// existing authoritative zone. A serial-only update is allowed, but it
    /// cannot move backwards or repeat after changing zone data.
    /// </summary>
    public static bool ValidSoaSerialTransition(JsonObject current, JsonObject candidate)
    {
        if (!TryZones(current, out var oldZones) || !TryZones(candidate, out var newZones))
            return false;
        foreach (var (name, oldZone) in oldZones)
        {
            if (!newZones.TryGetValue(name, out var newZone)) continue;
            if (!HasAuthority(oldZone) && !HasAuthority(newZone)) continue;

            var oldSerial = ReadSerial(oldZone);
            var newSerial = ReadSerial(newZone);
            if (oldSerial is null || newSerial is null) return false;

            var oldData = (JsonObject)oldZone.DeepClone();
            var newData = (JsonObject)newZone.DeepClone();
            oldData.Remove("SoaSerial");
            newData.Remove("SoaSerial");
            var dataChanged = !JsonNode.DeepEquals(oldData, newData);

            if (newSerial.Value != oldSerial.Value && !IsSerialNewer(newSerial.Value, oldSerial.Value))
                return false;
            if (dataChanged && !IsSerialNewer(newSerial.Value, oldSerial.Value))
                return false;
        }
        return true;
    }

    private static bool TryZones(JsonObject config, out Dictionary<string,JsonObject> zones)
    {
        zones = new Dictionary<string,JsonObject>(StringComparer.OrdinalIgnoreCase);
        if (config["Zones"] is not JsonArray rows) return false;
        foreach (var row in rows)
        {
            if (row is not JsonObject zone || !Str(zone["Name"], out var name)) return false;
            var key = name.TrimEnd('.');
            if (key.Length == 0 || !zones.TryAdd(key, zone)) return false;
        }
        return true;
    }

    private static uint? ReadSerial(JsonObject zone)
    {
        if (zone["SoaSerial"] is null) return 1;
        return Serial(zone["SoaSerial"], out var serial) ? serial : null;
    }

    private static bool HasAuthority(JsonObject zone) =>
        zone["NameServers"] is JsonArray { Count: > 0 } ||
        zone["Delegations"] is JsonArray { Count: > 0 };

    private static bool IsSerialNewer(uint candidate, uint current)
    {
        var difference = unchecked(candidate - current);
        return difference is > 0 and < 0x80000000;
    }
}
