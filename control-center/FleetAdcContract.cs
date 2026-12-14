using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

/// <summary>Shared, deterministic controller/agent contract for the complete
/// reviewed ADC object snapshot. Omitted legacy catalogs cannot erase objects.
/// No unsigned node-local expansion or merge of reviewed values.</summary>
public static class FleetAdcContract
{
    private static readonly (string Payload, string Storage)[] Sections =
    [
        ("disabled", "AdminDisabledDestinations"),
        (MonitorProfileRegistry.PayloadKey, MonitorProfileRegistry.StorageKey),
        (RealServerCatalog.PayloadKey, RealServerCatalog.StorageKey),
        (ServiceGroupCatalog.PayloadKey, ServiceGroupCatalog.StorageKey),
        (CrossEnginePayloadKey, CrossEngineStorageKey)
    ];

    public const string CrossEnginePayloadKey = "crossEngineBindings";
    public const string CrossEngineStorageKey = "AdminCrossEngineBindings";

    // Bind a named HTTP service-group to one or more independently
    // materialized TCP/UDP listener pools. No runtime rewrite or unsigned
    // expansion. Existing engine validators continue to enforce their own
    // protocol, monitor, address, and security constraints.
    private static string? ReadText(JsonNode? node) =>
        node is JsonValue value && value.TryGetValue<string>(out var result) ? result : null;

    private static string? ValidateCrossEngineLinks(JsonObject proxy)
    {
        if (!proxy.TryGetPropertyValue(CrossEngineStorageKey,out var raw)) return null;
        if (raw is not JsonObject bindings || bindings.Count > 20)
            return "Invalid cross-engine binding catalog.";
        var clusters=proxy["Clusters"] as JsonObject;
        var groups=proxy[ServiceGroupCatalog.StorageKey] as JsonObject;
        var ids=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (id,node) in bindings)
        {
            if (!Regex.IsMatch(id,@"\A[A-Za-z0-9_-]{1,64}\z") || !ids.Add(id) ||
                node is not JsonObject binding || binding.Count != 3 ||
                ReadText(binding["Cluster"]) is not string clusterId ||
                ReadText(binding["ServiceGroup"]) is not string groupId ||
                ReadText(binding["Protocol"]) is not ("TCP" or "UDP") ||
                clusters?[clusterId] is not JsonObject cluster ||
                cluster["Metadata"] is not JsonObject metadata ||
                ReadText(metadata[ServiceGroupCatalog.LinkKey]) != groupId ||
                groups?[groupId] is not JsonObject group ||
                ReadText(group["Policy"]) is not ("RoundRobin" or "WeightedRoundRobin") ||
                group["Members"] is not JsonObject members || members.Count is < 1 or > 16 ||
                members.Any(m=>m.Value is not JsonObject member || ReadText(member["TrafficRole"])!="primary"))
                return "Invalid or dangling cross-engine service-group binding.";
            // A disabled HTTP destination cannot silently remain enabled in
            // its transport pool. Refuse until both protocol states are
            // explicitly unbound or synchronized in the reviewed snapshot.
            if (proxy["AdminDisabledDestinations"] is JsonObject disabled &&
                disabled.Any(x=>x.Key.StartsWith(clusterId+"::",StringComparison.Ordinal)))
                return "Cross-engine binding requires active HTTP members.";
        }
        return null;
    }

    public static string? ValidateCrossEngine(JsonObject proxy,JsonObject l4)
    {
        try
        {
            if (ValidateCrossEngineLinks(proxy) is { } error) return error;
            if (proxy[CrossEngineStorageKey] is not JsonObject bindings || bindings.Count==0) return null;
            var groups=proxy[ServiceGroupCatalog.StorageKey]!.AsObject();
            var servers=proxy[RealServerCatalog.StorageKey]!.AsObject();
            foreach (var (listenerId,node) in bindings)
            {
                var binding=node!.AsObject();
                var group=groups[ReadText(binding["ServiceGroup"])!]!.AsObject();
                var protocol=ReadText(binding["Protocol"]);
                if (l4[protocol=="TCP"?"Tcp":"Udp"] is not JsonArray listeners)
                    return "Cross-engine binding requires a transport listener.";
                var matching=listeners.OfType<JsonObject>().Where(x=>ReadText(x["Name"])==listenerId).ToArray();
                if (matching.Length!=1) return "Cross-engine binding references a missing transport listener.";
                var listener=matching[0];
                var policy=ReadText(listener["BalancingPolicy"])??"RoundRobin";
                if (policy!=ReadText(group["Policy"]) || listener["Backends"] is not JsonArray actual)
                    return "Cross-engine transport policy differs from service group.";
                var members=group["Members"]!.AsObject();
                if (actual.Count!=members.Count) return "Cross-engine backend membership differs.";
                var expected=new HashSet<(string Host,int Port,int Weight)>();
                foreach (var (serverId,member) in members)
                {
                    var origin=ReadText(servers[serverId]?["Address"]);
                    if (!RealServerCatalog.ValidOrigin(origin) || !Uri.TryCreate(origin,UriKind.Absolute,out var uri) ||
                        uri.AbsolutePath!="/" ||
                        !System.Net.IPAddress.TryParse(uri.Host,out var ip) ||
                        ip.AddressFamily!=System.Net.Sockets.AddressFamily.InterNetwork ||
                        !int.TryParse(ReadText(member?["Weight"]),System.Globalization.NumberStyles.None,
                            System.Globalization.CultureInfo.InvariantCulture,out var weight) ||
                        weight is < 1 or > 100 || !expected.Add((ip.ToString(),uri.Port,weight)))
                        return "Cross-engine member requires a unique IPv4 origin endpoint.";
                }
                foreach (var item in actual)
                {
                    if (item is not JsonObject backend ||
                        !System.Net.IPAddress.TryParse(ReadText(backend["Host"]),out var host) ||
                        backend["Port"] is not JsonValue port || !port.TryGetValue<int>(out var portNumber) ||
                        (backend.ContainsKey("DrainNewConnections") &&
                            (backend["DrainNewConnections"] is not JsonValue drain || !drain.TryGetValue<bool>(out var draining) || draining)))
                        return "Invalid or drained cross-engine backend.";
                    int weight=1;
                    if (backend.ContainsKey("Weight") &&
                        (backend["Weight"] is not JsonValue value || !value.TryGetValue<int>(out weight)))
                        return "Invalid cross-engine weight.";
                    if (!expected.Remove((host.ToString(),portNumber,weight)))
                        return "Cross-engine backend endpoint or weight differs.";
                }
                if (expected.Count!=0) return "Cross-engine backend membership differs.";
            }
            return null;
        }
        catch (Exception e) when (e is InvalidOperationException or ArgumentException or FormatException or NullReferenceException)
        { return "Invalid cross-engine object structure."; }
    }

    public static bool TryBuildApproved(JsonObject payload, JsonObject current, out JsonObject proxy, out string? error)
    {
        proxy = new JsonObject();
        error = "Approved change is missing routes or clusters.";
        if (payload["routes"] is not JsonObject routes || payload["clusters"] is not JsonObject clusters)
            return false;
        proxy["Routes"] = routes.DeepClone();
        proxy["Clusters"] = clusters.DeepClone();
        foreach (var (key, storage) in Sections)
        {
            if (!payload.ContainsKey(key)) continue;
            if (payload[key] is not JsonObject section)
            {
                error = "Invalid approved ADC section: " + key;
                return false;
            }
            proxy[storage] = section.DeepClone();
        }
        error = Validate(proxy, current);
        return error is null;
    }

    public static string? Validate(JsonObject candidate, JsonObject current)
    {
        try
        {
            if (candidate["Routes"] is not JsonObject routes || candidate["Clusters"] is not JsonObject clusters ||
                routes.Count > 100 || clusters.Count > 100)
                return "Invalid signed routes or clusters.";
            foreach (var (_, route) in routes)
                if (route is not JsonObject row || !ApplicationAccessPolicy.Validate(row))
                    return "Invalid signed application access policy.";
            var payload = new JsonObject();
            foreach (var (key, storage) in Sections)
            {
                if (!candidate.ContainsKey(storage))
                {
                    if (current.ContainsKey(storage) && current[storage] is not JsonObject { Count: 0 })
                        return "Explicit reviewed ADC section required to replace existing " + storage + ".";
                    continue;
                }
                if (candidate[storage] is not JsonObject section)
                    return "Invalid signed ADC section: " + storage;
                payload[key] = section.DeepClone();
            }
            if (RealServerCatalog.Validate(payload) is { } serverError) return serverError;
            if (MonitorProfileRegistry.Validate(payload) is { } profileError) return profileError;
            // All nonempty objects must be in the signed snapshot; never resolve
            // template references against unsigned previous node state.
            if (ServiceGroupCatalog.Validate(payload, new JsonObject()) is { } groupError) return groupError;
            if (ServiceGroupCatalog.ValidateLinked(clusters, payload["disabled"] as JsonObject ?? new JsonObject(), payload, new JsonObject()) is { } linkedError) return linkedError;
            if (ValidateCrossEngineLinks(candidate) is { } bindingError) return bindingError;
            if (SharedMonitorContract.Validate(clusters) is { } monitorError) return monitorError;
            if (SecureAffinityDraft.Validate(clusters) is { } affinityError) return affinityError;
            foreach (var (_, cluster) in clusters)
                if (cluster is not JsonObject row || !CompoundProbeSettings.TryRead(row, out _) ||
                    !CompoundActiveDraft.Validate(row))
                    return "Invalid signed compound health or diagnostic settings.";
            if (payload["disabled"] is JsonObject disabled)
            {
                if (disabled.Count > 4000) return "Too many disabled destinations.";
                foreach (var (id, node) in disabled)
                {
                    var parts = id.Split("::", StringSplitOptions.None);
                    if (parts.Length != 2 || parts.Any(p => !Regex.IsMatch(p, @"\A[A-Za-z0-9_-]{1,80}\z")) ||
                        !clusters.ContainsKey(parts[0]) || node is not JsonObject destination ||
                        destination["Address"] is not JsonValue value || !value.TryGetValue<string>(out var address) ||
                        !Uri.TryCreate(address, UriKind.Absolute, out var uri) ||
                        uri.Scheme is not ("http" or "https") || string.IsNullOrWhiteSpace(uri.Host) || uri.UserInfo.Length != 0)
                        return "Invalid disabled destination in signed configuration.";
                }
            }
            return null;
        }
        catch (Exception e) when (e is InvalidOperationException or ArgumentException or FormatException)
        { return "Invalid signed ADC configuration structure."; }
    }
}
