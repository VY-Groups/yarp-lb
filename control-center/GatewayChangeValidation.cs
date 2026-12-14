using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Yarp.ReverseProxy.LoadBalancing;

/// <summary>Shared shipping routing-change validation. Both the authenticated
/// Control Center and privileged native deployment validate the same rules.
/// Native validation uses independently approved exact candidate bytes and
/// the candidate listener plan, not mutable process environment.</summary>
internal static class GatewayChangeValidation
{
    internal static string? Validate(JsonObject submitted,JsonObject currentCatalog,Func<string,bool> hasVirtualService)
    {
        var routes = submitted["routes"] as JsonObject;
        var clusters = submitted["clusters"] as JsonObject;
        var disabled = submitted["disabled"] as JsonObject ?? new JsonObject();
        if (routes is null || clusters is null) return "Routes and clusters must be objects";
        if (routes.Count > 100 || clusters.Count > 100) return "Too many routes/clusters";
        if (RealServerCatalog.Validate(submitted) is { } serverError)
            return serverError;
        if (MonitorProfileRegistry.Validate(submitted) is { } profileError)
            return profileError;
        if (ServiceGroupCatalog.Validate(submitted, currentCatalog) is { } serviceGroupError)
            return serviceGroupError;
        if (ServiceGroupCatalog.ValidateLinked(clusters, disabled, submitted, currentCatalog) is { } linkedError)
            return linkedError;
        if (SecureAffinityContract.Validate(clusters) is { } affinityError)
            return affinityError;
        if (SharedMonitorContract.Validate(clusters) is { } monitorError)
            return monitorError;
        foreach (var (key, clusterNode) in clusters)
        {
            if (!ValidId(key) || clusterNode is not JsonObject c) return "Invalid cluster ID";
            if (!ActiveCompoundSettings.ValidateDraft(c))
                return $"Cluster {key}: invalid active compound health configuration";
            if (!CompoundProbeSettings.TryRead(c, out _))
                return $"Cluster {key}: invalid compound diagnostic mode or readiness path";
            // Refuse proxy settings that bypass trust checks or produce unexpected insecure forwarding.
            if (string.Equals(c["HttpClient"]?["DangerousAcceptAnyServerCertificate"]?.ToString(), "true", StringComparison.OrdinalIgnoreCase))
                return "Backend TLS certificate validation cannot be disabled";
            if (c["HttpClient"]?["MaxConnectionsPerServer"] is JsonNode maxConnections &&
                (!int.TryParse(maxConnections.ToString(), out var maxConn) || maxConn < 1 || maxConn > 50000))
                return "MaxConnectionsPerServer must be 1..50000";
            if (string.Equals(c["SessionAffinity"]?["Enabled"]?.ToString(), "true", StringComparison.OrdinalIgnoreCase))
            {
                var affinityPolicy = c["SessionAffinity"]?["Policy"]?.ToString() ?? "HashCookie";
                if (affinityPolicy is not ("HashCookie" or "Cookie" or "ArrCookie" or "CustomHeader" or ExpiringCookieAffinityPolicy.PolicyName or SecureAffinityDraft.HeaderPolicy or SecureAffinityDraft.KeyPolicy))
                    return "Unsupported session-affinity policy";
            }
            if (c["HttpRequest"]?["Version"] is JsonNode version && version.ToString() is not ("1.0" or "1.1" or "2" or "3"))
                return "Unsupported outbound HTTP version";
            var policy = c["LoadBalancingPolicy"]?.ToString() ?? "RoundRobin";
            if (policy is not ("RoundRobin" or "PowerOfTwoChoices" or "LeastRequests" or "Random" or "FirstAlphabetical" or "WeightedRandom" or "WeightedLeastRequests" or "WeightedRoundRobin" or "FastestResponse" or "Adaptive" or "SourceIpHash" or "PrimaryBackup")) return "Unsupported load-balancing policy";
            if (policy == "PrimaryBackup" && c["HealthCheck"]?["Active"]?["Enabled"]?.ToString()?.ToLowerInvariant() != "true")
                return $"Cluster {key}: PrimaryBackup requires enabled active health checks for safe fallback";
            if (c["Destinations"] is not JsonObject dests || dests.Count > 40) return "Invalid destinations";
            foreach (var (destId, node) in dests)
            {
                if (!ValidId(destId) || !ValidAddress(node?["Address"]?.ToString()))
                    return $"Invalid destination {destId} in {key}";
                if (node?["Metadata"]?["Weight"] is JsonNode weightValue &&
                    !LoadBalancingCore.TryWeight(weightValue.ToString(), out _))
                    return $"Destination {destId} Weight must be integer 1..100";
                var role = node?["Metadata"]?["TrafficRole"]?.ToString();
                if (!PrimaryBackupCore.TryBackupRole(role, out _))
                    return $"Destination {destId} TrafficRole must be primary or backup";
                var trafficState = node?["Metadata"]?["TrafficState"]?.ToString() ?? "active";
                if (trafficState is not ("active" or "draining"))
                    return $"Destination {destId} TrafficState must be active or draining";
                if (node?["Metadata"]?["SlowStartSeconds"] is JsonNode secondsNode &&
                    !LoadBalancingCore.TrySlowStartSeconds(secondsNode.ToString(), out _))
                    return $"Destination {destId} SlowStartSeconds must be 0..600";
                if (!DestinationAdmissionPolicy.TryParse(node?["Metadata"] as JsonObject,
                        out _, out var admissionError))
                    return $"Destination {destId}: {admissionError}";
            }
            if (c["Metadata"]?[BackendMutualTls.MetadataKey] is JsonNode clientCertificate)
            {
                if (!BackendMutualTls.TryNormalizeThumbprint(clientCertificate.ToString(), out _))
                    return $"Cluster {key}: client certificate thumbprint must be 40 hex characters";
                if (dests.Any(d => !(d.Value?["Address"]?.ToString() ?? "").StartsWith("https://", StringComparison.OrdinalIgnoreCase)))
                    return $"Cluster {key}: backend mTLS requires all HTTPS destinations";
            }
            if (string.Equals(c["HealthCheck"]?["Active"]?["Policy"]?.ToString(), "RiseFall", StringComparison.Ordinal))
            {
                foreach (var setting in new[] { "RiseFall.Rise", "RiseFall.Fall" })
                    if (c["Metadata"]?[setting] is JsonNode value &&
                        (!int.TryParse(value.ToString(), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var threshold) || threshold is < 1 or > 10))
                        return $"Cluster {key}: {setting} must be 1..10";
            }
            var hc = c["HealthCheck"]?["Active"];
            if (hc is not null && hc["Path"] is not null && !ValidPath(hc["Path"]!.ToString())) return "Invalid health-check path";
        }
        foreach (var (id, routeNode) in routes)
        {
            if (!ValidId(id) || routeNode is not JsonObject r) return "Invalid route ID";
            if (!ApplicationAccessPolicy.Validate(r))
                return $"Invalid application access policy on route {id}";
            if (r["Metadata"] is JsonObject routeMetadata && routeMetadata.ContainsKey(VirtualServiceBinding.Key) &&
                (routeMetadata[VirtualServiceBinding.Key] is not JsonValue binding || !binding.TryGetValue<string>(out var socketId) ||
                 !VirtualServiceBinding.ValidId(socketId) || !hasVirtualService(socketId!)))
                return $"Route {id} references a virtual service not provisioned on this gateway";
            if (r["Transforms"] is JsonArray transformList && transformList.Count > 20)
                return "Too many route transforms";
            if (r["Match"]?["Methods"] is JsonArray methods && methods.Count > 12)
                return "Too many HTTP method matches";
            var clusterId = r["ClusterId"]?.ToString() ?? "";
            if (!clusters.ContainsKey(clusterId)) return $"Route {id} references nonexistent cluster";
            var path = r["Match"]?["Path"]?.ToString() ?? "";
            if (!ValidPath(path)) return $"Invalid path in route {id}";
            if (r["Match"]?["Hosts"] is JsonArray hosts && hosts.Any(h => string.IsNullOrWhiteSpace(h?.ToString()) || h!.ToString().Length > 255))
                return "Invalid host match";
        }
        foreach (var (id, value) in disabled)
        {
            var pieces = id.Split("::");
            if (pieces.Length != 2 || !ValidId(pieces[0]) || !ValidId(pieces[1]) || !ValidAddress(value?["Address"]?.ToString()) || !clusters.ContainsKey(pieces[0]))
                return "Invalid disabled destination";
        }
        return null;
    }

    private static bool ValidId(string s) => s.Length is > 0 and <= 80 && Regex.IsMatch(s, "^[a-zA-Z0-9_-]+$");
    private static bool ValidAddress(string? s) => Uri.TryCreate(s, UriKind.Absolute, out var u) && (u.Scheme == "http" || u.Scheme == "https") && !string.IsNullOrWhiteSpace(u.Host) && u.UserInfo.Length == 0;
    private static bool ValidPath(string? s) => !string.IsNullOrEmpty(s) && s.StartsWith('/') && s.Length <= 300 && !s.Contains('\\');

    internal static void ValidateDeployment(AdcDeploymentBundle bundle)
    {
        GatewayListenerIsolation.ValidateDeploymentSettings(bundle);
        if(JsonNode.Parse(bundle.GatewayBytes()) is not JsonObject settings ||
            settings["ReverseProxy"] is not JsonObject proxy)
            throw new InvalidDataException("Missing Gateway routing configuration.");
        var payload=new JsonObject
        {
            ["routes"]=proxy["Routes"]?.DeepClone(),
            ["clusters"]=proxy["Clusters"]?.DeepClone()
        };
        foreach(var (key,storage) in new (string,string)[]{
            ("disabled","AdminDisabledDestinations"),
            (MonitorProfileRegistry.PayloadKey,MonitorProfileRegistry.StorageKey),
            (RealServerCatalog.PayloadKey,RealServerCatalog.StorageKey),
            (ServiceGroupCatalog.PayloadKey,ServiceGroupCatalog.StorageKey),
            (FleetAdcContract.CrossEnginePayloadKey,FleetAdcContract.CrossEngineStorageKey)})
            if(proxy.ContainsKey(storage))payload[key]=proxy[storage]?.DeepClone();
        var virtualIds=bundle.Plan.Entries.Where(x=>!AdcListenerPlan.IsL4(x)&&
            x.Id is not ("gateway-http" or "gateway-https" or "gateway-admin" or "gateway-metrics"))
            .Select(x=>x.Id).ToHashSet(StringComparer.Ordinal);
        if(Validate(payload,new JsonObject(),virtualIds.Contains) is { } error)
            throw new InvalidDataException("Shipping Gateway routing validator refused candidate: "+error);
    }
}
