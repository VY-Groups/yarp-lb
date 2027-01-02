using System.Security.Cryptography;
using System.Text.Json.Nodes;

internal static class FleetAdcContractTests
{
    public static void Run()
    {
        static void Check(bool ok, string label)
        {
            if (!ok) throw new Exception("Fleet ADC: " + label);
            Console.WriteLine("PASS: " + label);
        }
        var draft = JsonNode.Parse("""
        {"routes":{"web":{"ClusterId":"pool"}},"clusters":{"pool":{"Destinations":{"app":{"Address":"https://app.invalid/"}}}},
        "disabled":{"pool::standby":{"Address":"https://standby.invalid/"}},
        "monitorProfiles":{"health":{"Active":{"Enabled":true,"Path":"/ready","Interval":"00:00:15","Timeout":"00:00:05","Policy":"RiseFall"},"Metadata":{}}},
        "realServers":{"app":{"Address":"https://app.invalid/","Description":"Backend"}},
        "serviceGroups":{"web":{"Policy":"RoundRobin","MonitorProfile":"health","Members":{"app":{"Weight":"3","TrafficRole":"primary"}}}}}
        """)!.AsObject();
        Check(FleetAdcContract.TryBuildApproved(draft,new(),out var snapshot,out _),"build complete reviewed snapshot");
        Check(snapshot["AdminDisabledDestinations"] is JsonObject { Count:1 } &&
            snapshot["AdminMonitorProfiles"] is JsonObject { Count:1 } &&
            snapshot["AdminRealServers"] is JsonObject { Count:1 } &&
            snapshot["AdminServiceGroups"] is JsonObject { Count:1 },"all ADC sections copied");
        Check(FleetAdcContract.Validate(snapshot,new()) is null,"receiver accepts signed object snapshot");
        var linked = snapshot.DeepClone().AsObject();
        linked["AdminDisabledDestinations"]=new JsonObject();
        var pool=linked["Clusters"]!["pool"]!.AsObject();
        pool["LoadBalancingPolicy"]="RoundRobin";
        pool["Metadata"]=new JsonObject { [ServiceGroupCatalog.LinkKey]="web" };
        pool["HealthCheck"]=new JsonObject { ["Active"]=linked["AdminMonitorProfiles"]!["health"]!["Active"]!.DeepClone() };
        pool["Destinations"]!["app"]!["Metadata"]=new JsonObject { ["Weight"]="3",["TrafficRole"]="primary" };
        Check(FleetAdcContract.Validate(linked,new()) is null,"signed receiver accepts exact linked snapshot");
        var matchMeta = linked["AdminMonitorProfiles"]!["health"]!["Metadata"]!.AsObject();
        matchMeta[HttpResponseMatch.StatusKey] = "200";
        matchMeta[HttpResponseMatch.PrefixKey] = "UkVBRFk=";
        Check(FleetAdcContract.Validate(linked,new()) is not null,"signed linked snapshot rejects missing response match");
        pool["Metadata"]![HttpResponseMatch.StatusKey] = "200";
        pool["Metadata"]![HttpResponseMatch.PrefixKey] = "UkVBRFk=";
        pool["HealthCheck"]!["AvailableDestinationsPolicy"] = "HealthyAndUnknown";
        Check(FleetAdcContract.Validate(linked,new()) is null,"signed linked snapshot accepts exact response match");
        pool["HealthCheck"]!["AvailableDestinationsPolicy"] = "HealthyOrPanic";
        Check(FleetAdcContract.Validate(linked,new()) is not null,"response match refuses panic fallback");
        pool["HealthCheck"]!["AvailableDestinationsPolicy"] = "HealthyAndUnknown";
        pool["Metadata"]![HttpResponseMatch.PrefixKey] = "QUJD";
        Check(FleetAdcContract.Validate(linked,new()) is not null,"signed linked response mismatch refused");
        pool["Metadata"]![HttpResponseMatch.PrefixKey] = "UkVBRFk=";
        linked["AdminRealServers"]!["app"]!["Address"]="https://new.invalid/";
        Check(FleetAdcContract.Validate(linked,snapshot) is not null,"signed receiver rejects divergent linked origin");
        pool["Destinations"]!["app"]!["Address"]="https://new.invalid/";
        Check(FleetAdcContract.Validate(linked,snapshot) is null,"signed receiver accepts synchronized linked snapshot");
        linked["AdminServiceGroups"]=new JsonObject();
        Check(FleetAdcContract.Validate(linked,snapshot) is not null,"signed receiver rejects linked template removal");
        // Explicit lifecycle in the same signed dual-engine snapshot:
        // link, synchronize edits, reject divergent members, unlink/delete.
        var shared=JsonNode.Parse("""
        {"Routes":{},"Clusters":{"pool":{"LoadBalancingPolicy":"WeightedRoundRobin",
          "Metadata":{"ADC.ServiceGroupTemplate":"web"},
          "Destinations":{"a":{"Address":"http://127.0.0.1:19080/","Metadata":{"Weight":"2","TrafficRole":"primary"}}}}},
          "AdminRealServers":{"a":{"Address":"http://127.0.0.1:19080/","Description":"Shared origin"}},
          "AdminServiceGroups":{"web":{"Policy":"WeightedRoundRobin","MonitorProfile":"","Members":{"a":{"Weight":"2","TrafficRole":"primary"}}}},
          "AdminCrossEngineBindings":{"tcp":{"Cluster":"pool","ServiceGroup":"web","Protocol":"TCP"},
                                    "udp":{"Cluster":"pool","ServiceGroup":"web","Protocol":"UDP"}}}
        """)!.AsObject();
        var transport=JsonNode.Parse("""
        {"Tcp":[{"Name":"tcp","BalancingPolicy":"WeightedRoundRobin","Backends":[{"Host":"127.0.0.1","Port":19080,"Weight":2}]}],
         "Udp":[{"Name":"udp","BalancingPolicy":"WeightedRoundRobin","Backends":[{"Host":"127.0.0.1","Port":19080,"Weight":2}]}]}
        """)!.AsObject();
        Check(FleetAdcContract.Validate(shared,new()) is null &&
            FleetAdcContract.ValidateCrossEngine(shared,transport) is null,"shared TCP/UDP group binding accepted");
        var changed=shared.DeepClone().AsObject();
        changed["AdminServiceGroups"]!["web"]!["Members"]!["a"]!["Weight"]="3";
        changed["Clusters"]!["pool"]!["Destinations"]!["a"]!["Metadata"]!["Weight"]="3";
        Check(FleetAdcContract.Validate(changed,shared) is null &&
            FleetAdcContract.ValidateCrossEngine(changed,transport) is not null,"one-sided shared weight update refused");
        var updated=transport.DeepClone().AsObject();
        updated["Tcp"]![0]!["Backends"]![0]!["Weight"]=3;
        updated["Udp"]![0]!["Backends"]![0]!["Weight"]=3;
        Check(FleetAdcContract.ValidateCrossEngine(changed,updated) is null,"synchronized shared weight update accepted");
        updated["Udp"]![0]!["Backends"]![0]!["Port"]=19081;
        Check(FleetAdcContract.ValidateCrossEngine(changed,updated) is not null,"divergent UDP endpoint refused");
        updated["Udp"]![0]!["Backends"]![0]!["Port"]=19080;
        updated["Tcp"]![0]!["Backends"]![0]!["DrainNewConnections"]=true;
        Check(FleetAdcContract.ValidateCrossEngine(changed,updated) is not null,"one-sided transport drain refused");
        var omitted=shared.DeepClone().AsObject();
        omitted.Remove(FleetAdcContract.CrossEngineStorageKey);
        Check(FleetAdcContract.Validate(omitted,shared) is not null,"implicit shared binding deletion refused");
        var dangling=shared.DeepClone().AsObject();
        dangling["AdminCrossEngineBindings"]!["tcp"]!["ServiceGroup"]="missing";
        Check(FleetAdcContract.Validate(dangling,shared) is not null,"dangling shared template refused");
        var unlinked=shared.DeepClone().AsObject();
        unlinked[FleetAdcContract.CrossEngineStorageKey]=new JsonObject();
        Check(FleetAdcContract.Validate(unlinked,shared) is null &&
            FleetAdcContract.ValidateCrossEngine(unlinked,transport) is null,"explicit reviewed shared unlink accepted");
        var legacy = JsonNode.Parse("""{"Routes":{},"Clusters":{}}""")!.AsObject();
        Check(FleetAdcContract.Validate(legacy,new()) is null,"legacy empty node compatible");
        Check(FleetAdcContract.Validate(legacy,snapshot) is not null,"legacy omission cannot erase node catalog");
        var bad = snapshot.DeepClone().AsObject();
        bad["AdminRealServers"] = new JsonObject();
        Check(FleetAdcContract.Validate(bad,snapshot) is not null,"dangling signed service-group member rejected");
        bad = snapshot.DeepClone().AsObject();
        bad["AdminMonitorProfiles"] = new JsonObject();
        Check(FleetAdcContract.Validate(bad,snapshot) is not null,"dangling signed monitor reference rejected");
        bad = snapshot.DeepClone().AsObject();
        bad["AdminDisabledDestinations"]!["missing::origin"] = new JsonObject { ["Address"]="https://app.invalid/" };
        Check(FleetAdcContract.Validate(bad,snapshot) is not null,"invalid disabled destination rejected");
        bad = snapshot.DeepClone().AsObject();
        bad["Clusters"]!["pool"]!["Metadata"] = new JsonObject { ["ADC.Health.CompoundMode"]="AND" };
        Check(FleetAdcContract.Validate(bad,snapshot) is not null,"incomplete compound active config rejected");
        bad = snapshot.DeepClone().AsObject();
        bad["Clusters"]!["pool"]!["SessionAffinity"] = new JsonObject { ["Enabled"]=true,["Policy"]="GatewayCoreExpiringCookie" };
        Check(FleetAdcContract.Validate(bad,snapshot) is not null,"invalid signed secure affinity rejected");
        bad = snapshot.DeepClone().AsObject();
        bad["Routes"]!["web"]!["Metadata"] = new JsonObject { [ApplicationAccessPolicy.NetworksKey]="invalid" };
        Check(FleetAdcContract.Validate(bad,snapshot) is not null,"invalid signed route access rejected");
        var rules = new Dictionary<string,string> { [ApplicationAccessPolicy.HttpsKey]="true",
            [ApplicationAccessPolicy.NetworksKey]="192.0.2.0/24,2001:db8::/32" };
        Check(ApplicationAccessPolicy.TryParse(rules,out var access) &&
            access.Permits(true,System.Net.IPAddress.Parse("192.0.2.7")) &&
            access.Permits(true,System.Net.IPAddress.Parse("::ffff:192.0.2.7")) &&
            access.Permits(true,System.Net.IPAddress.Parse("2001:db8::7")) &&
            !access.Permits(false,System.Net.IPAddress.Parse("192.0.2.7")) &&
            !access.Permits(true,System.Net.IPAddress.Parse("198.51.100.7")) &&
            !access.Permits(true,null),"actual peer and TLS required; mapped IPv4 and IPv6 supported");
        rules[ApplicationAccessPolicy.NetworksKey]="0.0.0.0/0";
        Check(!ApplicationAccessPolicy.TryParse(rules,out _),"unbounded CIDR rejected");
        rules[ApplicationAccessPolicy.NetworksKey]="192.0.2.0/24,";
        Check(!ApplicationAccessPolicy.TryParse(rules,out _),"empty allowlist member rejected");
        bad = snapshot.DeepClone().AsObject();
        bad["Routes"]!["web"]!["Metadata"] = new JsonObject { [ApplicationAccessPolicy.CompressionKey]="true" };
        Check(FleetAdcContract.Validate(bad,snapshot) is null,"signed public HTTP compression accepted");
        bad["Routes"]!["web"]!["Metadata"]![ApplicationAccessPolicy.HttpsKey] = "true";
        Check(FleetAdcContract.Validate(bad,snapshot) is not null,"HTTP compression and mandatory HTTPS conflict rejected");
        bad["Routes"]!["web"]!["Metadata"] = new JsonObject { [ApplicationAccessPolicy.CompressionKey]=true };
        Check(FleetAdcContract.Validate(bad,snapshot) is not null,"malformed signed compression policy rejected");
        bad = snapshot.DeepClone().AsObject();
        bad["Routes"]!["web"]!["Metadata"] = new JsonObject { [ApplicationAccessPolicy.MethodsKey]="GET,HEAD" };
        Check(FleetAdcContract.Validate(bad,snapshot) is null,"signed method allowlist accepted");
        Check(ApplicationAccessPolicy.TryParse(new Dictionary<string,string> { [ApplicationAccessPolicy.MethodsKey]="GET,HEAD" },out var methodPolicy) &&
            methodPolicy.PermitsMethod("GET") && methodPolicy.PermitsMethod("HEAD") &&
            !methodPolicy.PermitsMethod("POST") && !methodPolicy.PermitsMethod("get"),"method admission is exact and case sensitive");
        foreach (var invalid in new[] {"","GET,GET","GET,","get","TRACE","CONNECT","*"})
        {
            bad["Routes"]!["web"]!["Metadata"]![ApplicationAccessPolicy.MethodsKey] = invalid;
            Check(FleetAdcContract.Validate(bad,snapshot) is not null,"invalid method contract rejected: "+invalid);
        }
        using var key=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pub=key.ExportSubjectPublicKeyInfoPem();
        var trusted=new Dictionary<string,string> { [FleetConfigSignature.KeyIdFromPublicKey(pub)] = pub };
        var now=DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        const string tx="rollout_ADC12345678";
        var revision=new string('A',64);
        var signed=FleetConfigSignature.SignV2(key.ExportPkcs8PrivateKeyPem(),tx,revision,snapshot,now+120,1);
        Check(FleetConfigSignature.VerifyV2(trusted,tx,revision,snapshot,signed,now),"complete snapshot signature verified");
        var tampered=snapshot.DeepClone().AsObject();
        tampered["AdminRealServers"]!["app"]!["Address"]="https://changed.invalid/";
        Check(!FleetConfigSignature.VerifyV2(trusted,tx,revision,tampered,signed,now),"catalog mutation invalidates signature");
        var empty=JsonNode.Parse("""{"routes":{},"clusters":{},"disabled":{},"monitorProfiles":{},"realServers":{},"serviceGroups":{}}""")!.AsObject();
        Check(FleetAdcContract.TryBuildApproved(empty,snapshot,out var clear,out _) &&
            FleetAdcContract.Validate(clear,snapshot) is null,"explicit reviewed atomic removal accepted");
    }
}
