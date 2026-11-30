internal static class AdcListenerPlanTests
{
    public static void Run()
    {
        static void Reject(Action action, string label)
        {
            try { action(); } catch (InvalidDataException) { Console.WriteLine("PASS: "+label); return; }
            throw new Exception("FAIL: "+label);
        }
        AdcListenerPlan.Entry[] gateway =
        [
            new("gateway-http","127.0.0.1",18080,"HTTP"),
            new("gateway-https","127.0.0.1",18443,"HTTPS3"),
            new("gateway-admin","127.0.0.2",19443,"ADMIN"),
            new("gateway-metrics","127.0.0.2",19444,"METRICS")
        ];
        AdcListenerPlan.Entry[] l4 =
        [
            new("stream","127.0.0.1",19000,"TCP"),
            new("datagram","127.0.0.1",19000,"UDP")
        ];
        var plan=AdcListenerPlan.Create(new(1,[..gateway,..l4]));
        plan.RequireExact(gateway,false);
        plan.RequireExact(l4,true);
        Reject(()=>plan.RequireExact(l4.Take(1),true),"omitted listener rejected");
        Reject(()=>plan.RequireExact([l4[0] with {Port=19001},l4[1]],true),"drift rejected");
        Reject(()=>AdcListenerPlan.Create(new(1,[..gateway,new("collision","127.0.0.1",18080,"TCP")])),"HTTP and TCP collision");
        Reject(()=>AdcListenerPlan.Create(new(1,[..gateway,new("collision","127.0.0.1",18443,"UDP")])),"HTTPS3 reserves UDP");
        Reject(()=>AdcListenerPlan.Create(new(1,[..gateway,new("collision","127.0.0.3",18443,"UDP")])),"MsQuic UDP port cannot be shared across engines on distinct IPs");
        Reject(()=>AdcListenerPlan.Create(new(1,[..gateway,new("collision","127.0.0.2",19000,"TCP")])),"management IP protected on all ports");
        Reject(()=>AdcListenerPlan.Create(new(1,[..gateway,new("wild","0.0.0.0",19000,"TCP")])),"wildcard refused");
        Reject(()=>AdcListenerPlan.Create(new(1,[..gateway,new("mapped","::ffff:127.0.0.1",19000,"TCP")])),"mapped address refused");
        Reject(()=>AdcListenerPlan.Create(new(1,[..gateway,new("GATEWAY-HTTP","127.0.0.1",19000,"TCP")])),"case insensitive identity collision");
        var web = new AdcListenerPlan.Entry("web","127.0.0.1",18081,"HTTPS3");
        var current = AdcListenerPlan.Create(new(1,[..gateway,..l4,web]));
        current.RequireTransitionFrom(current,["web"]);
        Reject(()=>plan.RequireTransitionFrom(current,["web"]),"approved route prevents listener deletion");
        Reject(()=>AdcListenerPlan.Create(new(1,[..gateway,..l4,web with {Protocol="TCP"}]))
            .RequireTransitionFrom(current,["web"]),"approved HTTP route cannot switch to L4");
        var changedBase = AdcListenerPlan.Create(new(1,[gateway[0],gateway[1],
            gateway[2] with {Port=19445},gateway[3],..l4,web]));
        Reject(()=>changedBase.RequireTransitionFrom(current,["web"]),"protected management socket cannot change");
        var wrongId = AdcListenerPlan.Create(new(1,[gateway[0] with {Id="other-http"},..gateway.Skip(1),..l4]));
        Reject(()=>wrongId.RequireTransitionFrom(null,[]),"migration requires reserved gateway identities");
        plan.RequireTransitionFrom(null,[]);
        Reject(()=>AdcListenerPlan.Create(new(1,[gateway[0],gateway[1] with {Ip="127.0.0.3"},..gateway.Skip(2)]))
            .RequireTransitionFrom(null,[]),"different base traffic IPs rejected");
        Reject(()=>AdcListenerPlan.Create(new(1,[gateway[0],gateway[1],gateway[2] with {Port=18080},gateway[3]]))
            .RequireTransitionFrom(null,[]),"duplicate base numeric port rejected even on different IP");
        Reject(()=>AdcListenerPlan.Create(new(1,[..gateway,web with {Protocol="HTTPS"}]))
            .RequireTransitionFrom(null,[]),"virtual TLS must match gateway HTTP version");
        Reject(()=>AdcListenerPlan.Create(new(1,[..gateway,..Enumerable.Range(0,33)
            .Select(i=>new AdcListenerPlan.Entry("web"+i,"127.0.0.1",20000+i,"HTTP"))]))
            .RequireTransitionFrom(null,[]),"gateway virtual listener limit enforced");
        var reordered = AdcListenerPlan.Create(new(1,current.Entries.Reverse().ToArray()));
        var same = reordered.DescribeTransition(current,["web"]);
        if (same.ActivePlanSha256 != same.CandidatePlanSha256 || !same.RollbackPlanCompatible ||
            same.RequiresServiceRestart || same.Changes.Length != 0)
            throw new Exception("FAIL: normalized reordered plan identity");
        var moved = AdcListenerPlan.Create(new(1,[..gateway,l4[0] with {Port=19001},l4[1],web]));
        var forward = moved.DescribeTransition(current,["web"]);
        var reverse = current.DescribeTransition(moved,["web"]);
        if (!forward.RequiresServiceRestart || !forward.RollbackPlanCompatible ||
            forward.Changes.Length != 1 || forward.Changes[0].Id != "stream" ||
            forward.Changes[0].Before?.Port != 19000 || forward.Changes[0].After?.Port != 19001 ||
            forward.ActivePlanSha256 == forward.CandidatePlanSha256 ||
            reverse.ActivePlanSha256 != forward.CandidatePlanSha256 ||
            reverse.CandidatePlanSha256 != forward.ActivePlanSha256 ||
            reverse.Changes[0].Before != forward.Changes[0].After ||
            reverse.Changes[0].After != forward.Changes[0].Before)
            throw new Exception("FAIL: forward and rollback plan receipt");
        var migration = current.DescribeTransition(null,[]);
        if (migration.ActivePlanSha256 is not null || migration.RollbackPlanCompatible ||
            !migration.RequiresServiceRestart || migration.Changes.Length != current.Entries.Count)
            throw new Exception("FAIL: migration must not claim prior manifest rollback");
        Reject(()=>current.DescribeTransition(plan,["web"]),"rollback cannot remove approved route listener");
        Console.WriteLine("PASS: canonical identity, reversible plan comparison, legacy rollback exclusion");
        VerifyTransactionMode(gateway, l4);
        Console.WriteLine("PASS: unified TCP/UDP distinct transport sharing and exact gateway/L4 binding contract");
    }

    private static void VerifyTransactionMode(AdcListenerPlan.Entry[] gateway, AdcListenerPlan.Entry[] l4)
    {
        static void Check(bool result, string label)
        {
            if (!result) throw new Exception("FAIL: " + label);
            Console.WriteLine("PASS: " + label);
        }
        var previous = Environment.GetEnvironmentVariable(AdcListenerPlan.EnvironmentKey);
        var path = Path.Combine(Path.GetTempPath(), "adc-plan-" + Guid.NewGuid().ToString("N") + ".json");
        var bytes = System.Text.Encoding.UTF8.GetBytes("""
            {"Tcp":[{"Name":"stream","ListenHost":"127.0.0.1","ListenPort":19000}],
             "Udp":[{"Name":"datagram","ListenHost":"127.0.0.1","ListenPort":19000}]}
            """);
        void WritePlan(AdcListenerPlan.Entry[] rows) => File.WriteAllText(path,
            System.Text.Json.JsonSerializer.Serialize(new AdcListenerPlan.Document(1, rows),
                new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web)));
        try
        {
            Environment.SetEnvironmentVariable(AdcListenerPlan.EnvironmentKey, path);
            WritePlan([..gateway,..l4]);
            Check(AdcListenerPlan.AllowsL4(bytes, false, out var enforced) && enforced, "prepare captures enforced plan");
            var persisted = AdcListenerPlan.FormatTransactionSequence(42, enforced);
            Check(AdcListenerPlan.TryReadTransactionSequence(persisted, true, out var sequence, out var required)
                && sequence == 42 && required, "enforced mode survives transaction reload");
            Environment.SetEnvironmentVariable(AdcListenerPlan.EnvironmentKey, null);
            Check(!AdcListenerPlan.AllowsL4(bytes, required), "enforced transaction rejects absent plan on activate/rollback");
            Check(AdcListenerPlan.AllowsL4(bytes, false, out var legacyEnforced) && !legacyEnforced,
                "legacy preparation remains allowed");
            Check(AdcListenerPlan.TryReadTransactionSequence(AdcListenerPlan.FormatTransactionSequence(43, legacyEnforced),
                true, out sequence, out var legacyRequired) && sequence == 43 && !legacyRequired &&
                AdcListenerPlan.AllowsL4(bytes, legacyRequired), "explicit legacy mode survives reload without plan");
            Environment.SetEnvironmentVariable(AdcListenerPlan.EnvironmentKey, path);
            Check(AdcListenerPlan.AllowsL4(bytes, required) && AdcListenerPlan.AllowsL4(bytes, legacyRequired),
                "compatible restored or newly configured plan allowed");
            WritePlan([..gateway,l4[0] with {Port=19001},l4[1]]);
            Check(!AdcListenerPlan.AllowsL4(bytes, required) && !AdcListenerPlan.AllowsL4(bytes, legacyRequired),
                "incompatible current plan rejected in both modes");
            File.WriteAllText(path, "invalid JSON");
            Check(!AdcListenerPlan.AllowsL4(bytes, required), "invalid plan rejected");
            File.Delete(path);
            Check(!AdcListenerPlan.AllowsL4(bytes, required), "configured but missing file rejected");
            Check(!AdcListenerPlan.TryReadTransactionSequence("42", true, out _, out _) &&
                !AdcListenerPlan.TryReadTransactionSequence("42:unknown", true, out _, out _) &&
                !AdcListenerPlan.TryReadTransactionSequence("", true, out _, out _),
                "missing or corrupt L4 transaction mode rejected");
            Check(AdcListenerPlan.TryReadTransactionSequence("42", false, out sequence, out _) && sequence == 42,
                "non-L4 sequence format unchanged");
        }
        finally
        {
            Environment.SetEnvironmentVariable(AdcListenerPlan.EnvironmentKey, previous);
            File.Delete(path);
        }
    }
}
