using System.Text.Json.Nodes;
internal static class SecureAffinityContractTests
{
    public static void Run()
    {
        static void Check(bool ok, string label)
        {
            if (!ok) throw new Exception("Secure affinity: " + label);
            Console.WriteLine("PASS: " + label);
        }
        Check(SecureAffinityDraft.StripRoutingQuery("?keep=a%2Bb&gc%5Froute_key=alpha&z=two") ==
            "?keep=a%2Bb&z=two", "routing query consumed without changing other encoding");
        Check(SecureAffinityDraft.StripRoutingQuery("?GC_ROUTE_KEY=a&gc_route_key=b") is null,
            "all routing query spellings removed");
        Check(SecureAffinityDraft.StripRoutingQuery("?other=gc_route_key%3Da") == "?other=gc_route_key%3Da" &&
            SecureAffinityDraft.StripRoutingQuery(null) is null, "unrelated query unchanged");
        var admission = new HttpPersistenceAdmission();
        var hold = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var active = Enumerable.Range(0, 64).Select(_ =>
            admission.TryRunAsync(() => hold.Task, CancellationToken.None)).ToArray();
        Check(active.All(t => !t.IsCompleted), "64 concurrent authority operations admitted");
        var invoked = false;
        Check(!admission.TryRunAsync(() => { invoked = true; return Task.FromResult(true); },
            CancellationToken.None).GetAwaiter().GetResult() && !invoked,
            "saturated authority refuses immediately without invoking lookup");
        hold.SetResult(true);
        Check(Task.WhenAll(active).GetAwaiter().GetResult().All(ok => ok),
            "admitted operations complete and release reservations");
        Check(!admission.TryRunAsync(() => { invoked = true; return Task.FromResult(true); },
            new CancellationToken(true)).GetAwaiter().GetResult() && !invoked,
            "cancelled request cannot invoke lookup");
        try
        {
            admission.TryRunAsync(() => Task.FromException<bool>(new InvalidOperationException("fixture")),
                CancellationToken.None).GetAwaiter().GetResult();
            throw new Exception("Expected authority exception");
        }
        catch (InvalidOperationException) { }
        var next = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var recovered = Enumerable.Range(0, 64).Select(_ =>
            admission.TryRunAsync(() => next.Task, CancellationToken.None)).ToArray();
        Check(recovered.All(t => !t.IsCompleted), "all slots reusable after success and exception");
        next.SetResult(true);
        Check(Task.WhenAll(recovered).GetAwaiter().GetResult().All(ok => ok), "admission recovers");
        var clusters = JsonNode.Parse("""
        {"app":{"Metadata":{"ADC.Persistence.Profile":"SecureCookie"},"SessionAffinity":{"Enabled":true,"Policy":"Cookie","FailurePolicy":"Redistribute","AffinityKeyName":"__Host-GatewayCore-app","Cookie":{"Path":"/","HttpOnly":true,"SecurePolicy":"Always","SameSite":"Lax","MaxAge":"00:30:00"}}}}
        """)!.AsObject();
        Check(SecureAffinityContract.Validate(clusters) is null, "valid encrypted HTTPS cookie profile");
        var cookie=clusters["app"]!["SessionAffinity"]!["Cookie"]!.AsObject();
        cookie["SecurePolicy"]="None";
        Check(SecureAffinityContract.Validate(clusters) is not null,"reject insecure cookie");
        cookie["SecurePolicy"]="Always";
        cookie["Domain"]="example.invalid";
        Check(SecureAffinityContract.Validate(clusters) is not null,"reject domain cookie");
        cookie.Remove("Domain");
        cookie["MaxAge"]="2.00:00:00";
        Check(SecureAffinityContract.Validate(clusters) is not null,"reject excessive browser lifetime");
        cookie["MaxAge"]="00:30:00";
        clusters["app"]!["Metadata"]!.AsObject().Clear();
        Check(SecureAffinityContract.Validate(clusters) is not null,"reserved namespace cannot bypass validation");
        clusters["app"]!["SessionAffinity"]!["AffinityKeyName"]="legacy";
        Check(SecureAffinityContract.Validate(clusters) is null,"legacy configuration unchanged");
        foreach(var mode in new[]{SecureAffinityDraft.SecureHeader,SecureAffinityDraft.SourceIp,SecureAffinityDraft.HeaderKey,SecureAffinityDraft.QueryKey})
        {
            var advanced=new JsonObject{["Metadata"]=new JsonObject{[SecureAffinityDraft.Marker]=mode},
                ["SessionAffinity"]=new JsonObject{["Enabled"]=true,
                    ["Policy"]=mode==SecureAffinityDraft.SecureHeader?SecureAffinityDraft.HeaderPolicy:SecureAffinityDraft.KeyPolicy,
                    ["AffinityKeyName"]=SecureAffinityDraft.AdvancedKey("app",mode),["FailurePolicy"]="Return503Error"}};
            var profile=new JsonObject{["app"]=advanced};
            if(mode==SecureAffinityDraft.SecureHeader)advanced["Metadata"]![SecureAffinityDraft.LifetimeKey]="30";
            Check(SecureAffinityContract.Validate(profile) is null,"valid advanced "+mode);
            var settings=advanced["SessionAffinity"]!.AsObject();
            settings["AffinityKeyName"]="Authorization";
            Check(SecureAffinityContract.Validate(profile) is not null,"arbitrary credential header refused");
            settings["AffinityKeyName"]=SecureAffinityDraft.AdvancedKey("app",mode);
            settings["Enabled"]=false;
            Check(SecureAffinityContract.Validate(profile) is not null,"disabled advanced profile refused");
            settings["Enabled"]=true;
            settings["Cookie"]=new JsonObject();
            Check(SecureAffinityContract.Validate(profile) is not null,"cookie settings cannot be ignored");
            settings.Remove("Cookie");
            advanced["Metadata"]![SecureAffinityDraft.LifetimeKey]="1441";
            Check(SecureAffinityContract.Validate(profile) is not null,"invalid or inapplicable lifetime refused");
        }
        var required=JsonNode.Parse("""
        {"app":{"Metadata":{"ADC.Persistence.Profile":"SourceIp","ADC.Persistence.SharedRequired":"true"},
        "SessionAffinity":{"Enabled":true,"Policy":"GatewayCoreKeyHash","FailurePolicy":"Return503Error","AffinityKeyName":"GatewayCorePeerIp"}}}
        """)!.AsObject();
        Check(SecureAffinityContract.Validate(required) is null,"required shared source-IP profile accepted");
        required["app"]!["SessionAffinity"]!["FailurePolicy"]="Redistribute";
        Check(SecureAffinityContract.Validate(required) is not null,"required shared profile cannot redistribute");
        required["app"]!["SessionAffinity"]!["FailurePolicy"]="Return503Error";
        required["app"]!["Metadata"]![SecureAffinityDraft.SharedRequired]=true;
        Check(SecureAffinityContract.Validate(required) is not null,"required marker must be exact string true");
        required["app"]!["Metadata"]![SecureAffinityDraft.SharedRequired]="true";
        required["app"]!["Metadata"]![SecureAffinityDraft.Marker]=SecureAffinityDraft.HeaderKey;
        required["app"]!["SessionAffinity"]!["AffinityKeyName"]=SecureAffinityDraft.RoutingHeader;
        Check(SecureAffinityContract.Validate(required) is not null,"required shared non-source profile refused");
        var context=new Microsoft.AspNetCore.Http.DefaultHttpContext();
        context.Request.Scheme="https";
        context.Connection.RemoteIpAddress=System.Net.IPAddress.Loopback;
        context.Request.Headers["X-Forwarded-For"]="192.0.2.99";
        Check(StatelessKeyAffinityPolicy.Extract(context,SecureAffinityDraft.SourceIp)=="::ffff:127.0.0.1","effective peer IP, not raw forwarded header");
        context.Request.Headers[SecureAffinityDraft.RoutingHeader]="route-123";
        Check(StatelessKeyAffinityPolicy.Extract(context,SecureAffinityDraft.HeaderKey)=="route-123","bounded header routing key");
        context.Request.Headers[SecureAffinityDraft.RoutingHeader]=new Microsoft.Extensions.Primitives.StringValues(new[]{"a","b"});
        Check(StatelessKeyAffinityPolicy.Extract(context,SecureAffinityDraft.HeaderKey) is null,"duplicate header rejected");
        context.Request.QueryString=new Microsoft.AspNetCore.Http.QueryString("?gc_route_key=alpha");
        Check(StatelessKeyAffinityPolicy.Extract(context,SecureAffinityDraft.QueryKey)=="alpha","bounded URL parameter routing key");
        context.Request.QueryString=new Microsoft.AspNetCore.Http.QueryString("?gc_route_key=a&gc_route_key=b");
        Check(StatelessKeyAffinityPolicy.Extract(context,SecureAffinityDraft.QueryKey) is null,"duplicate URL parameter rejected");
        Check(!SecureAffinityDraft.ValidRoutingKey(new string('a',129))&&!SecureAffinityDraft.ValidRoutingKey("a b"),"routing key size and alphabet enforced");
        context.Request.Scheme="http";
        Check(StatelessKeyAffinityPolicy.Extract(context,SecureAffinityDraft.SourceIp) is null,"plaintext profile refused");
    }
}
