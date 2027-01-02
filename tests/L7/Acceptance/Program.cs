using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

// Run from repository root: dotnet run --project tests/L7/Acceptance -c Release --no-build
var repo = args.Length >= 1 ? Path.GetFullPath(args[0]) : Directory.GetCurrentDirectory();
var holdForExternalLoad = args.Skip(1).Contains("--hold", StringComparer.Ordinal);
var backDll = Path.Combine(repo, "tests", "L7", "BackendLab", "bin", "Release", "net10.0", "BackendLab.dll");
var gateDll = Path.Combine(repo, "tests", "L7", "GatewayLab", "bin", "Release", "net10.0", "GatewayLab.dll");
var gatewayDir = Path.GetDirectoryName(gateDll)!;
var output = Path.Combine(repo, "artifacts", "l7");
Directory.CreateDirectory(output);
var stages = new List<object>();
var processes = new List<Process>();
var logs = new List<Task>();
var options = new JsonSerializerOptions { WriteIndented = true, PropertyNameCaseInsensitive = true };
using var client = new HttpClient(new SocketsHttpHandler {
    UseProxy = false,
    PooledConnectionLifetime = TimeSpan.FromSeconds(2)
}) { Timeout = TimeSpan.FromSeconds(22) };
const string proxy = "http://127.0.0.1:18080";
const string aUrl = "http://127.0.0.1:18081";
const string bUrl = "http://127.0.0.1:18082";

// Drain stdout/stderr as the child runs; ReadToEndAsync buffered potentially
// gigabytes of per-request logs until the child exited. Keep the first 8 MiB
// per stream as evidence while continuously draining anything after that.
async Task DrainLog(Stream source, string destination)
{
    const long maxBytes = 8 * 1024 * 1024;
    await using var file = new FileStream(destination, FileMode.Create, FileAccess.Write,
        FileShare.Read, 65_536, FileOptions.Asynchronous);
    var buffer = new byte[32_768];
    long captured = 0;
    int read;
    while ((read = await source.ReadAsync(buffer.AsMemory())) > 0)
    {
        var keep = (int)Math.Min(read, Math.Max(0, maxBytes - captured));
        if (keep > 0)
        {
            await file.WriteAsync(buffer.AsMemory(0, keep));
            captured += keep;
        }
    }
    if (captured >= maxBytes)
        await file.WriteAsync(Encoding.UTF8.GetBytes("\n[LOG TRUNCATED AT 8 MiB; STREAM FULLY DRAINED]\n"));
}

Process Start(string dll, string label, params string[] extra)
{
    var p = new Process();
    p.StartInfo = new ProcessStartInfo("dotnet") {
        WorkingDirectory = Path.GetDirectoryName(dll)!,
        UseShellExecute = false,
        CreateNoWindow = true,
        RedirectStandardOutput = true,
        RedirectStandardError = true
    };
    p.StartInfo.ArgumentList.Add(dll);
    foreach (var arg in extra) p.StartInfo.ArgumentList.Add(arg);
    if (!p.Start()) throw new InvalidOperationException("Failed to start " + label);
    processes.Add(p);
    logs.Add(DrainLog(p.StandardOutput.BaseStream,
        Path.Combine(output, label + ".stdout.log")));
    logs.Add(DrainLog(p.StandardError.BaseStream,
        Path.Combine(output, label + ".stderr.log")));
    return p;
}

async Task<bool> IsStatus(string url, HttpStatusCode status)
{
    try { using var res = await client.GetAsync(url); return res.StatusCode == status; }
    catch { return false; }
}

async Task WaitFor(string name, Func<Task<bool>> condition, int seconds = 30)
{
    var sw = Stopwatch.StartNew();
    while (sw.Elapsed < TimeSpan.FromSeconds(seconds))
    {
        if (await condition()) return;
        await Task.Delay(350);
    }
    throw new Exception("Timed out: " + name);
}

async Task SetReady(string url, bool ready)
{
    using var res = await client.PostAsync($"{url}/lab/ready/{ready.ToString().ToLowerInvariant()}", null);
    res.EnsureSuccessStatusCode();
}

async Task<int> InFlight(string url)
{
    using var res = await client.GetAsync(url + "/lab/inflight");
    res.EnsureSuccessStatusCode();
    using var json = JsonDocument.Parse(await res.Content.ReadAsStringAsync());
    return json.RootElement.GetProperty("count").GetInt32();
}

void Configure(string policy, int aWeight, int bWeight, bool drainA = false, int slowStartA = 0, bool drainKillA = false, bool riseFall = false, bool backupB = false, bool activeHealth = true, bool passiveHealth = false, string? compoundMode = null, bool responseMatch = false)
{
    var config = new {
        ReverseProxy = new {
            Routes = new Dictionary<string, object> {
                ["api"] = new { ClusterId = "api", Match = new { Path = "/api/{**catch-all}" } },
                ["kill"] = new { ClusterId = "kill", Match = new { Path = "/kill/{**catch-all}" } }
            },
            Clusters = new Dictionary<string, object> {
                ["api"] = new {
                    LoadBalancingPolicy = policy,
                    HealthCheck = new {
                        AvailableDestinationsPolicy = "HealthyAndUnknown",
                        Active = new {
                            Enabled = activeHealth, Interval = "00:00:01", Timeout = "00:00:01",
                            Policy = riseFall ? "RiseFall" : "ConsecutiveFailures", Path = "/health/ready"
                        },
                        Passive = new { Enabled = passiveHealth, Policy = "BoundedTransportFailure", ReactivationPeriod = "00:00:15" }
                    },
                    Metadata = new Dictionary<string,string> {
                        ["ConsecutiveFailuresHealthPolicy.Threshold"] = "1",
                        ["RiseFall.Rise"] = "2",
                        ["RiseFall.Fall"] = "3",
                        ["BoundedTransportFailure.MaxEjectedPercent"] = "50",
                        ["BoundedTransportFailure.MinHealthyRemaining"] = "1",
                        ["BoundedTransportFailure.ConsecutiveFailures"] = "2"
                    },
                    Destinations = new Dictionary<string, object> {
                        ["A"] = new { Address = aUrl + "/", Metadata = new Dictionary<string,string> { ["Weight"] = aWeight.ToString(), ["TrafficState"] = drainA ? "draining" : "active", ["SlowStartSeconds"] = slowStartA.ToString() } },
                        ["B"] = new { Address = bUrl + "/", Metadata = new Dictionary<string,string> { ["Weight"] = bWeight.ToString(), ["TrafficRole"] = backupB ? "backup" : "primary" } }
                    }
                },
                ["kill"] = new { Destinations = new Dictionary<string, object> {
                    ["A"] = new { Address = aUrl + "/", Metadata = new Dictionary<string,string> { ["TrafficState"] = drainKillA ? "draining" : "active" } }
                } }
            }
        }
    };
    var path = Path.Combine(gatewayDir, "lab.json");
    var staged = path + ".next";
    var json = JsonSerializer.SerializeToNode(config, options)!;
    if (compoundMode is not null)
    {
        var metadata = json["ReverseProxy"]!["Clusters"]!["api"]!["Metadata"]!;
        metadata["ADC.Health.CompoundMode"] = compoundMode;
        metadata["ADC.Health.SecondaryPath"] = "/health/secondary";
    }
    if (responseMatch)
    {
        var pool = json["ReverseProxy"]!["Clusters"]!["api"]!;
        pool["HealthCheck"]!["Active"]!["Path"] = "/health/match";
        pool["Metadata"]!["ADC.Health.ExpectedStatus"] = "200";
        pool["Metadata"]!["ADC.Health.ExpectedBodyPrefixBase64"] = "UkVBRFk=";
    }
    File.WriteAllText(staged, json.ToJsonString(options), Encoding.UTF8);
    if (File.Exists(path)) File.Move(staged, path, overwrite: true);
    else File.Move(staged, path);
}

async Task<SampleResult> Sample(int count, int concurrency = 24, int pacingMs = 0)
{
    var nodes = new ConcurrentDictionary<string, int>();
    var codes = new ConcurrentDictionary<int, int>();
    await Parallel.ForEachAsync(Enumerable.Range(0, count),
        new ParallelOptions { MaxDegreeOfParallelism = concurrency }, async (_, _) =>
        {
            if (pacingMs > 0) await Task.Delay(pacingMs);
            try {
                using var response = await client.GetAsync(proxy + "/api/identity");
                codes.AddOrUpdate((int)response.StatusCode, 1, (_, n) => n + 1);
                if (response.IsSuccessStatusCode) {
                    using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
                    var node = json.RootElement.GetProperty("node").GetString() ?? "?";
                    nodes.AddOrUpdate(node, 1, (_, n) => n + 1);
                }
            }
            catch (HttpRequestException) { codes.AddOrUpdate(0, 1, (_, n) => n + 1); }
            catch (TaskCanceledException) { codes.AddOrUpdate(0, 1, (_, n) => n + 1); }
        });
    return new SampleResult(count, nodes.ToDictionary(x => x.Key, x => x.Value),
        codes.ToDictionary(x => x.Key, x => x.Value));
}

void Require(bool okay, string name)
{
    if (!okay) throw new InvalidOperationException("FAIL: " + name);
    Console.WriteLine("PASS: " + name);
}
async Task VerifySharedProductLogger()
{
    using var response = await client.GetAsync(proxy + "/lab/stats");
    response.EnsureSuccessStatusCode();
    using var stats = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
    var root = stats.RootElement;
    Require(root.GetProperty("loggingQueueCapacity").GetInt32() == 1024,
        "soak lab uses 1024-entry shipping product logging queue");
    var dropped = root.GetProperty("loggingDroppedTotal").GetInt64();
    Require(dropped == root.GetProperty("loggingDroppedLowPriorityTotal").GetInt64()
                   + root.GetProperty("loggingDroppedHighPriorityTotal").GetInt64(),
        "soak lab logging counters reconcile by severity");
    _ = root.GetProperty("loggingWriteErrorsTotal").GetInt64();
    Record("shared-logging-observability", new { dropped, queueBound = 1024 });
}

void Record(string name, object details)
{
    stages.Add(new { name, details, utc = DateTimeOffset.UtcNow });
    Console.WriteLine("PASS STAGE: " + name);
}
async Task<bool> RoutesOnly(string node)
{
    // Two independent batches avoid accidental success from an 80%-weighted
    // destination before the asynchronous active health probe settles.
    var first = await Sample(80, 12);
    if (first.Success != 80 || first.Nodes.GetValueOrDefault(node) != 80) return false;
    await Task.Delay(300);
    var second = await Sample(80, 12);
    return second.Success == 80 && second.Nodes.GetValueOrDefault(node) == 80;
}

void CheckRendezvous()
{
    var oldIds = new[] { "A", "B", "C" };
    var newIds = new[] { "A", "B" };
    var moved = 0;
    var assignedRemoved = 0;
    for (var i = 0; i < 5000; i++)
    {
        var key = "client-" + i;
        var before = oldIds[LoadBalancingCore.PickRendezvousIndex(key, oldIds, new[] {1,1,1})];
        var after = newIds[LoadBalancingCore.PickRendezvousIndex(key, newIds, new[] {1,1})];
        if (before == "C") assignedRemoved++;
        if (before != after) {
            moved++;
            if (before != "C") throw new InvalidOperationException("Surviving client moved unexpectedly: " + key);
        }
    }
    Require(moved == assignedRemoved && moved is >= 1200 and <= 2100,
        "consistent hashing moves only removed node's clients");
    Record("rendezvous-remapping", new { moved, total = 5000 });
}

// The existing L7 acceptance step opts into this diagnostic explicitly. Other
// Acceptance invocations in the same workflow (soak/counter rigs) stay untouched.
if (string.Equals(Environment.GetEnvironmentVariable("GATEWAYLAB_RUN_OTEL_DIAGNOSTIC"), "1",
        StringComparison.Ordinal))
{
    var python = OperatingSystem.IsWindows() ? "python" : "python3";
    var diagnostic = new ProcessStartInfo(python)
    {
        WorkingDirectory = repo,
        UseShellExecute = false,
        RedirectStandardOutput = true,
        RedirectStandardError = true
    };
    diagnostic.ArgumentList.Add(Path.Combine(repo, "tests", "L7", "measure_gatewaylab_otel.py"));
    diagnostic.Environment["GATEWAYLAB_OTEL_EVIDENCE_DIR"] =
        Path.Combine(output, "gatewaylab-otel-evidence");
    using var diagnosticProcess = Process.Start(diagnostic)
        ?? throw new InvalidOperationException("Could not start the GatewayLab OTLP diagnostic");
    var diagnosticStdout = diagnosticProcess.StandardOutput.ReadToEndAsync();
    var diagnosticStderr = diagnosticProcess.StandardError.ReadToEndAsync();
    await diagnosticProcess.WaitForExitAsync();
    Console.WriteLine(await diagnosticStdout);
    var diagnosticError = await diagnosticStderr;
    if (!string.IsNullOrWhiteSpace(diagnosticError)) Console.Error.WriteLine(diagnosticError);
    if (diagnosticProcess.ExitCode != 0)
        throw new InvalidOperationException($"GatewayLab OTLP diagnostic failed ({diagnosticProcess.ExitCode})");
}

var passed = false;
try
{
    Require(File.Exists(backDll) && File.Exists(gateDll), "both compiled binaries exist");
    if (holdForExternalLoad)
    {
        Configure("WeightedRandom", 70, 30);
        _ = Start(backDll, "load-A", "18081", "A");
        _ = Start(backDll, "load-B", "18082", "B");
        await WaitFor("load backend A", () => IsStatus(aUrl + "/health/ready", HttpStatusCode.OK));
        await WaitFor("load backend B", () => IsStatus(bUrl + "/health/ready", HttpStatusCode.OK));
        _ = Start(gateDll, "load-gateway");
        await WaitFor("load proxy", () => IsStatus(proxy + "/lab/ping", HttpStatusCode.OK));
        await VerifySharedProductLogger();
        Console.WriteLine("LOAD_RIG_READY");
        var holdMinutes = args.Length >= 3 && int.TryParse(args[2], out var minutes)
            ? Math.Clamp(minutes, 1, 320) : 4;
        Console.WriteLine($"LOAD_RIG_HOLD_MINUTES={holdMinutes}");
        await Task.Delay(TimeSpan.FromMinutes(holdMinutes));
        return 0;
    }
    // HealthyAndUnknown intentionally exposes bootstrap candidates. The
    // PrimaryBackup selector must still fail closed until an active check has
    // succeeded, even when both HTTP backends are already reachable.
    Configure("PrimaryBackup", 80, 20, backupB: true, activeHealth: false);
    var backendA = Start(backDll, "backend-A", "18081", "A");
    _ = Start(backDll, "backend-B", "18082", "B");
    await WaitFor("backend A", () => IsStatus(aUrl + "/health/ready", HttpStatusCode.OK));
    await WaitFor("backend B", () => IsStatus(bUrl + "/health/ready", HttpStatusCode.OK));
    _ = Start(gateDll, "gateway");
    await WaitFor("gateway", () => IsStatus(proxy + "/lab/ping", HttpStatusCode.OK));
    await WaitFor("unknown active health fails closed", () =>
        IsStatus(proxy + "/api/identity", HttpStatusCode.ServiceUnavailable));
    Record("primary-backup-unknown-fails-closed", new { status = 503, activeChecks = false });
    Configure("WeightedRandom", 80, 20);
    await WaitFor("initial weighted route recovers after active checks enable",
        () => IsStatus(proxy + "/api/identity", HttpStatusCode.OK));
    await VerifySharedProductLogger();
    // Acceptance trusts only a loopback ephemeral certificate. This is NOT
    // production chain validation and is deliberately confined to the lab.
    using (var labTls = new HttpClient(new HttpClientHandler
    {
        UseProxy = false, // Never route a loopback TLS lab call via environment HTTPS_PROXY
        ServerCertificateCustomValidationCallback = (_, certificate, _, _) =>
            certificate is not null &&
            certificate.Subject.Contains("CN=localhost", StringComparison.Ordinal) &&
            certificate.NotAfter.ToUniversalTime() > DateTime.UtcNow
    }))
    {
        using var tlsReply = await labTls.GetAsync("https://127.0.0.1:18443/api/identity");
        Require(tlsReply.IsSuccessStatusCode, "real HTTPS termination through YARP works");
    }
    Record("loopback-tls-termination", new { port = 18443, trust = "ephemeral localhost lab certificate only" });
    await Task.Delay(2500);

    var weighted = await Sample(4000);
    Require(weighted.Success == 4000, "4,000 weighted HTTP requests succeeded");
    var aPercent = 100.0 * weighted.Nodes.GetValueOrDefault("A") / 4000;
    Require(aPercent is >= 75 and <= 85, $"80:20 ratio in tolerance: A={aPercent:F2}%");
    Record("weighted-80-20", new { aPercent, weighted });

    Configure("RoundRobin", 1, 1, compoundMode: "AND");
    await WaitFor("compound AND initially distributes to both healthy origins", async () =>
    {
        var result = await Sample(40, 1);
        return result.Success == 40 && result.Nodes.ContainsKey("A") && result.Nodes.ContainsKey("B");
    });
    using (var changed = await client.PostAsync(aUrl + "/lab/secondary/false", null))
        changed.EnsureSuccessStatusCode();
    await WaitFor("compound AND removes A on secondary HTTP failure", () => RoutesOnly("B"));
    using (var changed = await client.PostAsync(bUrl + "/lab/secondary/false", null))
        changed.EnsureSuccessStatusCode();
    await WaitFor("compound AND fails closed when both secondary checks fail",
        () => IsStatus(proxy + "/api/identity", HttpStatusCode.ServiceUnavailable));
    Configure("RoundRobin", 1, 1, compoundMode: "OR");
    await WaitFor("compound OR recovers from primary HTTP success on both origins", async () =>
    {
        var result = await Sample(40, 1);
        return result.Success == 40 && result.Nodes.ContainsKey("A") && result.Nodes.ContainsKey("B");
    });
    await SetReady(aUrl, false);
    await WaitFor("compound OR excludes A when both HTTP checks fail", () => RoutesOnly("B"));
    await SetReady(aUrl, true);
    using (var changed = await client.PostAsync(aUrl + "/lab/secondary/true", null))
        changed.EnsureSuccessStatusCode();
    using (var changed = await client.PostAsync(bUrl + "/lab/secondary/true", null))
        changed.EnsureSuccessStatusCode();
    Configure("RoundRobin", 1, 1, compoundMode: "AND");
    await WaitFor("compound AND recovery after new configuration generation", async () =>
    {
        var result = await Sample(40, 1);
        return result.Success == 40 && result.Nodes.ContainsKey("A") && result.Nodes.ContainsKey("B");
    });
    Record("compound-active-health", new { andFailover = true, allDown503 = true, orRecovery = true, generationRecovery = true });

    Configure("RoundRobin", 1, 1, responseMatch: true);
    await WaitFor("HTTP response match admits both origins", async () =>
    {
        var result = await Sample(40, 1);
        return result.Success == 40 && result.Nodes.ContainsKey("A") && result.Nodes.ContainsKey("B");
    });
    async Task SetMatch(string url,string mode)
    {
        using var response = await client.PostAsync(url + "/lab/match/" + mode,null);
        response.EnsureSuccessStatusCode();
    }
    await SetMatch(aUrl,"wrong-status");
    await WaitFor("HTTP exact 200 excludes otherwise successful 202", () => RoutesOnly("B"));
    await SetMatch(bUrl,"wrong-body");
    await WaitFor("HTTP 200 with wrong prefix fails closed", () => IsStatus(proxy + "/api/identity",HttpStatusCode.ServiceUnavailable));
    await SetMatch(aUrl,"short-body");
    // Repeated probe cycles must not interpret a truncated prefix as a success.
    await Task.Delay(2500);
    Require(await IsStatus(proxy + "/api/identity",HttpStatusCode.ServiceUnavailable),"short response prefix refused");
    await SetMatch(aUrl,"ready");
    await WaitFor("HTTP response matching recovers A", () => RoutesOnly("A"));
    await SetMatch(bUrl,"ready");
    await WaitFor("HTTP response matching recovers both", async () =>
    {
        var result = await Sample(40, 1);
        return result.Success == 40 && result.Nodes.ContainsKey("A") && result.Nodes.ContainsKey("B");
    });
    Record("http-response-matching",new { exactStatus = true, wrongPrefixRefused = true, shortPrefixRefused = true, recovery = true });

    Configure("WeightedRoundRobin", 3, 1);
    await Task.Delay(2500);
    var weightedRotation = await Sample(400, 1);
    Require(weightedRotation.Success == 400 && weightedRotation.Nodes.GetValueOrDefault("A") == 300,
        "weighted HTTP round robin gives exact 3:1 ratio across complete cycles");
    Configure("WeightedRoundRobin", 3, 1, drainA: true);
    await Task.Delay(1600);
    Require(await RoutesOnly("B"), "weighted round robin excludes draining destinations");
    Record("weighted-round-robin", weightedRotation);
    Configure("FastestResponse", 1, 1);
    await Task.Delay(2500);
    var fastResponses = 0;
    var fastestWarmup = new Dictionary<string, int>();
    var fastestMeasured = new Dictionary<string, int>();
    for (var i = 0; i < 160; i++)
    {
        using var reply = await client.GetAsync(proxy + "/api/latency");
        Require(reply.IsSuccessStatusCode, "fastest response real HTTP request");
        using var result = JsonDocument.Parse(await reply.Content.ReadAsStringAsync());
        var node = result.RootElement.GetProperty("node").GetString()!;
        var counts = i < 80 ? fastestWarmup : fastestMeasured;
        counts[node] = counts.GetValueOrDefault(node) + 1;
        if (node == "B" && i >= 80) fastResponses++;
    }
    Record("fastest-response-distribution", new { fastestWarmup, fastestMeasured, fastResponses });
    Require(fastestWarmup.ContainsKey("A") && fastestWarmup.ContainsKey("B"),
        "fastest response explores both healthy origins during warmup");
    Require(fastResponses >= 60, "fastest response favors measured faster backend after warmup");
    Configure("FastestResponse", 1, 1, drainA: true);
    await Task.Delay(1600);
    Require(await RoutesOnly("B"), "fastest response excludes drained backend");
    Record("fastest-response", new { fastResponses, measuredRequests = 80 });
    Configure("Adaptive", 1, 1);
    await Task.Delay(2500);
    var adaptiveFastResponses=0;
    var adaptiveWarmup = new Dictionary<string, int>();
    var adaptiveMeasured = new Dictionary<string, int>();
    for(var i=0;i<160;i++)
    {
        using var reply=await client.GetAsync(proxy+"/api/latency");
        Require(reply.IsSuccessStatusCode,"adaptive real HTTP request");
        using var result=JsonDocument.Parse(await reply.Content.ReadAsStringAsync());
        var node=result.RootElement.GetProperty("node").GetString()!;
        var counts=i<80 ? adaptiveWarmup : adaptiveMeasured;
        counts[node]=counts.GetValueOrDefault(node)+1;
        if(i>=80&&node=="B")adaptiveFastResponses++;
    }
    Record("adaptive-http-distribution", new { adaptiveWarmup, adaptiveMeasured, adaptiveFastResponses });
    Require(adaptiveWarmup.ContainsKey("A") && adaptiveWarmup.ContainsKey("B"),
        "adaptive HTTP explores both healthy origins during warmup");
    Require(adaptiveFastResponses>=60,"adaptive HTTP favors measured faster backend at equal capacity");
    Configure("Adaptive", 1, 1, drainA:true);
    await Task.Delay(1600);
    Require(await RoutesOnly("B"),"adaptive HTTP excludes drained backend");
    Record("adaptive-http",new { adaptiveFastResponses, measuredRequests=80 });
    Configure("WeightedLeastRequests", 1, 1);
    await Task.Delay(2500);
    var heldWeightedRequest = client.GetAsync(proxy + "/api/hold");
    await WaitFor("weighted least request holds one actual backend", async () =>
        (await InFlight(aUrl)) + (await InFlight(bUrl)) == 1);
    var heldNode = await InFlight(aUrl) > 0 ? "A" : "B";
    var otherNode = heldNode == "A" ? "B" : "A";
    using (var lessBusyReply = await client.GetAsync(proxy + "/api/identity"))
    {
        lessBusyReply.EnsureSuccessStatusCode();
        using var lessBusyBody = JsonDocument.Parse(await lessBusyReply.Content.ReadAsStringAsync());
        Require(lessBusyBody.RootElement.GetProperty("node").GetString() == otherNode,
            "weighted least requests selects the idle equal-capacity backend");
        Require(!heldWeightedRequest.IsCompleted, "selection occurred while original request remained in flight");
    }
    using (var heldReply = await heldWeightedRequest)
        Require(heldReply.IsSuccessStatusCode, "weighted least requests preserves original request");
    Configure("WeightedLeastRequests", 80, 20, drainA: true);
    await Task.Delay(1600);
    Require(await RoutesOnly("B"), "weighted least requests excludes drained higher-weight destination");
    Record("weighted-least-requests", new { heldNode, otherNode, drained = true });
    Configure("WeightedRandom", 80, 20, drainA: true);
    await Task.Delay(1600);
    var drained = await Sample(300);
    Require(drained.Success == 300 && drained.Nodes.GetValueOrDefault("B") == 300,
        "drained A receives no NEW requests");
    Record("drain-new-requests", drained);
    Configure("WeightedRandom", 80, 20);
    await Task.Delay(1600);
    var backFromDrain = await Sample(400);
    Require(backFromDrain.Success == 400 && backFromDrain.Nodes.ContainsKey("A"), "un-drained A re-enters pool");
    Record("drain-restore", backFromDrain);

    var longRequest = client.GetAsync(proxy + "/kill/slow");
    await WaitFor("in-flight request begins on A", async () => await InFlight(aUrl) > 0);
    Configure("WeightedRandom", 80, 20, drainKillA: true);
    await Task.Delay(1700);
    using (var refused = await client.GetAsync(proxy + "/kill/slow"))
        Require(refused.StatusCode == HttpStatusCode.ServiceUnavailable,
            "draining blocks NEW requests even while an existing one remains in flight");
    using (var completed = await longRequest)
        Require(completed.IsSuccessStatusCode, "previously forwarded request completes during drain");
    Record("inflight-preserved-during-drain", new { completed = true, newTraffic = 503 });
    Configure("WeightedRandom", 80, 20);
    await Task.Delay(1600);
    Configure("WeightedRandom", 80, 20, slowStartA: 10);
    await Task.Delay(1500);
    var early = await Sample(500);
    Require(early.Success == 500 && early.Nodes.GetValueOrDefault("A") < 350,
        "slow-start limits fresh A during warmup");
    await Task.Delay(10500);
    var late = await Sample(1000);
    var lateAPercent = 100.0 * late.Nodes.GetValueOrDefault("A") / 1000;
    Require(late.Success == 1000 && lateAPercent is >= 72 and <= 88,
        $"slow-start returns to 80 percent A: {lateAPercent:F2}%");
    Record("slow-start", new { early, lateAPercent });

    // No customer traffic after recovery: autonomous observation must start
    // a NEW ramp when YARP marks A healthy, even during the idle interval.
    await SetReady(aUrl, false);
    await WaitFor("slow-start A failed", () => RoutesOnly("B"));
    await Task.Delay(1700);
    await SetReady(aUrl, true);
    await Task.Delay(3200); // active probe and observer poll without proxy requests
    var idleRecovery = await Sample(400);
    Require(idleRecovery.Success == 400 &&
            idleRecovery.Nodes.GetValueOrDefault("A") > 0 &&
            idleRecovery.Nodes.GetValueOrDefault("A") < 320,
        "idle health recovery restarts weighted warmup before client traffic");
    Record("idle-recovery-warmup", idleRecovery);


    Configure("SourceIpHash", 80, 20);
    await Task.Delay(2500);
    var sticky = await Sample(300);
    Require(sticky.Success == 300 && sticky.Nodes.Count == 1,
        "same TCP client IP remains on one backend for 300 requests");
    Record("source-ip-affinity", sticky);
    CheckRendezvous();

    Configure("WeightedRandom", 80, 20);
    await Task.Delay(2500);
    var ongoing = Sample(5000, concurrency: 12, pacingMs: 12);
    await Task.Delay(1100);
    Configure("WeightedRandom", 20, 80);
    var during = await ongoing;
    Require(during.Success == 5000, "5,000 requests succeeded during config hot reload");
    Record("hot-reload-under-load", during);
    await Task.Delay(2500);
    var reversed = await Sample(3000);
    Require(reversed.Success == 3000, "3,000 requests succeeded after weight change");
    var bPercent = 100.0 * reversed.Nodes.GetValueOrDefault("B") / 3000;
    Require(bPercent is >= 75 and <= 85, $"20:80 ratio in tolerance: B={bPercent:F2}%");
    Record("weighted-20-80", new { bPercent, reversed });

    await SetReady(aUrl, false);
    await WaitFor("A becomes unhealthy", () => RoutesOnly("B"));
    var failedOver = await Sample(150);
    Require(failedOver.Success == 150 && failedOver.Nodes.GetValueOrDefault("B") == 150,
        "unhealthy A removed from traffic selection");
    Record("health-failover", failedOver);
    await SetReady(aUrl, true);
    await WaitFor("A recovery", async () => (await Sample(100)).Nodes.ContainsKey("A"));
    Record("health-recovery", new { recovered = true });

    // The policy sees actual YARP active HTTP probe results.
    Configure("WeightedRandom", 80, 20, riseFall: true);
    await Task.Delay(2500);
    await SetReady(aUrl, false);
    await WaitFor("RiseFall removes A after sustained failures", () => RoutesOnly("B"));
    var riseFallDown = await Sample(100);
    Require(riseFallDown.Success == 100 && riseFallDown.Nodes.GetValueOrDefault("A") == 0,
        "RiseFall excludes unhealthy destination");
    await SetReady(aUrl, true);
    await WaitFor("RiseFall returns A after consecutive successes", async () =>
        (await Sample(100)).Nodes.ContainsKey("A"));
    Record("rise-fall-active-health", new { rise = 2, fall = 3 });

    // HAProxy-inspired first-backup behavior is entirely opt-in. The existing
    // WeightedRandom/SourceIpHash policies must keep their original behavior.
    Configure("PrimaryBackup", 80, 20, backupB: true);
    await WaitFor("primary selected while healthy", () => RoutesOnly("A"), 25);
    Record("primary-backup-primary", new { policy = "PrimaryBackup", primary = "A", backup = "B" });
    Configure("PrimaryBackup", 80, 20, drainA: true, backupB: true);
    await WaitFor("drained primary excluded and healthy standby selected", () => RoutesOnly("B"), 25);
    Record("primary-backup-drain", new { drainedPrimary = "A", selectedBackup = "B" });
    Configure("PrimaryBackup", 80, 20, backupB: true);
    await WaitFor("restored primary preferred before failure", () => RoutesOnly("A"), 25);
    await SetReady(aUrl, false);
    await WaitFor("primary unhealthy triggers standby", () => RoutesOnly("B"), 30);
    var standbyTraffic = await Sample(120);
    Require(standbyTraffic.Success == 120 && standbyTraffic.Nodes.Count == 1 &&
        standbyTraffic.Nodes.ContainsKey("B"), "backup B alone serves requests during primary A failure");
    Record("primary-backup-failover", new { backup = "B", requests = 120, failures = 0 });
    await SetReady(bUrl, false);
    await WaitFor("both primary and backup down fail closed",
        () => IsStatus(proxy + "/api/identity", HttpStatusCode.ServiceUnavailable), 30);
    await SetReady(aUrl, true);
    await SetReady(bUrl, true);
    await WaitFor("recovered primary receives traffic before backup", () => RoutesOnly("A"), 30);
    Record("primary-backup-recovery", new { restoredPrimary = "A", backupStayedIdle = true });
    Configure("WeightedRandom", 80, 20);
    await Task.Delay(2500);

    await SetReady(aUrl, false);
    await SetReady(bUrl, false);
    await WaitFor("both unavailable -> 503", () => IsStatus(proxy + "/api/identity", HttpStatusCode.ServiceUnavailable));
    Record("all-backends-down", new { status = 503 });
    await SetReady(aUrl, true);
    await SetReady(bUrl, true);
    await WaitFor("both recovered", async () => (await Sample(100)).Nodes.Count == 2);

    Configure("WeightedRandom", 80, 20, activeHealth: false, passiveHealth: true);
    var slow = client.GetAsync(proxy + "/kill/slow");
    await WaitFor("slow request started", async () => await InFlight(aUrl) > 0, 10);
    backendA.Kill(entireProcessTree: true);
    await backendA.WaitForExitAsync();
    var falselySucceeded = false;
    try { using var r = await slow; falselySucceeded = r.IsSuccessStatusCode; }
    catch (Exception e) when (e is HttpRequestException or TaskCanceledException or IOException) { }
    Require(!falselySucceeded, "interrupted mid-request transaction did not report success");
    await WaitFor("backend B serves after process loss", () => RoutesOnly("B"));
    Record("bounded-passive-transport-failover", new { backup = "B", activeChecksEnabled = false, consecutiveFailures = 2, maxEjectedPercent = 50, minHealthyRemaining = 1, automaticRetries = 0 });
    Record("mid-request-backend-death", new { interrupted = true });
    _ = Start(backDll, "backend-A-restarted", "18081", "A");
    await WaitFor("A restarted", () => IsStatus(aUrl + "/health/ready", HttpStatusCode.OK));
    await WaitFor("A returned to YARP pool", async () => (await Sample(100)).Nodes.ContainsKey("A"));
    Record("backend-process-recovery", new { recovered = true, passiveReactivationSeconds = 15 });
    passed = true;
    Console.WriteLine("ALL L7 ACCEPTANCE TESTS PASSED");
}
catch (Exception error)
{
    Console.Error.WriteLine("L7 ACCEPTANCE FAILED: " + error);
    stages.Add(new { name = "failure", error = error.ToString(), utc = DateTimeOffset.UtcNow });
}
finally
{
    foreach (var p in processes.AsEnumerable().Reverse())
    {
        try { if (!p.HasExited) p.Kill(entireProcessTree: true); p.WaitForExit(6000); }
        catch (Exception e) { Console.Error.WriteLine("Cleanup warning: " + e.Message); }
    }
    try { await Task.WhenAll(logs); } catch {}
    File.WriteAllText(Path.Combine(output, "lab-results.json"),
        JsonSerializer.Serialize(new { passed, stages, completedAt = DateTimeOffset.UtcNow }, options));
}
return passed ? 0 : 1;

record SampleResult(int Requested, Dictionary<string, int> Nodes, Dictionary<int, int> HttpCodes)
{
    [JsonIgnore] public int Success => Nodes.Values.Sum();
}
