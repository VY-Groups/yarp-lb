using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

#if GATEWAYCORE_RELEASE_PACKAGE
if(CommercialReleaseIntegrity.VerifyOrExit(args,out var releaseExit))return releaseExit;
#endif
#if GATEWAYCORE_COMMERCIAL
if(AdcRoleLicense.HasWindowsIdentityJob("l4"))
{
    try{return await AdcRoleLicense.RunWindowsIdentityJob("l4");}
    catch(Exception ex){Console.Error.WriteLine("ADC SCM identity job refused: "+ex.GetType().Name);return 78;}
}
if(AdcRoleLicense.HasWindowsJob("l4"))
{
    try{return await AdcRoleLicense.RunWindowsJob("l4");}
    catch(Exception ex){Console.Error.WriteLine("ADC SCM role job refused: "+ex.GetType().Name);return 78;}
}
if(args.Length>0&&args[0]=="--adc-role-identity")
{
    try{return AdcRoleLicense.RunDeploymentIdentity(args,"l4");}
    catch(Exception ex){Console.Error.WriteLine("ADC role identity refused: "+ex.GetType().Name);return 78;}
}
if(args.Length>0&&args[0]=="--adc-role-license")
{
    try{return AdcRoleLicense.Run(args,"l4");}
    catch(Exception ex){Console.Error.WriteLine("ADC role licensing refused: "+ex.GetType().Name);return 78;}
}
if(args.Length>0&&args[0]=="--adc-role-health")
{
    try
    {
        if(args.Length!=2)throw new InvalidDataException("Expected licensed health scope.");
        return AdcRoleLicense.ReadL4Health(args[1]);
    }
    catch(Exception ex){Console.Error.WriteLine("ADC role health refused: "+ex.GetType().Name);return 78;}
}
if(EngineLicenseGate.Command(args,out var licenseExit))return licenseExit;
var managedScope=AdcRoleLicense.RequireManagedL4(args);
using var engineLicense=EngineLicenseGate.Start("l4");
if(managedScope is not null&&!engineLicense.AllowsManagedScope(managedScope))
    throw new InvalidOperationException("Managed L4 licensed scope differs.");
#else
if(args.Length>0&&args[0]=="--adc-role-identity")return 78;
#endif
// Separate experimental L4 engine. Not YARP or an ASP.NET HTTP route.
if (args.Length != 1 || !File.Exists(args[0]))
{
    Console.Error.WriteLine("Usage: dotnet L4Proxy.dll <absolute path to JSON config>");
    return 64;
}
using var stop = new CancellationTokenSource();
await using var windowsService = await WindowsL4ServiceHost.StartIfServiceAsync(stop);
var configurationBytes = File.ReadAllBytes(args[0]);
using var configurationReader = new StreamReader(new MemoryStream(configurationBytes), detectEncodingFromByteOrderMarks: true);
var configurationText = configurationReader.ReadToEnd();
using (var parsedConfiguration = JsonDocument.Parse(configurationText))
    if (!L4TcpApplicationMonitor.HasCanonicalProperties(parsedConfiguration.RootElement) ||
        !L4MonitorProfileRegistry.Validate(parsedConfiguration.RootElement))
        throw new InvalidDataException("Invalid TCP application probe or linked monitor profile.");
var config = JsonSerializer.Deserialize<L4Config>(configurationText, new JsonSerializerOptions
{
    PropertyNameCaseInsensitive = true
}) ?? throw new InvalidDataException("Missing L4 config");
var listeners = config.Tcp.Concat(config.Udp).ToArray();
if (listeners.Length == 0 || listeners.Length > 20)
    throw new InvalidDataException("Expect 1..20 TCP/UDP listeners");
var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
foreach (var listener in listeners)
{
    if (!names.Add(listener.Name) || string.IsNullOrWhiteSpace(listener.Name) ||
        listener.ListenPort is < 1025 or > 65535 ||
        !IPAddress.TryParse(listener.ListenHost, out var bind) ||
        bind.AddressFamily != AddressFamily.InterNetwork ||
        (!config.AllowNonLoopbackListeners && !IPAddress.IsLoopback(bind)) ||
        listener.Backends is not { Length: > 0 and <= 16 } ||
        listener.TcpMaxConnections is < 1 or > 4096 ||
        listener.UdpMaxSessions is < 1 or > 4096 ||
        listener.TcpIdleTimeoutSeconds is < 1 or > 3600 ||
        listener.UdpIdleTimeoutSeconds is < 1 or > 3600 ||
        listener.ProbeIntervalSeconds is < 1 or > 60 ||
        listener.UdpProbeIntervalSeconds is < 1 or > 60 ||
        ((listener.UdpProbePayload is null) != (listener.UdpProbeExpectedResponse is null)) ||
        (listener.UdpProbePayload is { } probePayload && Encoding.UTF8.GetByteCount(probePayload) is < 1 or > 512) ||
        (listener.UdpProbeExpectedResponse is { } probeResponse && Encoding.UTF8.GetByteCount(probeResponse) is < 1 or > 512) ||
        listener.BalancingPolicy is not ("RoundRobin" or "WeightedRoundRobin" or "WeightedRandom" or "SourceIpHash" or "WeightedLeastConnections" or "PrimaryBackup" or "FastestResponse" or "Adaptive") ||
        (config.Udp.Contains(listener) && listener.BalancingPolicy == "WeightedLeastConnections") ||
        listener.Backends.Any(b => b.Weight is < 1 or > 100 || b.MaxActiveFlows is < 0 or > 4096 || b.Port is < 1 or > 65535 ||
            !IPAddress.TryParse(b.Host, out var ip) ||
            ip.AddressFamily != AddressFamily.InterNetwork))
        throw new InvalidDataException($"Invalid listener {listener.Name}; addresses must be IPv4 literals and public binds require explicit opt-in.");
    if (listener.HasTcpApplicationProbe &&
        (!config.Tcp.Contains(listener) || listener.SendProxyProtocolV1 ||
         listener.UdpProbePayload is not null || listener.UdpProbeExpectedResponse is not null ||
         !L4TcpApplicationMonitor.TryCreate(listener.TcpApplicationProbe, out _)))
        throw new InvalidDataException("Invalid or conflicting TCP application probe.");
    if (listener.UdpDnsProbe is not null &&
        (!config.Udp.Contains(listener) || listener.UdpProbePayload is not null ||
         listener.UdpProbeExpectedResponse is not null || !L4DnsMonitor.TryCreate(listener.UdpDnsProbe, out _)))
        throw new InvalidDataException("Invalid or conflicting UDP DNS probe.");
    if (((listener.BalancingPolicy is "SourceIpHash" or "PrimaryBackup" or "FastestResponse" or "Adaptive") ||
         listener.Backends.Any(b=>b.MaxActiveFlows>0)) &&
        listener.Backends.Select(b => new IPEndPoint(IPAddress.Parse(b.Host), b.Port)).Distinct().Count() != listener.Backends.Length)
        throw new InvalidDataException("Selected policy requires distinct backend endpoints.");
    if (listener.Backends.Any(b => b.Priority is < 0 or > 15 ||
        (listener.BalancingPolicy != "PrimaryBackup" && b.Priority != 0)))
        throw new InvalidDataException("Priority must be 0..15 and requires PrimaryBackup.");
    if (listener.SlowStartSeconds is < 0 or > 600 ||
        (listener.SlowStartSeconds != 0 && !L4LatencySample.Uses(listener.BalancingPolicy)))
        throw new InvalidDataException("SlowStartSeconds must be 0..600 and requires a latency policy.");
    if (listener.RequireSharedPersistence && listener.BalancingPolicy != "SourceIpHash")
        throw new InvalidDataException("Required shared persistence requires SourceIpHash.");
    if ((listener.RequireSharedPersistence || listener.BalancingPolicy == "PrimaryBackup" || L4LatencySample.Uses(listener.BalancingPolicy)) &&
        config.Udp.Contains(listener) &&
        (listener.UdpDnsProbe is null && (string.IsNullOrWhiteSpace(listener.UdpProbePayload) || string.IsNullOrWhiteSpace(listener.UdpProbeExpectedResponse))))
        throw new InvalidDataException("UDP priority and latency policies require application probes.");
}
var plan = AdcListenerPlan.ReadFromEnvironment();
if (plan is not null)
    plan.RequireExact(config.Tcp.Select(x => new AdcListenerPlan.Entry(x.Name,x.ListenHost,x.ListenPort,"TCP"))
        .Concat(config.Udp.Select(x => new AdcListenerPlan.Entry(x.Name,x.ListenHost,x.ListenPort,"UDP"))), true);
var managedNativePersistence = false;
#if GATEWAYCORE_COMMERCIAL
managedNativePersistence = managedScope is not null;
#endif
using var sharedPersistence = L4SharedPersistence.FromFile(
    Environment.GetEnvironmentVariable("GATEWAY_L4_PERSISTENCE_FILE"),
    Environment.GetEnvironmentVariable("GATEWAY_L4_PERSISTENCE_SHA256"), configurationBytes, config, managedNativePersistence);
// Bind every socket before starting any forwarding loop. A failed bind disposes
// all earlier reservations and never publishes partial engine readiness.
using var reserved = new L4SocketReservations();
foreach (var tcp in config.Tcp) reserved.ReserveTcp(tcp);
foreach (var udp in config.Udp) reserved.ReserveUdp(udp);
Console.CancelKeyPress += (_, e) => { e.Cancel = true; stop.Cancel(); };
using var sigterm = OperatingSystem.IsLinux()
    ? PosixSignalRegistration.Create(PosixSignal.SIGTERM, e => { e.Cancel = true; stop.Cancel(); })
    : null;
using var forceTcpStop = new CancellationTokenSource();
#if GATEWAYCORE_COMMERCIAL
// A single watchdog cancels all in-flight TCP/UDP work, including idle or
// blocked socket reads, on feature loss. An explicit restart is required
// after recovery; existing connections must never resume on a new license.
var entitlementLost=0;
var licenseWatch=WatchEntitlement();
async Task WatchEntitlement()
{
    using var timer=new PeriodicTimer(TimeSpan.FromMilliseconds(100));
    try
    {
        while(await timer.WaitForNextTickAsync(stop.Token))
        {
            if(engineLicense.Allows("l4")&&(managedScope is null||engineLicense.AllowsManagedScope(managedScope)))continue;
            Interlocked.Exchange(ref entitlementLost,1);
            Console.Error.WriteLine("L4_ENTITLEMENT_LOST: terminating established flows and listeners");
            forceTcpStop.Cancel();
            stop.Cancel();
            return;
        }
    }
    catch(OperationCanceledException) when(stop.IsCancellationRequested){}
}
#endif
var activeTcp = new ConcurrentDictionary<long, Task>();
long nextTcp = 0;
L4ProbeEvidence? health = null;
#if GATEWAYCORE_COMMERCIAL
// Keep this diagnostic inside the already validated role-private state.
// Neither the Gateway role nor an unauthenticated network caller can read it.
if (managedScope is not null)
    health = new L4ProbeEvidence(Path.GetDirectoryName(AdcRoleLicense.DirectoryFor("l4"))!,
        Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(configurationBytes)), config,sharedPersistence);
#endif
var loops = new List<Task>();
foreach (var tcp in config.Tcp)
    loops.Add(RunTcp(tcp, reserved.Tcp[tcp.Name], stop.Token));
foreach (var udp in config.Udp)
    loops.Add(RunUdp(udp, reserved.Udp[udp.Name], stop.Token));
var healthPublisher = health?.Publish(stop.Token) ?? Task.CompletedTask;
try
{
    // A listener can fail during bind or later while other listeners are
    // still running. Waiting for all before signalling stop would hang the
    // process in a partially available state.
    if (!loops.Any(loop => loop.IsCompleted))
        Console.WriteLine($"L4_ENGINE_READY TCP={config.Tcp.Length} UDP={config.Udp.Length}; version 0.1 experimental");
    await Task.WhenAny(loops);
    var requestedStop = stop.IsCancellationRequested;
    stop.Cancel();
    await Task.WhenAll(loops);
    if (!requestedStop)
        throw new InvalidOperationException("L4 listener exited unexpectedly");
}
catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
finally
{
    // Existing TCP streams may finish before forceful process exit.
    var all = Task.WhenAll(activeTcp.Values.ToArray());
    if (await Task.WhenAny(all, Task.Delay(TimeSpan.FromSeconds(5))) != all)
    {
        forceTcpStop.Cancel();
        await Task.WhenAny(all, Task.Delay(TimeSpan.FromSeconds(2)));
    }
    if (all.IsCompleted) await all;
    stop.Cancel();
    await healthPublisher;
#if GATEWAYCORE_COMMERCIAL
    stop.Cancel();
    await licenseWatch;
#endif
}
#if GATEWAYCORE_COMMERCIAL
return Volatile.Read(ref entitlementLost)!=0?78:0;
#else
return 0;
#endif

async Task RunTcp(L4Listener cfg, TcpListener listener, CancellationToken token)
{
    Console.WriteLine($"L4_TCP_READY {cfg.Name} {cfg.ListenHost}:{cfg.ListenPort}");
    long cursor = -1;
    int admitted = 0;
    long rejected = 0;
    var targets = cfg.Backends.Select(b => new TcpTarget(b)
        { Healthy = cfg.HasTcpApplicationProbe || sharedPersistence?.Applies(cfg) == true || cfg.BalancingPolicy == "PrimaryBackup" || L4LatencySample.Uses(cfg.BalancingPolicy) ? 0 : 1 }).ToArray();
    async Task ForwardAdmitted(TcpClient client, long chosen)
    {
        try { await ProxyTcp(client, cfg, targets, chosen, token, forceTcpStop.Token); }
        catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException or OperationCanceledException)
        { /* A transport failure terminates this stream, never replays bytes. */ }
        finally { client.Dispose(); Interlocked.Decrement(ref admitted); }
    }
    var probes = ProbeTcpTargets(cfg, targets, token);
    try
    {
        while (!token.IsCancellationRequested)
        {
            TcpClient client;
            try { client = await listener.AcceptTcpClientAsync(token); }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { break; }
            catch (SocketException) when (token.IsCancellationRequested) { break; }
#if GATEWAYCORE_COMMERCIAL
            if(!engineLicense.Allows("l4")){client.Dispose();continue;}
#endif
            // Only the accept loop acquires slots; every forwarding exit
            // releases one. Reject before allocating upstream sockets/pumps.
            if (Interlocked.Increment(ref admitted) > cfg.TcpMaxConnections)
            {
                Interlocked.Decrement(ref admitted);
                Interlocked.Increment(ref rejected);
                client.Dispose();
                continue;
            }
            var id = Interlocked.Increment(ref nextTcp);
            var task = ForwardAdmitted(client, Interlocked.Increment(ref cursor));
            activeTcp[id] = task;
            _ = task.ContinueWith(completed =>
            {
                activeTcp.TryRemove(id, out _);
                // Observe unexpected faults even after the task leaves the registry.
                if (completed.IsFaulted) _ = completed.Exception;
            }, TaskScheduler.Default);
        }
    }
    finally
    {
        listener.Stop();
        Console.WriteLine($"L4_TCP_ADMISSION_STOP {cfg.Name} active={Volatile.Read(ref admitted)} rejected={Interlocked.Read(ref rejected)}");
        try { await probes; }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
    }
}
async Task ProbeTcpTargets(L4Listener cfg, TcpTarget[] targets, CancellationToken token)
{
    L4TcpApplicationMonitor.TryCreate(cfg.TcpApplicationProbe, out var application);
    try
    {
        while (!token.IsCancellationRequested)
        {
            foreach (var target in targets)
            {
                if (target.Backend.DrainNewConnections) continue;
                using var client = new TcpClient(AddressFamily.InterNetwork);
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
                timeout.CancelAfter(TimeSpan.FromMilliseconds(500));
                var healthy = 0;
                var probeStarted = Stopwatch.GetTimestamp();
                try
                {
                    await client.ConnectAsync(IPAddress.Parse(target.Backend.Host), target.Backend.Port, timeout.Token);
                    if (application is null)
                        healthy = timeout.IsCancellationRequested ? 0 : 1;
                    else
                        healthy = await application.MatchAsync(client.GetStream(), timeout.Token) && !timeout.IsCancellationRequested ? 1 : 0;
                }
                catch (Exception e) when (e is SocketException or IOException or OperationCanceledException) { }
                if (application is not null)
                    Interlocked.Exchange(ref target.ApplicationHealthyUntil, healthy == 1 && !token.IsCancellationRequested
                        ? L4TcpApplicationMonitor.ValidUntil(Environment.TickCount64, cfg.ProbeIntervalSeconds, targets.Length) : 0);
                if (L4LatencySample.Uses(cfg.BalancingPolicy))
                    target.Latency.Record(healthy == 1 && !timeout.IsCancellationRequested
                        ? Stopwatch.GetElapsedTime(probeStarted).TotalMilliseconds : null,
                        Environment.TickCount64, cfg.ProbeIntervalSeconds);
                if (!token.IsCancellationRequested)
                    health?.Observe("TCP", cfg.Name, Array.IndexOf(targets, target), healthy == 1);
                var previous = Interlocked.Exchange(ref target.Healthy, healthy);
                if ((cfg.HasTcpApplicationProbe || cfg.BalancingPolicy == "PrimaryBackup" || L4LatencySample.Uses(cfg.BalancingPolicy)) && previous != healthy)
                    Console.WriteLine($"L4_TCP_HEALTH {cfg.Name} {target.Backend.Host}:{target.Backend.Port} healthy={healthy == 1}");
            }
            await Task.Delay(TimeSpan.FromSeconds(cfg.ProbeIntervalSeconds), token);
        }
    }
    catch (OperationCanceledException) when (token.IsCancellationRequested) { }
}
static bool TcpHealthy(L4Listener cfg, TcpTarget target) => cfg.HasTcpApplicationProbe
    ? Volatile.Read(ref target.ApplicationHealthyUntil) > Environment.TickCount64
    : Volatile.Read(ref target.Healthy) == 1;

async Task ProxyTcp(TcpClient downstream, L4Listener cfg, TcpTarget[] targets, long chosen,
    CancellationToken stopToken, CancellationToken forceToken)
{
    using (downstream)
    {
        downstream.NoDelay = true;
        TcpClient? upstream = null;
        TcpTarget? reserved = null;
        try
        {
        // Draining targets never receive NEW streams. If every active probe fails,
        // attempt configured non-draining backends rather than creating a probe-only outage.
        var available = targets.Where(t => !t.Backend.DrainNewConnections).ToArray();
        if (available.Length == 0) return;
        var healthy = available.Where(t => TcpHealthy(cfg, t)).ToArray();
        // PrimaryBackup is deliberately strict: an unverified or all-down
        // priority pool cannot bypass health admission. Other policies retain
        // their existing availability-first fallback.
        var candidates = cfg.HasTcpApplicationProbe || sharedPersistence?.Applies(cfg) == true || cfg.BalancingPolicy == "PrimaryBackup" || L4LatencySample.Uses(cfg.BalancingPolicy) ? healthy :
            healthy.Length > 0 ? healthy : available;
        candidates=candidates.Where(t=>L4FlowCapacity.HasCapacity(ref t.ActiveConnections,t.Backend.MaxActiveFlows)).ToArray();
        if (candidates.Length == 0) return;
        // Try another target only during CONNECT, before any application payload is sent.
        var ordered = L4LatencySample.Uses(cfg.BalancingPolicy)
            ? L4LatencySample.Rank(candidates, chosen, t => t.Latency, t => t.Backend.Weight,
                t => Volatile.Read(ref t.ActiveConnections), cfg.BalancingPolicy == "Adaptive",
                cfg.ProbeIntervalSeconds, cfg.SlowStartSeconds, Environment.TickCount64)
            : cfg.BalancingPolicy == "PrimaryBackup"
            ? candidates.GroupBy(t => t.Backend.Priority).OrderBy(g => g.Key)
                .SelectMany(g => OrderTcpCandidates(g.ToArray(), "WeightedRoundRobin", chosen)).ToArray()
            : cfg.BalancingPolicy == "SourceIpHash"
            ? L4SourceHash.Rank(((IPEndPoint)downstream.Client.RemoteEndPoint!).Address, candidates,
                t => new IPEndPoint(IPAddress.Parse(t.Backend.Host), t.Backend.Port), t => t.Backend.Weight)
            : OrderTcpCandidates(candidates, cfg.BalancingPolicy, chosen);
        if (sharedPersistence?.Applies(cfg) == true)
        {
            var binding = await sharedPersistence.SelectAsync(cfg, ((IPEndPoint)downstream.Client.RemoteEndPoint!).Address,
                ordered, t => t.Backend, stopToken);
            if (binding is null) return;
            ordered = new[] { binding }; // No alternate connect for a live shared binding.
        }
        for (var i = 0; i < ordered.Length; i++)
        {
            if (stopToken.IsCancellationRequested) return;
#if GATEWAYCORE_COMMERCIAL
            if(!engineLicense.Allows("l4"))return;
#endif
            var selected = ordered[i];
            if (sharedPersistence?.Applies(cfg) == true && !TcpHealthy(cfg, selected)) return;
            if (cfg.HasTcpApplicationProbe && !TcpHealthy(cfg, selected)) continue;
            if (L4LatencySample.Uses(cfg.BalancingPolicy) &&
                !selected.Latency.TryScore(Environment.TickCount64, cfg.ProbeIntervalSeconds, cfg.SlowStartSeconds,
                    selected.Backend.Weight, Volatile.Read(ref selected.ActiveConnections),
                    cfg.BalancingPolicy == "Adaptive", out _))
                continue; // A stale or newly failed probe cannot authorize a later connect attempt.
            var target = selected.Backend;
            if (!L4FlowCapacity.TryReserve(ref selected.ActiveConnections,target.MaxActiveFlows)) continue;
            reserved = selected;
            TcpClient? next = null;
            try
            {
                next = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stopToken);
                timeout.CancelAfter(TimeSpan.FromSeconds(2));
                await next.ConnectAsync(IPAddress.Parse(target.Host), target.Port, timeout.Token);
                // The health snapshot may expire or be revoked while connecting.
                // No downstream application bytes have been copied yet.
                if (cfg.HasTcpApplicationProbe && !TcpHealthy(cfg, selected)) continue;
                upstream = next; break;
            }
            catch (Exception ex) when (ex is SocketException or OperationCanceledException) { }
            finally
            {
                if (upstream is null)
                {
                    next?.Dispose();
                    Interlocked.Decrement(ref selected.ActiveConnections);
                    reserved = null;
                }
            }
        }
        if (upstream is null) return;
        using (upstream)
        {
            using var clientStream = downstream.GetStream();
            using var serverStream = upstream.GetStream();
            // The same idle/forced-stop bound covers the optional header and
            // both pumps. Shutdown allows established streams a bounded drain.
            using var idle = CancellationTokenSource.CreateLinkedTokenSource(forceToken);
            var timeout = TimeSpan.FromSeconds(cfg.TcpIdleTimeoutSeconds);
            idle.CancelAfter(timeout);
            // Explicitly opt in only when the upstream knows and TRUSTS PROXY v1.
#if GATEWAYCORE_COMMERCIAL
            if(!engineLicense.Allows("l4"))return;
#endif
            if (cfg.SendProxyProtocolV1)
            {
                var source = (IPEndPoint)downstream.Client.RemoteEndPoint!;
                var destination = (IPEndPoint)downstream.Client.LocalEndPoint!;
                var header = Encoding.ASCII.GetBytes(
                    $"PROXY TCP4 {source.Address} {destination.Address} {source.Port} {destination.Port}\r\n");
                await serverStream.WriteAsync(header, idle.Token);
                idle.CancelAfter(timeout);
            }
            // Shared idle timer is refreshed by successful traffic in EITHER direction.
            // Closing idle streams never triggers replay to a different backend.
            var towardBackend = Pump(clientStream, serverStream, upstream.Client, idle, timeout);
            var towardClient = Pump(serverStream, clientStream, downstream.Client, idle, timeout);
            await Task.WhenAll(towardBackend, towardClient);
        }
        }
        finally { if (reserved is not null) Interlocked.Decrement(ref reserved.ActiveConnections); }
    }
}

static int WeightedIndex(int[] weights, long cursor, bool random = false)
{
    var total = weights.Sum();
    var ticket = random ? System.Security.Cryptography.RandomNumberGenerator.GetInt32(total)
        : (int)(unchecked((ulong)cursor) % (ulong)total);
    for (var i = 0; i < weights.Length; i++)
    {
        if (ticket < weights[i]) return i;
        ticket -= weights[i];
    }
    throw new InvalidOperationException("Invalid weighted selection");
}
static TcpTarget[] OrderTcpCandidates(TcpTarget[] candidates, string policy, long cursor)
{
    var start = policy is "WeightedRoundRobin" or "WeightedRandom"
        ? WeightedIndex(candidates.Select(t => t.Backend.Weight).ToArray(), cursor, policy == "WeightedRandom")
        : (int)((ulong)cursor % (ulong)candidates.Length);
    var ordered = Enumerable.Range(0, candidates.Length)
        .Select(i => candidates[(start + i) % candidates.Length]);
    // Stable ties preserve the rotated order. Count connecting and established
    // streams, never active health probes. Selection/reservation starts on the
    // single accept loop before its first asynchronous connect.
    if (policy == "WeightedLeastConnections")
        ordered = ordered.OrderBy(t => ((double)Volatile.Read(ref t.ActiveConnections) + 1) / t.Backend.Weight);
    return ordered.ToArray();
}
async Task Pump(Stream from, Stream to, Socket destination,
    CancellationTokenSource idle, TimeSpan timeout)
{
    var buffer = new byte[32_768];
    try
    {
        while (true)
        {
            var count = await from.ReadAsync(buffer.AsMemory(), idle.Token);
            if (count == 0) break;
#if GATEWAYCORE_COMMERCIAL
            if(!engineLicense.Allows("l4")){idle.Cancel();break;}
#endif
            idle.CancelAfter(timeout);
            await to.WriteAsync(buffer.AsMemory(0, count), idle.Token);
            idle.CancelAfter(timeout);
        }
    }
    catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException) { }
    finally
    {
        try { destination.Shutdown(SocketShutdown.Send); }
        catch (SocketException) { }
        catch (ObjectDisposedException) { }
    }
}
async Task RunUdp(L4Listener cfg, Socket listener, CancellationToken token)
{
    Console.WriteLine($"L4_UDP_READY {cfg.Name} {cfg.ListenHost}:{cfg.ListenPort}");
    var sessions = new Dictionary<string, UdpSession>();
    var targets = cfg.Backends.Select(b => new UdpTarget(b)
        { Healthy = cfg.UdpDnsProbe is not null || sharedPersistence?.Applies(cfg) == true || cfg.BalancingPolicy == "PrimaryBackup" || L4LatencySample.Uses(cfg.BalancingPolicy) ? 0 : 1 }).ToArray();
    long cursor = -1;
    var buffer = new byte[65_535];
    var idleMs = cfg.UdpIdleTimeoutSeconds * 1000L;
    using var sweepTimer = new PeriodicTimer(TimeSpan.FromSeconds(1));
    using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(token);
    var ct = lifetime.Token;
    var probes = ProbeUdpTargets(cfg, targets, ct);
    Task<SocketReceiveFromResult> Receive() => listener.ReceiveFromAsync(buffer.AsMemory(),
        SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), ct).AsTask();
    var receive = Receive();
    var tick = sweepTimer.WaitForNextTickAsync(ct).AsTask();
    bool Expired(UdpSession session, long now) =>
        session.IsClosed || now - Interlocked.Read(ref session.LastSeenMs) >= idleMs;
    try
    {
        while (!ct.IsCancellationRequested)
        {
            // One outstanding receive and one timer. Idle cleanup continues
            // even without traffic; avoid a full table scan for every packet.
            if (!receive.IsCompleted && !tick.IsCompleted)
                await Task.WhenAny(receive, tick);
            if (tick.IsCompleted)
            {
                if (!await tick) break;
                var sweepNow = Environment.TickCount64;
                var retired = 0;
                foreach (var (expiredKey, expiredSession) in sessions.ToArray())
                {
                    if (!Expired(expiredSession, sweepNow)) continue;
                    sessions.Remove(expiredKey);
                    expiredSession.Close();
                    retired++;
                }
                if (retired > 0)
                    Console.WriteLine($"L4_UDP_RETIRED {cfg.Name} count={retired}");
                tick = sweepTimer.WaitForNextTickAsync(ct).AsTask();
            }
            if (!receive.IsCompleted) continue;
            var received = await receive;
#if GATEWAYCORE_COMMERCIAL
            if(!engineLicense.Allows("l4")){receive=Receive();continue;}
#endif
            var now = Environment.TickCount64;
            var remote = (IPEndPoint)received.RemoteEndPoint;
            var key = remote.ToString();
            if (sessions.TryGetValue(key, out var session) && Expired(session, now))
            {
                sessions.Remove(key);
                session.Close();
                session = null;
            }
            var eligibleBackends = targets.Where(t => !t.Backend.DrainNewConnections).ToArray();
            var healthyBackends = eligibleBackends.Where(t => Volatile.Read(ref t.Healthy) == 1).ToArray();
            // Legacy policies retain availability-first fallback; opt-in DNS,
            // shared persistence, priority and latency require validated health.
            var candidates = (cfg.UdpDnsProbe is not null || sharedPersistence?.Applies(cfg) == true || cfg.BalancingPolicy == "PrimaryBackup" || L4LatencySample.Uses(cfg.BalancingPolicy)
                ? healthyBackends : healthyBackends.Length > 0 ? healthyBackends : eligibleBackends)
                .Where(t=>L4FlowCapacity.HasCapacity(ref t.ActiveSessions,t.Backend.MaxActiveFlows)).ToArray();
            if(cfg.BalancingPolicy=="PrimaryBackup")
                candidates=candidates.GroupBy(t=>t.Backend.Priority).OrderBy(g=>g.Key)
                    .FirstOrDefault()?.ToArray()??Array.Empty<UdpTarget>();
            if (session is null && sessions.Count < cfg.UdpMaxSessions && candidates.Length != 0)
            {
                var ticket = Interlocked.Increment(ref cursor);
                if (L4LatencySample.Uses(cfg.BalancingPolicy))
                {
                    candidates = L4LatencySample.Rank(candidates, ticket, t => t.Latency, t => t.Backend.Weight,
                        t => Volatile.Read(ref t.ActiveSessions), cfg.BalancingPolicy == "Adaptive",
                        cfg.UdpProbeIntervalSeconds, cfg.SlowStartSeconds, Environment.TickCount64);
                    if (candidates.Length == 0) { receive = Receive(); continue; }
                }
                var index = cfg.BalancingPolicy is "WeightedRoundRobin" or "WeightedRandom" or "PrimaryBackup"
                    ? WeightedIndex(candidates.Select(t => t.Backend.Weight).ToArray(), ticket, cfg.BalancingPolicy == "WeightedRandom")
                    : (int)((ulong)ticket % (ulong)candidates.Length);
                var selected = L4LatencySample.Uses(cfg.BalancingPolicy) ? candidates[0]
                    : cfg.BalancingPolicy == "SourceIpHash"
                    ? L4SourceHash.Rank(remote.Address, candidates,
                        t => new IPEndPoint(IPAddress.Parse(t.Backend.Host), t.Backend.Port), t => t.Backend.Weight)[0]
                    : candidates[index];
                if (sharedPersistence?.Applies(cfg) == true)
                {
                    var binding = await sharedPersistence.SelectAsync(cfg, remote.Address, new[] { selected }.Concat(candidates.Where(t => !ReferenceEquals(t, selected))).ToArray(), t => t.Backend, ct);
                    if (binding is null || Volatile.Read(ref binding.Healthy) != 1) { receive = Receive(); continue; }
#if GATEWAYCORE_COMMERCIAL
                    if (!engineLicense.Allows("l4")) { receive = Receive(); continue; }
#endif
                    selected = binding;
                    now = Environment.TickCount64;
                }
                if (L4LatencySample.Uses(cfg.BalancingPolicy) &&
                    !selected.Latency.TryScore(Environment.TickCount64, cfg.UdpProbeIntervalSeconds,
                        cfg.SlowStartSeconds, selected.Backend.Weight, Volatile.Read(ref selected.ActiveSessions),
                        cfg.BalancingPolicy == "Adaptive", out _))
                { receive = Receive(); continue; }
                if(!L4FlowCapacity.TryReserve(ref selected.ActiveSessions,selected.Backend.MaxActiveFlows))
                { receive=Receive();continue; }
                UdpClient? peer=null;
                try
                {
                    peer=new UdpClient(AddressFamily.InterNetwork);
                    peer.Connect(IPAddress.Parse(selected.Backend.Host),selected.Backend.Port);
                    session=new UdpSession(peer,remote,now,selected);
                    peer=null; // reservation and socket ownership transferred
                    sessions.Add(key,session);
                    _=RelayUdpResponse(session,listener,idleMs,ct);
                }
                catch(SocketException)
                {
                    if(session is null)
                    {
                        peer?.Dispose();
                        Interlocked.Decrement(ref selected.ActiveSessions);
                    }
                    else {session.Close();sessions.Remove(key);session=null;}
                }
                catch
                {
                    if(session is null)
                    {
                        peer?.Dispose();
                        Interlocked.Decrement(ref selected.ActiveSessions);
                    }
                    else {session.Close();sessions.Remove(key);}
                    throw;
                }
            }
            if (session is not null)
            {
                Interlocked.Exchange(ref session.LastSeenMs, now);
                try { await session.Upstream.SendAsync(buffer.AsMemory(0, received.ReceivedBytes), ct); }
                catch (Exception ex) when (ex is SocketException or ObjectDisposedException)
                {
                    // Retire the broken relay; never retry this datagram.
                    session.Close();
                    sessions.Remove(key);
                }
            }
            receive = Receive();
        }
    }
    catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
    catch (SocketException) when (ct.IsCancellationRequested) { }
    finally
    {
        lifetime.Cancel();
        foreach (var entry in sessions.Values) entry.Close();
        // Observe outstanding asynchronous operations before disposing sockets.
        try { await receive; } catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (SocketException) when (ct.IsCancellationRequested) { }
        try { await tick; } catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        try { await probes; } catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
    }
}
async Task ProbeUdpTargets(L4Listener cfg, UdpTarget[] targets, CancellationToken token)
{
    L4DnsMonitor.TryCreate(cfg.UdpDnsProbe, out var dns);
    if (dns is null && (cfg.UdpProbePayload is null || cfg.UdpProbeExpectedResponse is null)) return;
    var payload = Encoding.UTF8.GetBytes(cfg.UdpProbePayload ?? "");
    var expected = Encoding.UTF8.GetBytes(cfg.UdpProbeExpectedResponse ?? "");
    try
    {
        while (!token.IsCancellationRequested)
        {
            foreach (var target in targets)
            {
                if (target.Backend.DrainNewConnections) continue;
                var healthy = false;
                var probeStarted = Stopwatch.GetTimestamp();
                try
                {
                    using var probe = new UdpClient(AddressFamily.InterNetwork);
                    probe.Connect(IPAddress.Parse(target.Backend.Host), target.Backend.Port);
                    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
                    timeout.CancelAfter(TimeSpan.FromMilliseconds(500));
                    probeStarted = Stopwatch.GetTimestamp();
                    var request = dns?.CreateQuery() ?? payload;
                    await probe.SendAsync(request, timeout.Token);
                    var response = await probe.ReceiveAsync(timeout.Token);
                    healthy = !timeout.IsCancellationRequested && (dns is null ? response.Buffer.AsSpan().SequenceEqual(expected) : dns.Matches(request, response.Buffer));
                }
                catch (Exception ex) when (ex is SocketException or OperationCanceledException or ObjectDisposedException) { }
                if (L4LatencySample.Uses(cfg.BalancingPolicy))
                    target.Latency.Record(healthy ? Stopwatch.GetElapsedTime(probeStarted).TotalMilliseconds : null,
                        Environment.TickCount64, cfg.UdpProbeIntervalSeconds);
                if (!token.IsCancellationRequested)
                    health?.Observe("UDP", cfg.Name, Array.IndexOf(targets, target), healthy);
                var previous = Interlocked.Exchange(ref target.Healthy, healthy ? 1 : 0);
                if (previous != (healthy ? 1 : 0))
                    Console.WriteLine($"L4_UDP_HEALTH {cfg.Name} {target.Backend.Host}:{target.Backend.Port} healthy={healthy}");
            }
            await Task.Delay(TimeSpan.FromSeconds(cfg.UdpProbeIntervalSeconds), token);
        }
    }
    catch (OperationCanceledException) when (token.IsCancellationRequested) { }
}
async Task RelayUdpResponse(UdpSession session, Socket downstream, long idleMs, CancellationToken token)
{
    try
    {
        while (!token.IsCancellationRequested)
        {
            var reply = await session.Upstream.ReceiveAsync(token);
#if GATEWAYCORE_COMMERCIAL
            if(!engineLicense.Allows("l4"))break;
#endif
            if (session.IsClosed || Environment.TickCount64 - Interlocked.Read(ref session.LastSeenMs) >= idleMs) break;
            await downstream.SendToAsync(reply.Buffer, SocketFlags.None, session.Client, token);
        }
    }
    catch (Exception ex) when (ex is SocketException or ObjectDisposedException or OperationCanceledException) { }
    finally { session.Close(); }
}
sealed record L4Config(bool AllowNonLoopbackListeners, L4Listener[] Tcp, L4Listener[] Udp);
sealed record L4Listener(string Name, string ListenHost, int ListenPort, L4Backend[] Backends)
{
    public string BalancingPolicy { get; init; } = "RoundRobin";
    public bool RequireSharedPersistence { get; init; }
    public int SlowStartSeconds { get; init; }
    public int TcpMaxConnections { get; init; } = 1024;
    public int UdpMaxSessions { get; init; } = 1024;
    public int TcpIdleTimeoutSeconds { get; init; } = 300;
    public int UdpIdleTimeoutSeconds { get; init; } = 30;
    public int ProbeIntervalSeconds { get; init; } = 2;
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingDefault)]
    public JsonElement TcpApplicationProbe { get; init; }
    internal bool HasTcpApplicationProbe => TcpApplicationProbe.ValueKind != JsonValueKind.Undefined;
    // Preserve native-v1 persistence scope for existing listeners. Only an
    // explicitly configured DNS probe becomes part of the serialized policy.
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public JsonObject? UdpDnsProbe { get; init; }
    public string? UdpProbePayload { get; init; }
    public string? UdpProbeExpectedResponse { get; init; }
    public int UdpProbeIntervalSeconds { get; init; } = 2;
    public bool SendProxyProtocolV1 { get; init; }
}
sealed record L4Backend(string Host, int Port)
{
    public int Weight { get; init; } = 1;
    public int Priority { get; init; } = 0;
    public int MaxActiveFlows { get; init; }
    public bool DrainNewConnections { get; init; }
}
// Diagnostic only. Probe evidence does not itself authorize forwarding.
// A heartbeat is not a new probe result; every result has its own timestamp.
sealed class L4ProbeEvidence
{
    private sealed record Row(string Protocol, string Listener, int MemberIndex,
        string Host, int Port, int Weight, string Status, DateTimeOffset? ObservedUtc);
    private readonly ConcurrentDictionary<(string Protocol, string Listener, int Index),Row> rows = new();
    private readonly string directory;
    private readonly string configSha256;
    private readonly string instance = Guid.NewGuid().ToString("N");
    private readonly L4SharedPersistence? persistence;

    public L4ProbeEvidence(string directory, string configSha256, L4Config config,L4SharedPersistence? persistence=null)
    {
        this.directory = directory;
        this.configSha256 = configSha256;
        this.persistence = persistence;
        foreach (var (protocol, listeners) in new[] { ("TCP", config.Tcp), ("UDP", config.Udp) })
            foreach (var listener in listeners)
                for (var index = 0; index < listener.Backends.Length; index++)
                {
                    var backend = listener.Backends[index];
                    var status = backend.DrainNewConnections ? "draining" :
                        protocol == "UDP" && listener.UdpProbePayload is null && listener.UdpDnsProbe is null ? "not-configured" : "unknown";
                    rows[(protocol, listener.Name, index)] = new(protocol, listener.Name, index,
                        backend.Host, backend.Port, backend.Weight, status, null);
                }
    }

    public void Observe(string protocol, string listener, int index, bool healthy)
    {
        var key = (protocol, listener, index);
        if (rows.TryGetValue(key, out var previous))
            rows[key] = previous with { Status = healthy ? "healthy" : "unhealthy", ObservedUtc = DateTimeOffset.UtcNow };
    }

    public async Task Publish(CancellationToken token)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(2));
        var failed = false;
        try
        {
            do
            {
                try
                {
                    var authorityReady=persistence is not null&&await persistence.ProbeAuthorityAsync(token);
                    Write(true,authorityReady);
                    failed = false;
                }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException)
                {
                    if (!failed) Console.Error.WriteLine("L4_HEALTH_EVIDENCE_UNAVAILABLE");
                    failed = true;
                }
            } while (await timer.WaitForNextTickAsync(token));
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        finally
        {
            try { Write(false,false); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            { if (!failed) Console.Error.WriteLine("L4_HEALTH_EVIDENCE_UNAVAILABLE"); }
        }
    }

    private void Write(bool running,bool authorityReady)
    {
        var path = Path.Combine(directory, "l4-health.json");
        var temporary = Path.Combine(directory, ".l4-health-" + Guid.NewGuid().ToString("N"));
        try
        {
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
            if (OperatingSystem.IsLinux()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            using (var output = new FileStream(temporary, options))
            {
                var evidence=System.Text.Json.JsonSerializer.SerializeToNode(new
                {
                    schema = 1, configSha256, instance, processId = Environment.ProcessId, running,
                    publishedUtc = DateTimeOffset.UtcNow,
                    members = rows.Values.OrderBy(x => x.Protocol, StringComparer.Ordinal)
                        .ThenBy(x => x.Listener, StringComparer.Ordinal).ThenBy(x => x.MemberIndex).ToArray()
                }, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase })!.AsObject();
                if(persistence is not null)
                {
                    evidence["authoritySha256"]=persistence.AuthoritySha256;
                    evidence["authorityReady"]=authorityReady;
                }
                JsonSerializer.Serialize(output,evidence);
                output.Flush(true);
            }
            // Replace the directory entry, never open a previous snapshot for writing.
            File.Move(temporary, path, true);
        }
        finally { File.Delete(temporary); }
    }
}

sealed class TcpTarget
{
    public TcpTarget(L4Backend backend) => Backend = backend;
    public L4Backend Backend { get; }
    public int ActiveConnections;
    public L4LatencySample Latency { get; } = new();
    public int Healthy = 1; // Legacy connect-time fallback; application probes use their own freshness deadline.
    public long ApplicationHealthyUntil;
}
sealed class UdpTarget
{
    public UdpTarget(L4Backend backend) => Backend = backend;
    public L4Backend Backend { get; }
    public L4LatencySample Latency { get; } = new();
    public int ActiveSessions;
    public int Healthy = 1;
}
sealed class UdpSession
{
    private readonly UdpTarget target;
    public UdpSession(UdpClient upstream, IPEndPoint client, long now, UdpTarget target)
    {
        (Upstream, Client, LastSeenMs) = (upstream, client, now);
        this.target = target; // caller has already reserved exactly one slot
    }
    public UdpClient Upstream { get; }
    public IPEndPoint Client { get; }
    public long LastSeenMs;
    private int closed;
    public bool IsClosed => Volatile.Read(ref closed) != 0;
    public void Close()
    {
        if (Interlocked.Exchange(ref closed, 1) != 0) return;
        try { Upstream.Dispose(); }
        finally { Interlocked.Decrement(ref target.ActiveSessions); }
    }
}

sealed class L4SocketReservations : IDisposable
{
    public Dictionary<string,TcpListener> Tcp { get; } = new(StringComparer.Ordinal);
    public Dictionary<string,Socket> Udp { get; } = new(StringComparer.Ordinal);
    public void ReserveTcp(L4Listener cfg)
    {
        var socket = new TcpListener(IPAddress.Parse(cfg.ListenHost),cfg.ListenPort);
        try
        {
            if (OperatingSystem.IsWindows()) socket.ExclusiveAddressUse = true;
            socket.Start(256);
            Tcp.Add(cfg.Name,socket);
        }
        catch { socket.Stop(); throw; }
    }
    public void ReserveUdp(L4Listener cfg)
    {
        var socket = new Socket(AddressFamily.InterNetwork,SocketType.Dgram,ProtocolType.Udp);
        try
        {
            if (OperatingSystem.IsWindows()) socket.ExclusiveAddressUse = true;
            socket.Bind(new IPEndPoint(IPAddress.Parse(cfg.ListenHost),cfg.ListenPort));
            Udp.Add(cfg.Name,socket);
        }
        catch { socket.Dispose(); throw; }
    }
    public void Dispose()
    {
        foreach (var socket in Tcp.Values) socket.Stop();
        foreach (var socket in Udp.Values) socket.Dispose();
    }
}
