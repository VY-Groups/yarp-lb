using System;
using System.Linq;
using System.Collections.Generic;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

static void Check(bool condition, string label)
{
    if (!condition) throw new Exception("FAIL: " + label);
    Console.WriteLine("PASS: " + label);
}

Check(LoadBalancingCore.TryWeight(null, out var missing) && missing == 1, "default weight");
Check(LoadBalancingCore.TryWeight("100", out var maximum) && maximum == 100, "max weight");
foreach (var invalid in new [] {"0", "101", "1.5", "-2", "oops", " 10"})
    Check(!LoadBalancingCore.TryWeight(invalid, out _), "reject invalid " + invalid);
Check(LoadBalancingCore.CompareProjectedLoad(0, 80, 0, 20) < 0, "idle larger capacity preferred");
Check(LoadBalancingCore.CompareProjectedLoad(1, 1, 0, 1) > 0, "equal weights prefer less busy backend");
Check(LoadBalancingCore.CompareProjectedLoad(3, 4, 0, 1) == 0, "equal normalized projected load");
Check(LoadBalancingCore.CompareProjectedLoad(10, 4, 1, 1) > 0, "busy high-weight backend can lose");
Check(LoadBalancingCore.CompareProjectedLoad(int.MaxValue, 100, int.MaxValue - 1, 100) > 0, "wide integer arithmetic");
Check(LoadBalancingCore.AdaptiveScore(0,1,10)<LoadBalancingCore.AdaptiveScore(0,1,100),"adaptive latency prefers faster equal-capacity backend");
Check(LoadBalancingCore.AdaptiveScore(9,1,10)>LoadBalancingCore.AdaptiveScore(0,1,50),"adaptive projected work avoids overloaded faster backend");
Check(LoadBalancingCore.AdaptiveScore(9,10,10)<LoadBalancingCore.AdaptiveScore(0,1,50),"adaptive respects reviewed configured capacity");
Check(LoadBalancingCore.AdaptiveScore(0,1,null)==50,"unknown adaptive sample has bounded neutral score");
Check(LoadBalancingCore.AdaptiveScore(0,1,0)==1&&LoadBalancingCore.AdaptiveScore(0,1,90000)==60000,"adaptive timing bounded");
Check(double.IsFinite(LoadBalancingCore.AdaptiveScore(int.MaxValue,1,60000)),"adaptive score avoids integer overflow");
var invalidAdaptive=false;
try{_=LoadBalancingCore.AdaptiveScore(0,1,double.NaN);}
catch(ArgumentOutOfRangeException){invalidAdaptive=true;}
Check(invalidAdaptive,"nonfinite adaptive sample refused");
for (var size = 1; size <= 16; size++)
{
    var seen = new HashSet<int>();
    for (ulong ticket = 0; ticket < (ulong)size * 8; ticket++)
    {
        var distances = Enumerable.Range(0, size)
            .Select(i => LoadBalancingCore.ExplorationDistance(ticket, size, i)).ToArray();
        if (ticket % 8 == 0)
        {
            Check(distances.Count(d => d == 0) == 1, "one exploration slot");
            seen.Add(Array.IndexOf(distances, 0));
        }
        else Check(distances.All(d => d == int.MaxValue), "no extra exploration");
    }
    Check(seen.Count == size, "every stable available slot explored without random starvation");
}
Check(LoadBalancingCore.ExplorationDistance(16, 3, 0) <
    LoadBalancingCore.ExplorationDistance(16, 3, 1), "exploration wraps around a skipped draining slot");
Check(LoadBalancingCore.ExplorationDistance(ulong.MaxValue - 7, 3, 1) >= 0,
    "exploration counter remains bounded across signed cursor wrap");
foreach (var badWeight in new[] {0, 101})
{
    var invalidLoadWeight = false;
    try { _ = LoadBalancingCore.CompareProjectedLoad(0, badWeight, 0, 1); }
    catch (ArgumentOutOfRangeException) { invalidLoadWeight = true; }
    Check(invalidLoadWeight, "invalid projected load weight refused");
}
var weights = new[] {1,3,6};
Check(LoadBalancingCore.PickWeightedIndex(weights,0) == 0, "ticket first bound");
Check(LoadBalancingCore.PickWeightedIndex(weights,1) == 1, "ticket second bound");
Check(LoadBalancingCore.PickWeightedIndex(weights,4) == 2, "ticket third bound");
Check(LoadBalancingCore.PickWeightedIndex(weights,9) == 2, "ticket last bound");
Check(LoadBalancingCore.PickWeightedIndex(Array.Empty<int>(),0) == -1, "empty set");
var weightedCounts = new []{0,0};
for (var ticket = 0; ticket < 100; ticket++)
    weightedCounts[LoadBalancingCore.PickWeightedIndex(new[]{80,20}, ticket)]++;
Check(weightedCounts[0] == 80 && weightedCounts[1] == 20, "weighted tickets give exact 80/20 coverage");
var ids2 = new [] { "gw-a", "gw-b" };
var ids3 = new [] { "gw-a", "gw-b", "gw-c" };
var w2 = new [] {1,1};
var w3 = new [] {1,1,1};
var moves = 0;
for(var i = 0; i < 2000; i++)
{
    var user = "client-"+i;
    var first = LoadBalancingCore.PickRendezvousIndex(user,ids2,w2);
    var second = LoadBalancingCore.PickRendezvousIndex(user,ids2,w2);
    if(first != second) throw new Exception("Unstable client hash: "+i);
    var increased = LoadBalancingCore.PickRendezvousIndex(user,ids3,w3);
    if (ids2[first] != ids3[increased]) moves++;
}
Check(moves > 300 && moves < 1000, "rendezvous remapping only a fraction when adding node");
var skew = 0;
for(var i = 0; i < 2000; i++)
{
    var result=LoadBalancingCore.PickRendezvousIndex("weighted-"+i, ids2, new[] {1,10});
    if(result == 1)skew++;
}
Check(skew > 1400, "weights bias rendezvous distribution");
Check(LoadBalancingCore.PickRendezvousIndex("user",Array.Empty<string>(),Array.Empty<int>()) == -1,"no destinations");
Check(LoadBalancingCore.TrySlowStartSeconds(null, out var ss0) && ss0 == 0, "slow-start disabled by default");
Check(LoadBalancingCore.TrySlowStartSeconds("600", out var ss600) && ss600 == 600, "slow-start maximum");
foreach (var invalid in new [] { "-1", "601", "1.5", "n/a" })
    Check(!LoadBalancingCore.TrySlowStartSeconds(invalid, out _), "slow-start rejects " + invalid);
Check(LoadBalancingCore.RampedWeight(80, 0, 10) == 1, "warmup first weight");
Check(LoadBalancingCore.RampedWeight(80, 5, 10) == 40, "warmup midway");
Check(LoadBalancingCore.RampedWeight(80, 10, 10) == 80, "warmup complete");
Check(LoadBalancingCore.RampedWeight(80, 0, 0) == 80, "warmup disabled");
// Characterization BEFORE claiming lower allocations: keep a copied original
// oracle strictly inside tests. The production result must match byte-for-byte
// for Unicode identities, long names, weights, and destination ordering.
static int OriginalRendezvous(string key, IReadOnlyList<string> ids, IReadOnlyList<int> weights)
{
    if (string.IsNullOrEmpty(key)) throw new ArgumentException(nameof(key));
    if (ids.Count != weights.Count) throw new ArgumentException("Lengths differ");
    var best=double.PositiveInfinity;
    var bestIndex=-1;
    for (var i=0; i<ids.Count; i++)
    {
        if (weights[i] is < 1 or > 100 || string.IsNullOrEmpty(ids[i]))
            throw new ArgumentOutOfRangeException(nameof(weights));
        var bytes=SHA256.HashData(Encoding.UTF8.GetBytes(key+"\u001f"+ids[i]));
        var hash=BinaryPrimitives.ReadUInt64BigEndian(bytes.AsSpan(0,8));
        var u=Math.Clamp((hash+0.5)/18446744073709551616.0,double.Epsilon,Math.BitDecrement(1.0));
        var score=-Math.Log(u)/weights[i];
        if(score<best || (score==best && (bestIndex<0 ||
            string.CompareOrdinal(ids[i],ids[bestIndex])<0)))
        {best=score;bestIndex=i;}
    }
    return bestIndex;
}
var candidateIds = new[]{ "gw-a", "gw-🔥-b", "bravo-gateway-" + new string('é',450), "edge/3" };
var candidateWeights = new[]{ 1,5,100,11 };
var keys=Enumerable.Range(0,2000).Select(i=>"src:" + i + "-東京-🛡️").ToArray();
foreach(var key in keys)
    if (OriginalRendezvous(key,candidateIds,candidateWeights) !=
        LoadBalancingCore.PickRendezvousIndex(key,candidateIds,candidateWeights))
        throw new Exception("FAIL: rendezvous differs for Unicode key " + key);
Check(true, "2000 Unicode candidates match original rendezvous output exactly");
// Source-IP policy rents over-capacity arrays from ArrayPool. Selection must
// hash ONLY the populated prefix, never stale entries from a previous request.
var prefixIds = new string[16];
var prefixWeights = new int[32];
Array.Copy(candidateIds, prefixIds, candidateIds.Length);
Array.Copy(candidateWeights, prefixWeights, candidateWeights.Length);
prefixIds[4] = "stale-previous-client";
prefixWeights[4] = 100;
for (var i = 5; i < prefixIds.Length; i++)
{
    prefixIds[i] = "tail_" + i;
    prefixWeights[i] = 1;
}
for (var i = 0; i < keys.Length; i++)
{
    var expected = LoadBalancingCore.PickRendezvousIndex(keys[i], candidateIds, candidateWeights);
    var pooled = LoadBalancingCore.PickRendezvousIndex(
        keys[i], prefixIds, prefixWeights, candidateIds.Length);
    if (expected != pooled)
        throw new Exception("Pooled affinity changed rendezvous result at sample " + i);
}
Check(true, "2000 bounded pooled-prefix matches including Unicode and long IDs");
Check(LoadBalancingCore.PickRendezvousIndex("client", prefixIds, prefixWeights, 0) == -1,
    "empty pooled prefix cannot select a stale candidate");
foreach (var invalidCount in new[] {-1, 17, 33})
{
    var refused = false;
    try { LoadBalancingCore.PickRendezvousIndex("client", prefixIds, prefixWeights, invalidCount); }
    catch (ArgumentOutOfRangeException) { refused = true; }
    Check(refused, "invalid pooled candidate count is rejected: " + invalidCount);
}
var invalidPooledIds = new[] {"gw-a", "gw-b", "ignored-tail"};
var invalidPooledWeights = new[] {1, 0, 100, 100};
var malformedWeightRejected = false;
try { LoadBalancingCore.PickRendezvousIndex("client", invalidPooledIds, invalidPooledWeights, 2); }
catch (ArgumentOutOfRangeException) { malformedWeightRejected = true; }
Check(malformedWeightRejected, "invalid active weight is not hidden by pooled tail");
Check(LoadBalancingCore.PickRendezvousIndex("client", invalidPooledIds,
        invalidPooledWeights, 1) == 0,
    "malformed weight outside the candidate prefix is never read");

for(var i=0;i<1000;i++)
{
    OriginalRendezvous(keys[i],candidateIds,candidateWeights);
    LoadBalancingCore.PickRendezvousIndex(keys[i],candidateIds,candidateWeights);
}
const int runs=10_000;
GC.Collect();GC.WaitForPendingFinalizers();GC.Collect();
var before=GC.GetAllocatedBytesForCurrentThread();
for(var i=0;i<runs;i++) _=OriginalRendezvous(keys[i%keys.Length],candidateIds,candidateWeights);
var legacyBytes=GC.GetAllocatedBytesForCurrentThread()-before;
before=GC.GetAllocatedBytesForCurrentThread();
for(var i=0;i<runs;i++) _=LoadBalancingCore.PickRendezvousIndex(keys[i%keys.Length],candidateIds,candidateWeights);
var optimizedBytes=GC.GetAllocatedBytesForCurrentThread()-before;
Console.WriteLine($"RENDEZVOUS_ALLOCATION_COMPARE iterations={runs} legacy={legacyBytes} optimized={optimizedBytes} legacy_per_pick={(double)legacyBytes/runs:F1} optimized_per_pick={(double)optimizedBytes/runs:F1}");
Check(optimizedBytes < legacyBytes/2, "rendezvous helper allocations cut by >50% in warmed synchronous comparison");
// Safety model: never eject all destinations accidentally. Cap is computed
// from a configured percent AND a mandatory minimum survivor count.
Check(EjectionBudget.Allowed(2,50,1)==1,"two-gateway edge ejects at most one");
Check(EjectionBudget.Allowed(2,100,1)==1,"minimum survivor overrides 100 percent ejection");
Check(EjectionBudget.Allowed(2,50,2)==0,"no passive ejection without reserve");
Check(EjectionBudget.Allowed(5,40,1)==2,"five-way pool ejection ceiling");
Check(EjectionBudget.Allowed(5,80,2)==3,"reserve wins over max percent");
Check(EjectionBudget.Allowed(1,100,1)==0,"sole healthy candidate not ejected by passive policy");
Check(EjectionBudget.Allowed(5,100,0)==5,"full ejection is explicit zero-reserve opt-in");
// Regression: simultaneous active probe failure during Windows HA warmup
// must not reserve a passive cooldown on a node with no confirmed survivor.
Check(!EjectionBudget.EligibleForReserve(true,false,false,false,false),"unknown or unhealthy active state cannot supply a reserve");
Check(EjectionBudget.EligibleForReserve(true,true,false,false,false),"healthy active non-draining peer supplies reserve");
Check(!EjectionBudget.EligibleForReserve(true,true,true,false,false),"passively ejected peer is not a reserve");
Check(!EjectionBudget.EligibleForReserve(true,true,false,true,false),"draining peer is not a reserve");
Check(!EjectionBudget.EligibleForReserve(true,true,false,false,true),"concurrently reserved peer is not a reserve");
Check(EjectionBudget.EligibleForReserve(false,false,false,false,false),"passive-only pool may count unknown active state");
Check(!EjectionBudget.CanReserve(1,0,0,1,false),"both active probes down: no passive cooldown");
Check(!EjectionBudget.CanReserve(1,0,0,1,true),"sole eligible survivor cannot be passively ejected");
Check(EjectionBudget.CanReserve(1,0,1,1,true),"one confirmed alternative permits a bounded ejection");
Check(!EjectionBudget.CanReserve(1,1,1,1,true),"existing pending or live passive reservation consumes cap");
Check(!EjectionBudget.CanReserve(1,0,1,2,true),"actual reserve must satisfy configured minimum");
Check(EjectionBudget.CanReserve(1,0,0,0,true),"explicit zero reserve preserves operator opt-in");
foreach (var bad in new[] {0,-1,101})
{
    var rejected=false;
    try { EjectionBudget.Allowed(5,bad,1); }
    catch(ArgumentOutOfRangeException) { rejected=true; }
    Check(rejected,"invalid percent fail closed "+bad);
}
Console.WriteLine($"PASS: all algorithm, allocation and ejection tests. Remapped {moves}/2000; weighted favored B {skew}/2000.");

await ProxyConcurrencyTests.RunAsync();

await DestinationAdmissionTests.RunAsync();

DestinationTelemetryTests.Run();

PeerRateTableTests.Run();

RecoveryTransitionTests.Run();

RiseFallTests.Run();

PrimaryBackupTests.Run();

RecoveryHealthGateTests.Run();

PeerSyncTests.Run();

GatewayClientAddressTests.Run();

GatewayMetricsTests.Run();

SharedMonitorTests.Run();

await CompoundDiagnosticsTests.RunAsync();
