using System.Diagnostics;
using System.Runtime.CompilerServices;
using Microsoft.AspNetCore.Http;
using Yarp.ReverseProxy.LoadBalancing;
using Yarp.ReverseProxy.Model;

/// <summary>Opt-in measured HTTP request work per local effective capacity.
/// No probe traffic, retries, credential state or mutation of approved weights.
/// Destination and cluster state is weakly held for the lifetime of YARP objects.</summary>
public sealed class AdaptiveHttpPolicy : ILoadBalancingPolicy
{
    public string Name=>"Adaptive";
    private sealed class Sample { internal double Milliseconds;internal long Timestamp; }
    private sealed class Cursor { internal long Value=-1; }
    private static readonly ConditionalWeakTable<DestinationState,Sample> Samples=new();
    private readonly ConditionalWeakTable<ClusterState,Cursor> cursors=new();

    public static void Observe(DestinationState destination,double milliseconds)
    {
        if(!double.IsFinite(milliseconds)||milliseconds<0)return;
        milliseconds=Math.Clamp(milliseconds,1,60000);
        var sample=Samples.GetValue(destination,static _=>new Sample());
        lock(sample)
        {
            var now=Stopwatch.GetTimestamp();
            sample.Milliseconds=sample.Timestamp==0||Stopwatch.GetElapsedTime(sample.Timestamp,now).TotalSeconds>=60
                ? milliseconds : sample.Milliseconds*0.8+milliseconds*0.2;
            sample.Timestamp=now;
        }
    }
    private static double? Read(DestinationState destination,long now)
    {
        if(!Samples.TryGetValue(destination,out var sample))return null;
        lock(sample)
        {
            if(sample.Timestamp==0||Stopwatch.GetElapsedTime(sample.Timestamp,now).TotalSeconds>=60)
                return null;
            return sample.Milliseconds;
        }
    }

    public DestinationState? PickDestination(HttpContext context,ClusterState cluster,
        IReadOnlyList<DestinationState> availableDestinations)
    {
        DestinationState? best=null,exploration=null;
        var bestScore=double.PositiveInfinity;
        var ties=0;
        var explorationDistance=int.MaxValue;
        var now=Stopwatch.GetTimestamp();
        var cursor=cursors.GetValue(cluster,static _=>new Cursor());
        var ticket=unchecked((ulong)Interlocked.Increment(ref cursor.Value));
        for(var i=0;i<availableDestinations.Count;i++)
        {
            var destination=availableDestinations[i];
            if(TrafficLifecycle.IsDraining(destination))continue;
            var weight=TrafficLifecycle.EffectiveWeightedRandomWeight(destination,WeightedRandomPolicy.WeightOf(destination));
            var score=LoadBalancingCore.AdaptiveScore(destination.ConcurrentRequestCount,weight,Read(destination,now));
            var distance=LoadBalancingCore.ExplorationDistance(ticket,availableDestinations.Count,i);
            if(distance<explorationDistance){explorationDistance=distance;exploration=destination;}
            if(score<bestScore){best=destination;bestScore=score;ties=1;}
            else if(score==bestScore&&Random.Shared.Next(++ties)==0)best=destination;
        }
        // Exploration is bounded to one ordinary request per eight selections.
        // Never retry, fan out, or explore an unavailable or draining origin.
        return exploration ?? best;
    }
}
