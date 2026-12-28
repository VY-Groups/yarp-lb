// Per-target, bounded monotonic probe evidence. Only the probe loop records
// observations; request/relay selection reads one locked snapshot per target.
internal sealed class L4LatencySample
{
    private readonly object gate = new();
    private bool valid;
    private double milliseconds;
    private long observedAt, recoveredAt;

    internal static bool Uses(string policy) => policy is "FastestResponse" or "Adaptive";

    // At most 16 sequential probes, each with a 500 ms timeout.
    internal static long MaxAge(int intervalSeconds) => 2L * (intervalSeconds * 1000L + 8000);

    internal void Record(double? elapsedMilliseconds, long now, int intervalSeconds)
    {
        lock (gate)
        {
            if (elapsedMilliseconds is not double value || !double.IsFinite(value) || value < 0 || value > 500)
            {
                valid = false;
                return;
            }
            value = Math.Clamp(value,1,500);
            if (!valid || now < observedAt || now - observedAt > MaxAge(intervalSeconds))
            {
                milliseconds = value;
                recoveredAt = now;
            }
            else milliseconds = milliseconds * 0.8 + value * 0.2;
            observedAt = now;
            valid = true;
        }
    }

    internal bool TryScore(long now,int intervalSeconds,int slowStartSeconds,int weight,int active,bool adaptive,
        out double score)
    {
        score = double.PositiveInfinity;
        if (weight is < 1 or > 100 || active < 0 || slowStartSeconds is < 0 or > 600 ||
            intervalSeconds is < 1 or > 60) return false;
        lock(gate)
        {
            // Another probe can publish between capturing now and taking this
            // lock. Never interpret that concurrent observation as time travel.
            now = Math.Max(now,observedAt);
            if (!valid || now - observedAt > MaxAge(intervalSeconds)) return false;
            var ramp = slowStartSeconds == 0 ? 1.0 :
                0.1 + 0.9 * Math.Clamp((now - recoveredAt) / (slowStartSeconds * 1000.0),0,1);
            score = milliseconds / ramp;
            if (adaptive) score *= ((double)active + 1) / weight;
            return true;
        }
    }

    internal static T[] Rank<T>(IReadOnlyList<T> candidates,long cursor,Func<T,L4LatencySample> sample,
        Func<T,int> weight,Func<T,int> active,bool adaptive,int intervalSeconds,int slowStartSeconds,long now)
    {
        if (candidates.Count == 0) return Array.Empty<T>();
        if (candidates.Count > 16) throw new ArgumentOutOfRangeException(nameof(candidates));
        var first=(int)(unchecked((ulong)cursor)%(ulong)candidates.Count);
        var rows=new List<(T Target,double Score)>(candidates.Count);
        for(var i=0;i<candidates.Count;i++)
        {
            var target=candidates[(first+i)%candidates.Count];
            if(sample(target).TryScore(now,intervalSeconds,slowStartSeconds,weight(target),active(target),adaptive,out var score))
                rows.Add((target,score));
        }
        return rows.OrderBy(row=>row.Score).Select(row=>row.Target).ToArray();
    }
}
