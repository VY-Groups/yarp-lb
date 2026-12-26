// Per-listener backend reservation. A zero cap retains the existing
// listener-wide bound. Probes never reserve a data-flow slot.
internal static class L4FlowCapacity
{
    internal static bool HasCapacity(ref int active,int maximum) =>
        maximum==0||Volatile.Read(ref active)<maximum;
    internal static bool TryReserve(ref int active,int maximum)
    {
        while(true)
        {
            var current=Volatile.Read(ref active);
            if(current<0||current==int.MaxValue||(maximum>0&&current>=maximum))return false;
            if(Interlocked.CompareExchange(ref active,current+1,current)==current)return true;
        }
    }
}
