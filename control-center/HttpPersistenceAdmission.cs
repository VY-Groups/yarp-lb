// Bound in-flight authority lookups per gateway; do not queue or fall back
// when the shared persistence authority is saturated.
internal sealed class HttpPersistenceAdmission
{
    internal const int Limit = 64;
    private readonly SemaphoreSlim slots = new(Limit, Limit);
    private long rejected, cancelled;

    internal int InFlight => Limit - slots.CurrentCount;
    internal long Rejected => Interlocked.Read(ref rejected);
    internal long Cancelled => Interlocked.Read(ref cancelled);

    internal async Task<bool> TryRunAsync(Func<Task<bool>> operation, CancellationToken cancellation)
    {
        if (cancellation.IsCancellationRequested) return false;
        if (!slots.Wait(0))
        {
            Interlocked.Increment(ref rejected);
            return false;
        }
        try
        {
            if (cancellation.IsCancellationRequested) return false;
            return await operation().ConfigureAwait(false);
        }
        finally
        {
            if (cancellation.IsCancellationRequested) Interlocked.Increment(ref cancelled);
            slots.Release();
        }
    }
}
