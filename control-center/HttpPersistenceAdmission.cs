// Bound in-flight authority lookups per gateway; do not queue or fall back
// when the shared persistence authority is saturated.
internal sealed class HttpPersistenceAdmission
{
    private readonly SemaphoreSlim slots = new(64, 64);

    internal async Task<bool> TryRunAsync(Func<Task<bool>> operation, CancellationToken cancellation)
    {
        if (cancellation.IsCancellationRequested || !slots.Wait(0)) return false;
        try
        {
            if (cancellation.IsCancellationRequested) return false;
            return await operation().ConfigureAwait(false);
        }
        finally { slots.Release(); }
    }
}
