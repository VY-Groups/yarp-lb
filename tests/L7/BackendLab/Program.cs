using System.Net;
using System.Collections.Concurrent;

// One independent 100ms clock per backend, opt-in for the HA harness only.
using var haHeartbeat = HaProcessHeartbeat.StartFromEnvironment();
if (args.Length != 2 || !int.TryParse(args[0], out var port) ||
    port is < 1025 or > 65535 || args[1] is not ("A" or "B"))
    throw new ArgumentException("BackendLab requires port and node A|B");

var node = args[1];
var state = new LabBackendState();
var builder = WebApplication.CreateBuilder(Array.Empty<string>());
// Keep synthetic backend output bounded under millions of proxy requests.
builder.Logging.AddFilter((provider, category, level) => level >= LogLevel.Warning);
builder.WebHost.UseUrls($"http://127.0.0.1:{port}");
var app = builder.Build();

bool IsLoopback(HttpContext ctx) =>
    ctx.Connection.RemoteIpAddress is { } ip && IPAddress.IsLoopback(ip);

app.MapGet("/health/ready", () =>
    state.Ready ? (IResult)Results.Ok(new { ready = true, node }) : Results.StatusCode(503));
app.MapGet("/health/secondary", () =>
    state.SecondaryReady ? (IResult)Results.Ok(new { ready = true, node }) : Results.StatusCode(503));
app.MapPost("/lab/secondary/{enabled:bool}", (HttpContext ctx, bool enabled) =>
{
    if (!IsLoopback(ctx)) return Results.StatusCode(403);
    state.SecondaryReady = enabled;
    return Results.Ok(new { ready = enabled, node });
});
app.MapGet("/health/match", () => state.MatchMode switch
{
    "wrong-status" => Results.Text("READY", statusCode: 202),
    "wrong-body" => Results.Text("WRONG"),
    "short-body" => Results.Text("REA"),
    _ => Results.Text("READY-extra")
});
app.MapPost("/lab/match/{mode}", (HttpContext ctx, string mode) =>
{
    if (!IsLoopback(ctx) || mode is not ("ready" or "wrong-status" or "wrong-body" or "short-body"))
        return Results.BadRequest();
    state.MatchMode = mode;
    return Results.Ok();
});
app.MapGet("/api/identity", () => Results.Ok(new { node }));
app.MapGet("/api/latency", async (HttpContext ctx) =>
{
    await Task.Delay(node == "A" ? 180 : 5, ctx.RequestAborted);
    return Results.Ok(new { node });
});
app.MapGet("/api/slow", async (HttpContext ctx) =>
{
    await Task.Delay(700, ctx.RequestAborted);
    return Results.Ok(new { node, slow=true });
});
// Disposable acceptance-only endpoint; permits observing concurrent requests
// while the selected destination holds a real forwarded request open.
app.MapGet("/api/hold", async (HttpContext ctx) =>
{
    Interlocked.Increment(ref state.InFlight);
    try
    {
        await Task.Delay(TimeSpan.FromSeconds(5), ctx.RequestAborted);
        return Results.Ok(new { node });
    }
    finally { Interlocked.Decrement(ref state.InFlight); }
});
var committed=new ConcurrentDictionary<string,int>(StringComparer.Ordinal);
app.MapPost("/api/transaction/{id}",(string id) =>
{
    if(id.Length is < 8 or > 80 || id.Any(c=>!char.IsAsciiLetterOrDigit(c)))
        return Results.BadRequest(new {error="Invalid test transaction ID"});
    var count=committed.AddOrUpdate(id,1,(_,value)=>value+1);
    // Deliberately NOT idempotent: second forwarding of the same request is a
    // duplicate side effect which tests can detect explicitly.
    return Results.Ok(new {node,id,appliedCount=count});
});
app.MapGet("/lab/transaction-count/{id}",(string id) =>
    Results.Ok(new {node,id,count=committed.GetValueOrDefault(id)}));
app.MapGet("/api/payload/{bytes:int}", (int bytes) =>
    bytes is >= 1 and <= 65536
        ? (IResult)Results.Bytes(new byte[bytes], "application/octet-stream")
        : Results.BadRequest(new { error = "Payload size must be 1..65536" }));
app.MapGet("/lab/inflight", () => Results.Ok(new { count = Volatile.Read(ref state.InFlight) }));
app.MapPost("/lab/ready/{enabled:bool}", (HttpContext ctx, bool enabled) =>
{
    if (!IsLoopback(ctx)) return Results.StatusCode(403);
    state.Ready = enabled;
    return Results.Ok(new { ready = enabled, node });
});
app.MapGet("/kill/slow", async (HttpContext ctx) =>
{
    Interlocked.Increment(ref state.InFlight);
    try
    {
        await Task.Delay(TimeSpan.FromSeconds(12), ctx.RequestAborted);
        return Results.Ok(new { node, finished = true });
    }
    finally { Interlocked.Decrement(ref state.InFlight); }
});

app.Run();
sealed class LabBackendState
{
    public volatile bool Ready = true;
    public volatile bool SecondaryReady = true;
    public volatile string MatchMode = "ready";
    public int InFlight;
}
