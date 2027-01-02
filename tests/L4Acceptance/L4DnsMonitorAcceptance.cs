using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

internal static class L4DnsMonitorAcceptance
{
    private static void Must(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException("FAIL: " + message);
    }

    private static byte[] Answer(byte[] query, byte[] address)
    {
        var response = new byte[query.Length + 12 + address.Length];
        query.CopyTo(response, 0);
        response[2] = 0x84;
        response[7] = 1;
        byte[] record = [0xc0, 12, 0, (byte)(address.Length == 4 ? 1 : 28), 0, 1, 0, 0, 0, 30, 0, (byte)address.Length];
        record.CopyTo(response, query.Length);
        address.CopyTo(response, query.Length + record.Length);
        return response;
    }

    private static void WireContracts()
    {
        foreach (var address in new[] { "192.0.2.1", "2001:db8::1" })
        {
            Must(L4DnsMonitor.TryCreate(new JsonObject { ["Name"] = "health.example.test", ["ExpectedAddress"] = address }, out var monitor), "valid DNS probe");
            var request = monitor!.CreateQuery();
            Must(request[2] == 0 && request[3] == 0 && request[5] == 1, "one non-recursive question");
            var normal = Answer(request, IPAddress.Parse(address).GetAddressBytes());
            Must(monitor.Matches(request, normal), "valid authoritative DNS answer");
            foreach (var (offset, mask) in new (int, byte)[] {
                (0, 1), (2, 4), (2, 2), (3, 3), (5, 1), (7, 1), (9, 1), (11, 1),
                (13, 1), (request.Length + 1, 1),
                (request.Length + 3, 1), (request.Length + 5, 1), (request.Length + 11, 1),
                (normal.Length - 1, 1) })
            {
                var bad = (byte[])normal.Clone();
                bad[offset] ^= mask;
                Must(!monitor.Matches(request, bad), "malformed/mismatched DNS response " + offset);
            }
            for (var length = 0; length < normal.Length; length++)
                Must(!monitor.Matches(request, normal.AsSpan(0, length)), "truncated DNS answer");
            Must(!monitor.Matches(request, normal.Concat(new byte[] { 0 }).ToArray()), "trailing byte refused");
            var uncompressed = normal.Take(request.Length)
                .Concat(request.Skip(12).Take(request.Length - 16))
                .Concat(normal.Skip(request.Length + 2)).ToArray();
            Must(monitor.Matches(request, uncompressed), "direct uncompressed answer");
        }
        Console.WriteLine("PASS: authoritative DNS wire validation and refusal");
    }

    internal static async Task RunAsync(string dll, string scratch, CancellationToken token)
    {
        WireContracts();
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(token);
        lifetime.CancelAfter(TimeSpan.FromSeconds(35));
        var ct = lifetime.Token;
        using var backend = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var reservation = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var backendPort = ((IPEndPoint)backend.Client.LocalEndPoint!).Port;
        var port = ((IPEndPoint)reservation.Client.LocalEndPoint!).Port;
        reservation.Close();
        int good = 0, forwarded = 0;
        async Task Serve()
        {
            while (!ct.IsCancellationRequested)
            {
                var message = await backend.ReceiveAsync(ct);
                byte[] reply;
                if (message.Buffer.SequenceEqual("data"u8.ToArray()))
                {
                    Interlocked.Increment(ref forwarded);
                    reply = "echo"u8.ToArray();
                }
                else
                {
                    reply = Answer(message.Buffer, new byte[] { 192, 0, 2, 1 });
                    if (Volatile.Read(ref good) == 0) reply[0] ^= 1;
                }
                await backend.SendAsync(reply, message.RemoteEndPoint, ct);
            }
        }
        var server = Serve();
        var file = Path.Combine(scratch, "dns-monitor.json");
        await File.WriteAllTextAsync(file, JsonSerializer.Serialize(new
        {
            Tcp = Array.Empty<object>(),
            Udp = new[] { new { Name = "dns-monitor", ListenHost = "127.0.0.1", ListenPort = port,
                MonitorProfile = "dns-ready", UdpDnsProbe = new { Name = "health.example.test", ExpectedAddress = "192.0.2.1" },
                UdpProbeIntervalSeconds = 1, Backends = new[] { new { Host = "127.0.0.1", Port = backendPort } } } },
            MonitorProfiles = new Dictionary<string,object> { ["dns-ready"] = new {
                Protocol = "UDP", Settings = new {
                    UdpDnsProbe = new { Name = "health.example.test", ExpectedAddress = "192.0.2.1" },
                    UdpProbeIntervalSeconds = 1
                }
            }}
        }), ct);
        var start = new ProcessStartInfo("dotnet") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        start.ArgumentList.Add(dll);
        start.ArgumentList.Add(file);
        using var process = Process.Start(start) ?? throw new InvalidOperationException("L4 start failed");
        var lines = new System.Collections.Concurrent.ConcurrentQueue<string>();
        process.OutputDataReceived += (_, e) => { if (e.Data is not null) lines.Enqueue(e.Data); };
        process.ErrorDataReceived += (_, e) => { if (e.Data is not null) lines.Enqueue(e.Data); };
        process.BeginOutputReadLine(); process.BeginErrorReadLine();
        async Task WaitFor(Func<bool> condition)
        {
            while (!condition())
            {
                Must(!process.HasExited, "DNS L4 engine exited: " + string.Join("\n", lines));
                await Task.Delay(50, ct);
            }
        }
        async Task<bool> Flow()
        {
            using var peer = new UdpClient(AddressFamily.InterNetwork);
            peer.Connect(IPAddress.Loopback, port);
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
            deadline.CancelAfter(350);
            await peer.SendAsync("data"u8.ToArray(), deadline.Token);
            try { return (await peer.ReceiveAsync(deadline.Token)).Buffer.SequenceEqual("echo"u8.ToArray()); }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return false; }
        }
        try
        {
            await WaitFor(() => lines.Any(x => x.Contains("L4_UDP_READY dns-monitor")));
            Must(!await Flow() && Volatile.Read(ref forwarded) == 0, "unknown/bad DNS probe must not forward");
            Volatile.Write(ref good, 1);
            await WaitFor(() => lines.Any(x => x.Contains("dns-monitor") && x.Contains("healthy=True")));
            Must(await Flow(), "valid DNS answer enables new UDP sessions");
            Volatile.Write(ref good, 0);
            await WaitFor(() => lines.Any(x => x.Contains("dns-monitor") && x.Contains("healthy=False")));
            var count = Volatile.Read(ref forwarded);
            Must(!await Flow() && Volatile.Read(ref forwarded) == count, "invalid DNS answer blocks new UDP sessions");
            Volatile.Write(ref good, 1);
            await WaitFor(() => lines.Count(x => x.Contains("dns-monitor") && x.Contains("healthy=True")) >= 2);
            Must(await Flow(), "valid DNS recovery restores forwarding");
            Console.WriteLine("PASS: real UDP DNS monitor fail-closed, activation and recovery");
        }
        finally
        {
            if (!process.HasExited) process.Kill(entireProcessTree: true);
            await process.WaitForExitAsync(CancellationToken.None);
            lifetime.Cancel();
            try { await server; } catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        }
    }
}
