using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Nodes;

internal static class L4TcpApplicationMonitorAcceptance
{
    private static void Must(bool value, string message)
    {
        if (!value) throw new InvalidOperationException("FAIL: " + message);
        Console.WriteLine("PASS: " + message);
    }

    private static JsonObject Probe() => new()
    {
        ["RequestBase64"] = Convert.ToBase64String("PING\r\n"u8),
        ["ExpectedPrefixBase64"] = Convert.ToBase64String("PONG\r\n"u8)
    };

    internal static async Task RunAsync(string dll, string scratch, CancellationToken token)
    {
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(token);
        lifetime.CancelAfter(TimeSpan.FromSeconds(75));
        var ct = lifetime.Token;
        var banner = new JsonObject { ["RequestBase64"] = "", ["ExpectedPrefixBase64"] = "QkFOTkVS" };
        Must(L4TcpApplicationMonitor.TryCreate(JsonSerializer.SerializeToElement(banner), out var bannerMonitor),
            "server-first banner probe configuration is valid");
        using (var stream = new MemoryStream("BANNER trailing application bytes"u8.ToArray()))
        {
            Must(await bannerMonitor!.MatchAsync(stream, ct) && stream.Position == 6,
                "banner prefix is matched without writing request bytes or consuming suffix");
        }
        Must(L4TcpApplicationMonitor.ValidUntil(1000, 2, 16) == 12000,
            "freshness deadline includes bounded probe cycle and scheduling allowance");

        using var backend = new TcpListener(IPAddress.Loopback, 0);
        backend.Start();
        var backendPort = ((IPEndPoint)backend.LocalEndpoint).Port;
        using var reservation = new TcpListener(IPAddress.Loopback, 0);
        reservation.Start();
        var port = ((IPEndPoint)reservation.LocalEndpoint).Port;
        reservation.Stop();
        int mode = 0, forwarded = 0;
        int[] observations = new int[4];
        var workers = new ConcurrentBag<Task>();
        async Task Handle(TcpClient connection)
        {
            using (connection)
            {
                try
                {
                    var stream = connection.GetStream();
                    var incoming = new byte[6];
                    while (!ct.IsCancellationRequested)
                    {
                        await stream.ReadExactlyAsync(incoming, ct);
                        if (incoming.AsSpan().SequenceEqual("DATA\r\n"u8))
                        {
                            Interlocked.Increment(ref forwarded);
                            await stream.WriteAsync("ECHO\r\n"u8.ToArray(), ct);
                        }
                        else if (incoming.AsSpan().SequenceEqual("PING\r\n"u8))
                        {
                            int current = Volatile.Read(ref mode);
                            Interlocked.Increment(ref observations[current]);
                            if (current == 0)
                                await stream.WriteAsync("FAIL\r\n"u8.ToArray(), ct);
                            else if (current == 1)
                            {
                                // TCP fragmentation is legal; suffix intentionally ignored.
                                await stream.WriteAsync("PO"u8.ToArray(), ct);
                                await Task.Delay(40, ct);
                                await stream.WriteAsync("NG\r\nextra"u8.ToArray(), ct);
                            }
                            else
                            {
                                await stream.WriteAsync("PON"u8.ToArray(), ct);
                                if (current == 3) await Task.Delay(900, ct);
                            }
                            return;
                        }
                        else throw new InvalidDataException("Unexpected test fixture request.");
                    }
                }
                catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException) { }
            }
        }
        async Task Serve()
        {
            try
            {
                while (!ct.IsCancellationRequested)
                    workers.Add(Handle(await backend.AcceptTcpClientAsync(ct)));
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        }
        var server = Serve();
        var listener = new JsonObject
        {
            ["Name"] = "tcp-app-monitor", ["ListenHost"] = "127.0.0.1", ["ListenPort"] = port,
            ["ProbeIntervalSeconds"] = 1, ["TcpApplicationProbe"] = Probe(),
            ["Backends"] = new JsonArray(new JsonObject { ["Host"] = "127.0.0.1", ["Port"] = backendPort })
        };
        listener["MonitorProfile"]="tcp-ready";
        var config = new JsonObject { ["Tcp"] = new JsonArray(listener), ["Udp"] = new JsonArray(),
            ["MonitorProfiles"]=new JsonObject { ["tcp-ready"]=new JsonObject {
                ["Protocol"]="TCP",["Settings"]=new JsonObject {
                    ["ProbeIntervalSeconds"]=1,["TcpApplicationProbe"]=Probe()
                }
            }}
        };
        var file = Path.Combine(scratch, "tcp-app-monitor.json");
        Process Start(string path)
        {
            var start = new ProcessStartInfo("dotnet") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
            start.ArgumentList.Add(dll); start.ArgumentList.Add(path);
            return Process.Start(start) ?? throw new InvalidOperationException("L4 start failed");
        }

        // Exercise the actual native startup contract, not only the shared parser.
        foreach (var variant in new[] { "null", "alias", "proxy", "udp", "malformed", "mixed", "interval-alias", "profile-missing", "profile-divergence", "profile-link-alias" })
        {
            var rejected = config.DeepClone().AsObject();
            var row = rejected["Tcp"]![0]!.AsObject();
            // Keep the original native parser rejection tests independent of
            // profile mismatch; only the new variants use the linked contract.
            if (!variant.StartsWith("profile-",StringComparison.Ordinal))
            {
                rejected.Remove("MonitorProfiles");
                row.Remove("MonitorProfile");
            }
            switch (variant)
            {
                case "null": row["TcpApplicationProbe"] = null; break;
                case "alias":
                    row["tcpApplicationProbe"] = row["TcpApplicationProbe"]!.DeepClone();
                    row.Remove("TcpApplicationProbe"); break;
                case "proxy": row["SendProxyProtocolV1"] = true; break;
                case "udp":
                    rejected["Udp"] = new JsonArray(row.DeepClone());
                    rejected["Tcp"] = new JsonArray(); break;
                case "malformed": row["TcpApplicationProbe"]!["ExpectedPrefixBase64"] = "bad"; break;
                case "mixed": row["UdpProbePayload"] = "wrong-protocol"; row["UdpProbeExpectedResponse"] = "reply"; break;
                case "interval-alias": row.Remove("ProbeIntervalSeconds"); row["probeIntervalSeconds"] = 1; break;
                case "profile-missing": rejected.Remove("MonitorProfiles"); break;
                case "profile-divergence": rejected["MonitorProfiles"]!["tcp-ready"]!["Settings"]!["ProbeIntervalSeconds"]=2; break;
                case "profile-link-alias": row.Remove("MonitorProfile"); row["monitorProfile"]="tcp-ready"; break;
            }
            var invalidFile = Path.Combine(scratch, "tcp-app-rejected-" + variant + ".json");
            await File.WriteAllTextAsync(invalidFile, rejected.ToJsonString(), ct);
            using var invalid = Start(invalidFile);
            var stdout = invalid.StandardOutput.ReadToEndAsync(ct);
            var stderr = invalid.StandardError.ReadToEndAsync(ct);
            try
            {
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
                deadline.CancelAfter(TimeSpan.FromSeconds(10));
                await invalid.WaitForExitAsync(deadline.Token);
                Must(invalid.ExitCode != 0 && !(await stdout).Contains("L4_TCP_READY") &&
                    !(await stdout).Contains("L4_UDP_READY"), "native startup rejects " + variant + " TCP probe before binding");
                await stderr;
            }
            finally
            {
                if (!invalid.HasExited) invalid.Kill(entireProcessTree: true);
                await invalid.WaitForExitAsync(CancellationToken.None);
            }
        }
        await File.WriteAllTextAsync(file, config.ToJsonString(), ct);
        using var process = Start(file);
        var lines = new ConcurrentQueue<string>();
        process.OutputDataReceived += (_, e) => { if (e.Data is not null) lines.Enqueue(e.Data); };
        process.ErrorDataReceived += (_, e) => { if (e.Data is not null) lines.Enqueue(e.Data); };
        process.BeginOutputReadLine(); process.BeginErrorReadLine();
        int HealthyEvents() => lines.Count(x => x.Contains("L4_TCP_HEALTH tcp-app-monitor") && x.Contains("healthy=True"));
        int UnhealthyEvents() => lines.Count(x => x.Contains("L4_TCP_HEALTH tcp-app-monitor") && x.Contains("healthy=False"));
        async Task WaitFor(Func<bool> condition)
        {
            while (!condition())
            {
                if (process.HasExited) throw new InvalidOperationException("TCP monitor process exited: " + string.Join("\n", lines));
                await Task.Delay(50, ct);
            }
        }
        async Task<bool> Data(TcpClient? existing = null)
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
            deadline.CancelAfter(TimeSpan.FromSeconds(2));
            using var fresh = existing is null ? new TcpClient(AddressFamily.InterNetwork) : null;
            var peer = existing ?? fresh!;
            try
            {
                if (existing is null) await peer.ConnectAsync(IPAddress.Loopback, port, deadline.Token);
                var stream = peer.GetStream();
                await stream.WriteAsync("DATA\r\n"u8.ToArray(), deadline.Token);
                var response = new byte[6];
                await stream.ReadExactlyAsync(response, deadline.Token);
                return response.AsSpan().SequenceEqual("ECHO\r\n"u8);
            }
            catch (Exception ex) when (!ct.IsCancellationRequested && ex is (IOException or SocketException or OperationCanceledException))
            { return false; }
        }
        try
        {
            await WaitFor(() => lines.Any(x => x.Contains("L4_TCP_READY tcp-app-monitor")) && Volatile.Read(ref observations[0]) > 0);
            Must(!await Data() && Volatile.Read(ref forwarded) == 0, "unknown and wrong TCP prefix do not admit new traffic");
            Volatile.Write(ref mode, 1);
            await WaitFor(() => HealthyEvents() >= 1);
            Must(await Data(), "fragmented TCP response prefix enables actual forwarding");
            using var established = new TcpClient(AddressFamily.InterNetwork);
            await established.ConnectAsync(IPAddress.Loopback, port, ct);
            Must(await Data(established), "established application traffic uses its own connection");
            foreach (int invalidMode in new[] { 0, 2, 3 })
            {
                int badCount = UnhealthyEvents(), goodCount = HealthyEvents();
                Volatile.Write(ref mode, invalidMode);
                await WaitFor(() => UnhealthyEvents() > badCount);
                int before = Volatile.Read(ref forwarded);
                Must(!await Data() && Volatile.Read(ref forwarded) == before,
                    "invalid TCP probe mode " + invalidMode + " refuses new streams");
                Must(await Data(established), "invalid TCP probe does not terminate an established stream");
                Volatile.Write(ref mode, 1);
                await WaitFor(() => HealthyEvents() > goodCount);
                Must(await Data(), "valid TCP prefix restores new connections");
            }
        }
        finally
        {
            if (!process.HasExited) process.Kill(entireProcessTree: true);
            await process.WaitForExitAsync(CancellationToken.None);
            lifetime.Cancel();
            await server;
            await Task.WhenAll(workers);
        }
    }
}
