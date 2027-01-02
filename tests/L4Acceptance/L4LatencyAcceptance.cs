using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

internal static class L4LatencyAcceptance
{
    private static void Must(bool value,string reason)
    {
        if(!value)throw new InvalidOperationException("FAIL: "+reason);
    }
    private static void Near(double actual,double expected,string reason) =>
        Must(Math.Abs(actual-expected)<0.000001,reason);

    private sealed record Candidate(string Name,L4LatencySample Sample,int Weight,int Active);
    private static void ScoreContracts()
    {
        var sample=new L4LatencySample();
        Must(!sample.TryScore(1000,1,10,1,0,false,out _),"unknown probe unavailable");
        sample.Record(10,1000,1);
        Must(sample.TryScore(1000,1,10,1,0,false,out var initial),"first valid probe");
        Near(initial,100,"initial recovery penalty");
        sample.Record(30,2000,1);
        Must(sample.TryScore(2000,1,0,1,0,false,out var ewma),"smoothed sample");
        Near(ewma,14,"20 percent EWMA");
        Must(sample.TryScore(6000,1,10,1,0,false,out var halfway),"fresh during ramp");
        Near(halfway,14/0.55,"halfway ramp");
        Must(sample.TryScore(11000,1,10,1,0,false,out var full),"fresh at full ramp");
        Near(full,14,"full ramp");
        Must(!sample.TryScore(2001+L4LatencySample.MaxAge(1),1,10,1,0,false,out _),"stale evidence refused");
        var recovery=2001+L4LatencySample.MaxAge(1);
        sample.Record(50,recovery,1);
        Must(sample.TryScore(recovery,1,10,1,0,false,out var afterStale),"fresh after stale period");
        Near(afterStale,500,"stale sample resets both EWMA and ramp");
        sample.Record(null,recovery+1,1);
        Must(!sample.TryScore(recovery+1,1,0,1,0,false,out _),"failed probe immediately refused");
        sample.Record(double.NaN,recovery+2,1);
        Must(!sample.TryScore(recovery+2,1,0,1,0,false,out _),"invalid probe refused");
        sample.Record(501,recovery+3,1);
        Must(!sample.TryScore(recovery+3,1,0,1,0,false,out _),"out-of-budget probe refused");
        sample.Record(0,recovery+4,1);
        Must(sample.TryScore(recovery+4,1,0,1,0,false,out var floor),"valid minimum timing");
        Near(floor,1,"latency floor");

        var fast=new L4LatencySample();fast.Record(2,1000,1);
        var slow=new L4LatencySample();slow.Record(10,1000,1);
        var rows=new[]{new Candidate("fast",fast,1,9),new Candidate("slow",slow,1,0)};
        Candidate[] Rank(Candidate[] candidates,bool adaptive,long cursor=0) =>
            L4LatencySample.Rank(candidates,cursor,t=>t.Sample,t=>t.Weight,t=>t.Active,adaptive,1,0,1000);
        Must(Rank(rows,false)[0].Name=="fast","fastest ignores load");
        Must(Rank(rows,true)[0].Name=="slow","adaptive favors lower projected local work");
        rows[0]=rows[0] with {Weight=10};
        Must(Rank(rows,true)[0].Name=="fast","adaptive respects capacity");
        var ties=new[]{new Candidate("one",fast,1,0),new Candidate("two",fast,1,0)};
        Must(Rank(ties,false,0)[0].Name=="one"&&Rank(ties,false,1)[0].Name=="two","ties rotate");
        var unknown=new Candidate("unknown",new L4LatencySample(),100,0);
        Must(Rank(new[]{unknown,rows[1]},true).Single().Name=="slow","unknown candidate cannot win");
        Console.WriteLine("ADC_L4_LATENCY_SCORE_CONTRACT_PASS");
    }

    // Winsock may deliver ICMP port-unreachable for a reply sent to a
    // retired ephemeral UDP probe/relay as WSAECONNRESET on the next receive.
    // Only this fixture receive error is recoverable; do not mask send errors
    // or other socket failures, and bound consecutive resets.
    private static bool RetiredUdpPeerReset(bool windows,SocketError error,int consecutive) =>
        windows&&error==SocketError.ConnectionReset&&consecutive<8;

    private static void UdpResetContracts()
    {
        Must(RetiredUdpPeerReset(true,SocketError.ConnectionReset,0),"Windows retired UDP peer reset can resume receive");
        Must(!RetiredUdpPeerReset(false,SocketError.ConnectionReset,0),"non-Windows reset remains a failure");
        Must(!RetiredUdpPeerReset(true,SocketError.ConnectionRefused,0),"unrelated receive error remains a failure");
        Must(!RetiredUdpPeerReset(true,SocketError.AddressNotAvailable,0),"invalid local socket remains a failure");
        Must(!RetiredUdpPeerReset(true,SocketError.ConnectionReset,8),"repeated reset budget is bounded");
    }

    internal static async Task RunAsync(string dll,string scratch,CancellationToken outer)
    {
        ScoreContracts();
        UdpResetContracts();
        const int tcpFast=19042,tcpAdaptive=19043,udpFast=19044,udpAdaptive=19045;
        const int tcpBase=19161,udpBase=19171;
        using var lifetime=CancellationTokenSource.CreateLinkedTokenSource(outer);
        lifetime.CancelAfter(TimeSpan.FromSeconds(100));
        var token=lifetime.Token;
        var tcpBackends=new TcpListener?[2];
        var tcpStops=new CancellationTokenSource?[2];
        var tcpTasks=new Task?[2];
        var udpBackends=new UdpClient?[2];
        var udpTasks=new Task?[2];
        var udpHealthy=new[]{1,1};
        var udpDelivered=new long[2];
        var clients=new List<UdpClient>();
        Process? child=null;
        Task<string>? output=null,errors=null;
        var health=new ConcurrentDictionary<string,bool>(StringComparer.Ordinal);

        async Task ServeTcp(TcpListener listener,string id,CancellationToken ct)
        {
            var connections=new List<Task>();
            async Task Echo(TcpClient client)
            {
                using(client)
                {
                    try
                    {
                        using var reader=new StreamReader(client.GetStream(),Encoding.UTF8,leaveOpen:true);
                        using var writer=new StreamWriter(client.GetStream(),new UTF8Encoding(false),leaveOpen:true){AutoFlush=true};
                        while(await reader.ReadLineAsync(ct) is {} line)
                            await writer.WriteLineAsync((id+"|"+line).AsMemory(),ct);
                    }
                    catch(Exception ex) when(ex is IOException or SocketException or OperationCanceledException or ObjectDisposedException){}
                }
            }
            try
            {
                while(!ct.IsCancellationRequested)
                    connections.Add(Echo(await listener.AcceptTcpClientAsync(ct)));
            }
            catch(Exception ex) when(ct.IsCancellationRequested &&
                ex is OperationCanceledException or SocketException or ObjectDisposedException){}
            finally{await Task.WhenAll(connections);}
        }
        void StartTcp(int i)
        {
            var listener=new TcpListener(IPAddress.Loopback,tcpBase+i);
            listener.Server.SetSocketOption(SocketOptionLevel.Socket,SocketOptionName.ReuseAddress,true);
            listener.Start();
            var cts=CancellationTokenSource.CreateLinkedTokenSource(token);
            tcpBackends[i]=listener;tcpStops[i]=cts;
            tcpTasks[i]=ServeTcp(listener,((char)('A'+i)).ToString(),cts.Token);
        }
        async Task StopTcp(int i)
        {
            if(tcpBackends[i] is null)return;
            tcpStops[i]!.Cancel();tcpBackends[i]!.Stop();
            await tcpTasks[i]!;
            tcpStops[i]!.Dispose();tcpBackends[i]=null;
        }
        async Task ServeUdp(UdpClient backend,int i)
        {
            int consecutiveResets=0;
            // A delayed health reply must not block the same backend's receive
            // loop, application echo, or the other listener's probe. Otherwise
            // two concurrent probes can queue and artificially fail the engine's
            // real 500 ms health deadline on a busy hosted runner.
            var delayedProbes=new List<Task>();
            async Task ReplyLater(IPEndPoint peer)
            {
                await Task.Delay(140,token);
                await backend.Client.SendToAsync(Encoding.UTF8.GetBytes("latency-ok"),
                    SocketFlags.None,peer,token);
            }
            try
            {
                while(!token.IsCancellationRequested)
                {
                    for(var pending=delayedProbes.Count-1;pending>=0;pending--)
                    {
                        if(!delayedProbes[pending].IsCompleted)continue;
                        await delayedProbes[pending];delayedProbes.RemoveAt(pending);
                    }
                    UdpReceiveResult packet;
                    try
                    {
                        packet=await backend.ReceiveAsync(token);
                        consecutiveResets=0;
                    }
                    catch(SocketException ex) when(RetiredUdpPeerReset(OperatingSystem.IsWindows(),
                        ex.SocketErrorCode,consecutiveResets))
                    {
                        if(token.IsCancellationRequested)break;
                        consecutiveResets++;
                        Console.WriteLine("ADC_L4_LATENCY_RETIRED_UDP_PEER_RESET "+i);
                        continue;
                    }
                    var message=Encoding.UTF8.GetString(packet.Buffer);
                    if(message=="latency-check")
                    {
                        if(Volatile.Read(ref udpHealthy[i])==0)continue;
                        if(i==1)
                        {
                            Must(delayedProbes.Count<16,"bounded delayed probe fixture");
                            delayedProbes.Add(ReplyLater(packet.RemoteEndPoint));
                        }
                        else await backend.Client.SendToAsync(Encoding.UTF8.GetBytes("latency-ok"),
                            SocketFlags.None,packet.RemoteEndPoint,token);
                        continue;
                    }
                    Interlocked.Increment(ref udpDelivered[i]);
                    await backend.Client.SendToAsync(Encoding.UTF8.GetBytes(((char)('A'+i))+"|"+message),
                        SocketFlags.None,packet.RemoteEndPoint,token);
                }
            }
            catch(Exception ex) when(token.IsCancellationRequested &&
                (ex is OperationCanceledException or ObjectDisposedException ||
                 ex is SocketException socket &&
                    socket.SocketErrorCode is SocketError.OperationAborted or SocketError.Interrupted)){}
            finally
            {
                try { await Task.WhenAll(delayedProbes); }
                catch(OperationCanceledException) when(token.IsCancellationRequested){}
            }
        }
        object Listener(string name,int port,int backendBase,string policy) =>new
        {
            Name=name,ListenHost="127.0.0.1",ListenPort=port,BalancingPolicy=policy,
            SlowStartSeconds=policy=="Adaptive"?3:0,ProbeIntervalSeconds=1,
            UdpProbeIntervalSeconds=1,UdpProbePayload="latency-check",UdpProbeExpectedResponse="latency-ok",
            UdpIdleTimeoutSeconds=90,
            Backends=Enumerable.Range(0,2).Select(i=>new{Host="127.0.0.1",Port=backendBase+i,Weight=1}).ToArray()
        };
        async Task<string> Tcp(int port,string message)
        {
            using var deadline=CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromSeconds(4));
            using var client=new TcpClient(AddressFamily.InterNetwork);
            await client.ConnectAsync(IPAddress.Loopback,port,deadline.Token);
            using var reader=new StreamReader(client.GetStream(),Encoding.UTF8,leaveOpen:true);
            using var writer=new StreamWriter(client.GetStream(),new UTF8Encoding(false),leaveOpen:true){AutoFlush=true};
            await writer.WriteLineAsync(message.AsMemory(),deadline.Token);
            return await reader.ReadLineAsync(deadline.Token)??throw new IOException("Unexpected TCP EOF");
        }
        UdpClient NewUdp(int port)
        {
            var client=new UdpClient(AddressFamily.InterNetwork);
            clients.Add(client);client.Connect(IPAddress.Loopback,port);
            return client;
        }
        async Task<string> Udp(UdpClient client,string message)
        {
            using var deadline=CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromSeconds(4));
            await client.SendAsync(Encoding.UTF8.GetBytes(message),deadline.Token);
            return Encoding.UTF8.GetString((await client.ReceiveAsync(deadline.Token)).Buffer);
        }
        async Task Health(int i,bool expected)
        {
            using var deadline=CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromSeconds(15));
            var suffixTcp=" 127.0.0.1:"+(tcpBase+i);
            var suffixUdp=" 127.0.0.1:"+(udpBase+i);
            var keys=new[]{"L4_TCP_HEALTH latency-tcp-fast"+suffixTcp,
                "L4_TCP_HEALTH latency-tcp-adaptive"+suffixTcp,
                "L4_UDP_HEALTH latency-udp-fast"+suffixUdp,
                "L4_UDP_HEALTH latency-udp-adaptive"+suffixUdp};
            while(!keys.All(k=>health.TryGetValue(k,out var current)&&current==expected))
            {
                Must(child is not null&&!child.HasExited,"native latency process remains alive");
                await Task.Delay(50,deadline.Token);
            }
        }
        async Task RefusedTcp(int port)
        {
            using var deadline=CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromSeconds(3));
            using var client=new TcpClient(AddressFamily.InterNetwork);
            await client.ConnectAsync(IPAddress.Loopback,port,deadline.Token);
            var closed=false;
            try{closed=await client.GetStream().ReadAsync(new byte[1],deadline.Token)==0;}
            catch(IOException){closed=true;}
            catch(SocketException){closed=true;}
            Must(closed,"all-down latency TCP closes without upstream payload");
        }
        async Task RefusedUdp(int port)
        {
            var before=udpDelivered.Select((_,i)=>Interlocked.Read(ref udpDelivered[i])).ToArray();
            var client=NewUdp(port);
            await client.SendAsync(Encoding.UTF8.GetBytes("must-not-forward"),token);
            using var deadline=CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromMilliseconds(900));
            var replied=false;
            try{await client.ReceiveAsync(deadline.Token);replied=true;}
            catch(OperationCanceledException) when(deadline.IsCancellationRequested&&!token.IsCancellationRequested){}
            Must(!replied&&Enumerable.Range(0,2).All(i=>Interlocked.Read(ref udpDelivered[i])==before[i]),
                "all-down latency UDP drops new datagram without upstream delivery");
        }
        try
        {
            for(var i=0;i<2;i++)
            {
                StartTcp(i);
                var backend=new UdpClient(new IPEndPoint(IPAddress.Loopback,udpBase+i));
                // Unconnected Windows UDP servers can receive an ICMP
                // port-unreachable from a retired ephemeral health probe.
                // Disable that asynchronous notification for the disposable
                // backend socket only; no application datagram retry, deadline
                // increase, or shipping health/admission policy change.
                if(OperatingSystem.IsWindows())
                    backend.Client.IOControl(unchecked((int)0x9800000C),new byte[4],null);
                udpBackends[i]=backend;udpTasks[i]=ServeUdp(backend,i);
            }
            var config=Path.Combine(scratch,"l4-latency.json");
            File.WriteAllText(config,JsonSerializer.Serialize(new{
                AllowNonLoopbackListeners=false,
                Tcp=new[]{Listener("latency-tcp-fast",tcpFast,tcpBase,"FastestResponse"),
                    Listener("latency-tcp-adaptive",tcpAdaptive,tcpBase,"Adaptive")},
                Udp=new[]{Listener("latency-udp-fast",udpFast,udpBase,"FastestResponse"),
                    Listener("latency-udp-adaptive",udpAdaptive,udpBase,"Adaptive")}
            }));
            var plan=Path.Combine(scratch,"l4-latency-plan.json");
            File.WriteAllText(plan,JsonSerializer.Serialize(new{Version=1,Listeners=new[]{
                new{Id="gateway-http",Ip="127.0.0.1",Port=18080,Protocol="HTTP"},
                new{Id="gateway-https",Ip="127.0.0.1",Port=18443,Protocol="HTTPS3"},
                new{Id="gateway-admin",Ip="127.0.0.2",Port=19443,Protocol="ADMIN"},
                new{Id="gateway-metrics",Ip="127.0.0.2",Port=19444,Protocol="METRICS"},
                new{Id="latency-tcp-fast",Ip="127.0.0.1",Port=tcpFast,Protocol="TCP"},
                new{Id="latency-tcp-adaptive",Ip="127.0.0.1",Port=tcpAdaptive,Protocol="TCP"},
                new{Id="latency-udp-fast",Ip="127.0.0.1",Port=udpFast,Protocol="UDP"},
                new{Id="latency-udp-adaptive",Ip="127.0.0.1",Port=udpAdaptive,Protocol="UDP"}
            }}));
            var start=new ProcessStartInfo("dotnet"){WorkingDirectory=Path.GetDirectoryName(dll)!,
                UseShellExecute=false,RedirectStandardOutput=true,RedirectStandardError=true};
            start.ArgumentList.Add(dll);start.ArgumentList.Add(config);
            start.Environment["GATEWAYCORE_ADC_LISTENER_PLAN_FILE"]=plan;
            child=Process.Start(start)??throw new InvalidOperationException("Cannot start latency engine");
            async Task<string> ReadOutput()
            {
                var log=new StringBuilder();
                while(await child.StandardOutput.ReadLineAsync() is {} line)
                {
                    log.AppendLine(line);
                    if(line.StartsWith("L4_TCP_HEALTH latency-",StringComparison.Ordinal)||
                       line.StartsWith("L4_UDP_HEALTH latency-",StringComparison.Ordinal))
                    {
                        var separator=line.LastIndexOf(' ');
                        health[line[..separator]]=line[(separator+1)..]=="healthy=True";
                    }
                }
                return log.ToString();
            }
            output=ReadOutput();errors=child.StandardError.ReadToEndAsync();
            await Health(0,true);await Health(1,true);
            // Allow at least two additional observations of the controlled
            // 140 ms UDP probe delay before asserting ranking. No traffic retry.
            await Task.Delay(2600,token);
            for(var i=0;i<6;i++)
                Must(await Udp(NewUdp(udpFast),"fast")=="A|fast","actual UDP probe RTT selects faster backend");
            Must((await Tcp(tcpFast,"tcp")) is "A|tcp" or "B|tcp","TCP connect-latency policy forwards actual stream");
            Must((await Tcp(tcpAdaptive,"tcp")) is "A|tcp" or "B|tcp","adaptive TCP forwards actual stream");
            Must((await Udp(NewUdp(udpAdaptive),"udp")) is "A|udp" or "B|udp","adaptive UDP forwards actual datagram");
            await StopTcp(0);Volatile.Write(ref udpHealthy[0],0);await Health(0,false);await Health(1,true);
            Console.WriteLine("ADC_L4_LATENCY_FALLBACK_READY");
            var pinnedFast=NewUdp(udpFast);var pinnedAdaptive=NewUdp(udpAdaptive);
            Must(await Tcp(tcpFast,"fallback")=="B|fallback"&&await Tcp(tcpAdaptive,"fallback")=="B|fallback",
                "both TCP latency policies exclude failed probe");
            Must(await Udp(pinnedFast,"fallback")=="B|fallback"&&await Udp(pinnedAdaptive,"fallback")=="B|fallback",
                "both UDP latency policies exclude failed probe");
            StartTcp(0);Volatile.Write(ref udpHealthy[0],1);await Health(0,true);
            await Task.Delay(2600,token);
            Must(await Udp(NewUdp(udpFast),"restored")=="A|restored","faster UDP backend restored by successful probes");
            Must(await Udp(pinnedFast,"pinned")=="B|pinned"&&await Udp(pinnedAdaptive,"pinned")=="B|pinned",
                "existing relays remain pinned after recovery");
            await StopTcp(1);Volatile.Write(ref udpHealthy[1],0);await Health(1,false);await Health(0,true);
            Console.WriteLine("ADC_L4_LATENCY_SOLE_BACKEND_READY");
            Must(await Tcp(tcpFast,"only")=="A|only"&&await Tcp(tcpAdaptive,"only")=="A|only"&&
                 await Udp(NewUdp(udpFast),"only")=="A|only"&&await Udp(NewUdp(udpAdaptive),"only")=="A|only",
                 "sole fresh backend accepts traffic including adaptive ramp");
            await StopTcp(0);Volatile.Write(ref udpHealthy[0],0);await Health(0,false);
            await RefusedTcp(tcpFast);await RefusedTcp(tcpAdaptive);
            await RefusedUdp(udpFast);await RefusedUdp(udpAdaptive);
            StartTcp(1);Volatile.Write(ref udpHealthy[1],1);await Health(1,true);
            Console.WriteLine("ADC_L4_LATENCY_RECOVERY_READY");
            Must(await Tcp(tcpFast,"recovery")=="B|recovery"&&await Tcp(tcpAdaptive,"recovery")=="B|recovery"&&
                 await Udp(NewUdp(udpFast),"recovery")=="B|recovery"&&await Udp(NewUdp(udpAdaptive),"recovery")=="B|recovery",
                "both latency policies recover all-down pool without restart");
            Must(!child.HasExited,"latency native engine remains running");
            Console.WriteLine("ADC_L4_LATENCY_ADAPTIVE_REAL_SOCKET_PASS");
        }
        finally
        {
            lifetime.Cancel();
            try { await Task.WhenAll(udpTasks.OfType<Task>()); }
            finally
            {
                foreach(var client in clients)client.Dispose();
                if(child is not null)
                {
                    if(!child.HasExited)child.Kill(entireProcessTree:true);
                    await child.WaitForExitAsync();
                    if(output is not null)Console.WriteLine("Latency L4 stdout: "+await output);
                    if(errors is not null)Console.WriteLine("Latency L4 stderr: "+await errors);
                    child.Dispose();
                }
                for(var i=0;i<2;i++)await StopTcp(i);
                foreach(var backend in udpBackends)backend?.Dispose();
            }
        }
    }
}
