using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

internal static class L4BackendCapacityAcceptance
{
    static void Must(bool ok,string label)
    {
        if(!ok)throw new InvalidOperationException("FAIL: "+label);
        Console.WriteLine("PASS: "+label);
    }
    internal static async Task RunAsync(string dll,string scratch,CancellationToken outer)
    {
        var active=0;
        var admitted=0;
        Parallel.For(0,128,_=>{
            if(L4FlowCapacity.TryReserve(ref active,4))Interlocked.Increment(ref admitted);
        });
        Must(active==4&&admitted==4,"concurrent backend reservations never exceed cap");
        for(var i=0;i<4;i++)Interlocked.Decrement(ref active);
        Must(active==0&&L4FlowCapacity.TryReserve(ref active,4),"released capacity reusable");
        const int tcpPort=19046,udpPort=19047;
        const int tcpBase=19181,udpBase=19191;
        using var lifetime=CancellationTokenSource.CreateLinkedTokenSource(outer);
        lifetime.CancelAfter(TimeSpan.FromSeconds(45));
        var token=lifetime.Token;
        var listeners=new TcpListener?[2];
        var udp=new UdpClient?[2];
        var tasks=new List<Task>();
        var udpDelivered=new long[2];
        var tcpDelivered=new long[2];
        var clients=new List<UdpClient>();
        var streams=new List<TcpClient>();
        Process? child=null;
        Task<string>? output=null,errors=null;
        var ready=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var retired=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        async Task ServeTcp(TcpListener listener,int index)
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
                        while(await reader.ReadLineAsync(token) is {} line)
                        {
                            Interlocked.Increment(ref tcpDelivered[index]);
                            await writer.WriteLineAsync((((char)('A'+index))+"|"+line).AsMemory(),token);
                        }
                    }
                    catch(Exception ex) when(ex is IOException or SocketException or OperationCanceledException or ObjectDisposedException){}
                }
            }
            try
            {
                while(!token.IsCancellationRequested)
                    connections.Add(Echo(await listener.AcceptTcpClientAsync(token)));
            }
            catch(Exception ex) when(token.IsCancellationRequested&&
                ex is SocketException or OperationCanceledException or ObjectDisposedException){}
            finally{await Task.WhenAll(connections);}
        }
        async Task ServeUdp(UdpClient backend,int index)
        {
            try
            {
                while(!token.IsCancellationRequested)
                {
                    var packet=await backend.ReceiveAsync(token);
                    Interlocked.Increment(ref udpDelivered[index]);
                    var response=Encoding.UTF8.GetBytes(((char)('A'+index))+"|"+Encoding.UTF8.GetString(packet.Buffer));
                    await backend.SendAsync(response,packet.RemoteEndPoint,token);
                }
            }
            catch(Exception ex) when(token.IsCancellationRequested&&
                ex is SocketException or OperationCanceledException or ObjectDisposedException){}
        }
        object Listener(string name,int listenPort,int backendBase) => new
        {
            Name=name,ListenHost="127.0.0.1",ListenPort=listenPort,BalancingPolicy="RoundRobin",
            TcpMaxConnections=16,UdpMaxSessions=16,UdpIdleTimeoutSeconds=4,ProbeIntervalSeconds=1,
            Backends=Enumerable.Range(0,2).Select(i=>new{Host="127.0.0.1",Port=backendBase+i,MaxActiveFlows=1}).ToArray()
        };
        async Task<TcpClient> Connect()
        {
            var client=new TcpClient(AddressFamily.InterNetwork);
            streams.Add(client);
            await client.ConnectAsync(IPAddress.Loopback,tcpPort,token);
            return client;
        }
        async Task<string?> Tcp(TcpClient client,string message)
        {
            using var deadline=CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromSeconds(3));
            try
            {
                var stream=client.GetStream();
                using var reader=new StreamReader(stream,Encoding.UTF8,leaveOpen:true);
                using var writer=new StreamWriter(stream,new UTF8Encoding(false),leaveOpen:true){AutoFlush=true};
                await writer.WriteLineAsync(message.AsMemory(),deadline.Token);
                return await reader.ReadLineAsync(deadline.Token);
            }
            catch(IOException){return null;}
            catch(SocketException){return null;}
        }
        UdpClient NewUdp()
        {
            var client=new UdpClient(AddressFamily.InterNetwork);
            clients.Add(client);client.Connect(IPAddress.Loopback,udpPort);
            return client;
        }
        async Task<string?> Datagram(UdpClient client,string message,int timeoutMs=2000)
        {
            using var deadline=CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromMilliseconds(timeoutMs));
            await client.SendAsync(Encoding.UTF8.GetBytes(message),deadline.Token);
            try{return Encoding.UTF8.GetString((await client.ReceiveAsync(deadline.Token)).Buffer);}
            catch(OperationCanceledException) when(!token.IsCancellationRequested){return null;}
        }
        try
        {
            for(var i=0;i<2;i++)
            {
                var listener=new TcpListener(IPAddress.Loopback,tcpBase+i);
                listener.Start();listeners[i]=listener;tasks.Add(ServeTcp(listener,i));
                var backend=new UdpClient(new IPEndPoint(IPAddress.Loopback,udpBase+i));
                udp[i]=backend;tasks.Add(ServeUdp(backend,i));
            }
            var config=Path.Combine(scratch,"l4-backend-capacity.json");
            File.WriteAllText(config,JsonSerializer.Serialize(new{
                AllowNonLoopbackListeners=false,
                Tcp=new[]{Listener("capacity-tcp",tcpPort,tcpBase)},
                Udp=new[]{Listener("capacity-udp",udpPort,udpBase)}
            }));
            var plan=Path.Combine(scratch,"l4-backend-capacity-plan.json");
            File.WriteAllText(plan,JsonSerializer.Serialize(new{Version=1,Listeners=new[]{
                new{Id="gateway-http",Ip="127.0.0.1",Port=18080,Protocol="HTTP"},
                new{Id="gateway-https",Ip="127.0.0.1",Port=18443,Protocol="HTTPS3"},
                new{Id="gateway-admin",Ip="127.0.0.2",Port=19443,Protocol="ADMIN"},
                new{Id="gateway-metrics",Ip="127.0.0.2",Port=19444,Protocol="METRICS"},
                new{Id="capacity-tcp",Ip="127.0.0.1",Port=tcpPort,Protocol="TCP"},
                new{Id="capacity-udp",Ip="127.0.0.1",Port=udpPort,Protocol="UDP"}
            }}));
            var start=new ProcessStartInfo("dotnet"){WorkingDirectory=Path.GetDirectoryName(dll)!,
                UseShellExecute=false,RedirectStandardOutput=true,RedirectStandardError=true};
            start.ArgumentList.Add(dll);start.ArgumentList.Add(config);
            start.Environment["GATEWAYCORE_ADC_LISTENER_PLAN_FILE"]=plan;
            child=Process.Start(start)??throw new InvalidOperationException("Cannot start backend capacity engine");
            async Task<string> ReadOutput()
            {
                var log=new StringBuilder();
                var tcpReady=false;var udpReady=false;var retiredCount=0;
                while(await child.StandardOutput.ReadLineAsync() is {} line)
                {
                    log.AppendLine(line);
                    if(line=="L4_TCP_READY capacity-tcp 127.0.0.1:"+tcpPort)tcpReady=true;
                    if(line=="L4_UDP_READY capacity-udp 127.0.0.1:"+udpPort)udpReady=true;
                    if(tcpReady&&udpReady)ready.TrySetResult();
                    const string marker="L4_UDP_RETIRED capacity-udp count=";
                    if(line.StartsWith(marker,StringComparison.Ordinal)&&int.TryParse(line[marker.Length..],out var count))
                    {
                        retiredCount+=count;
                        if(retiredCount>=2)retired.TrySetResult();
                    }
                }
                return log.ToString();
            }
            output=ReadOutput();errors=child.StandardError.ReadToEndAsync();
            await ready.Task.WaitAsync(TimeSpan.FromSeconds(10),token);
            var first=await Connect();var second=await Connect();
            var firstReply=await Tcp(first,"first");var secondReply=await Tcp(second,"second");
            Must(firstReply is "A|first" or "B|first","first TCP flow admitted");
            Must((secondReply is "A|second" or "B|second")&&secondReply![0]!=firstReply![0],"second TCP flow uses other backend");
            var tcpBefore=tcpDelivered.Sum();
            using(var third=await Connect())
                Must(await Tcp(third,"refused")==null,"fully capped TCP pool refuses new flow");
            Must(tcpDelivered.Sum()==tcpBefore,"refused TCP payload never reaches a backend");
            Must(await Tcp(first,"held")==firstReply![0]+"|held"&&
                await Tcp(second,"held")==secondReply![0]+"|held","overload preserves established TCP streams");
            first.Dispose();
            var freed=false;
            for(var i=0;i<20;i++)
            {
                using var candidate=await Connect();
                var reply=await Tcp(candidate,"recovered");
                if(reply==firstReply[0]+"|recovered"){freed=true;break;}
                Must(reply is null,"recovery cannot route into still-capped backend");
                await Task.Delay(100,token);
            }
            Must(freed,"released TCP slot admits new flow");
            second.Dispose();
            var u1=NewUdp();var u2=NewUdp();var u3=NewUdp();
            var r1=await Datagram(u1,"one");var r2=await Datagram(u2,"two");
            Must(r1 is "A|one" or "B|one","first UDP relay admitted");
            Must((r2 is "A|two" or "B|two")&&r2![0]!=r1![0],"second UDP relay uses other backend");
            var udpBefore=udpDelivered.Sum();
            Must(await Datagram(u3,"refused",500)==null&&udpDelivered.Sum()==udpBefore,
                "fully capped UDP pool drops new datagram without upstream delivery");
            Must(await Datagram(u1,"held")==r1![0]+"|held"&&await Datagram(u2,"held")==r2![0]+"|held",
                "overload preserves existing UDP relay identities");
            await retired.Task.WaitAsync(TimeSpan.FromSeconds(10),token);
            Must((await Datagram(u3,"recovered")) is "A|recovered" or "B|recovered",
                "idle persistence cleanup releases backend capacity without restart");
            Must(!child.HasExited,"native engine remains live");
            Console.WriteLine("ADC_L4_BACKEND_CAPACITY_REAL_SOCKET_PASS");
        }
        finally
        {
            lifetime.Cancel();
            try {await Task.WhenAll(tasks);}
            finally
            {
                foreach(var client in clients)client.Dispose();
                foreach(var stream in streams)stream.Dispose();
                if(child is not null)
                {
                    if(!child.HasExited)child.Kill(entireProcessTree:true);
                    await child.WaitForExitAsync();
                    if(output is not null)Console.WriteLine("Capacity L4 stdout: "+await output);
                    if(errors is not null)Console.WriteLine("Capacity L4 stderr: "+await errors);
                    child.Dispose();
                }
                foreach(var listener in listeners)listener?.Stop();
                foreach(var backend in udp)backend?.Dispose();
            }
        }
    }
}
