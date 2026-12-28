using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

internal static class AdcInitialActivationTests
{
    // Fault-injection doubles exercise the real durable transaction and
    // receipt reader. They are not evidence of real SCM/systemd readiness.
    private sealed class Fence:IAdcFenceTransport
    {
        internal int Acquires,Releases;
        internal long Epoch;
        internal bool LoseAcquire,LoseRelease,Partition;
        internal string? Outcome;
        public long Acquire(string tx,long minimum)
        {
            Acquires++;Epoch=minimum+1;
            if(LoseAcquire){LoseAcquire=false;throw new IOException("lost acquisition reply");}
            return Epoch;
        }
        public long Recover(string tx)=>Epoch>0?Epoch:throw new InvalidOperationException("no owner");
        public void Assert(string tx,long epoch)
        {if(Partition||epoch!=Epoch||epoch<=0)throw new InvalidOperationException("authority lost");}
        public void Release(string tx,long epoch,string outcome)
        {
            Releases++;
            if(Outcome==outcome)return;
            Assert(tx,epoch);Outcome=outcome;Epoch=0;
            if(LoseRelease){LoseRelease=false;throw new IOException("lost release reply");}
        }
    }
    private sealed class Host: IAdcHostLifecycle
    {
        internal Action Require=()=>{};
        internal bool Gateway,L4,FailStart,FailProbe,LoseDuringStart,ManagementRefusal,FailStopGateway;
        internal int Probes;
        internal Fence Fence=null!;
        internal readonly List<string> Calls=[];
        public IDisposable AcquireAuthority()=>throw new InvalidOperationException();
        public void RequireAuthority()=>Require();
        public string ReadApprovedRevision()=>new string('A',64);
        public void ValidateShippingConfigurations(AdcDeploymentBundle b)=>Require();
        public bool GatewayStopped(){Require();return !Gateway;}
        public bool L4Stopped(){Require();return !L4;}
        public void StartL4(){Require();Calls.Add("start-l4");L4=true;}
        public void StartGateway()
        {
            Require();Calls.Add("start-gateway");
            if(LoseDuringStart){Fence.Partition=true;throw new InvalidOperationException("lost authority");}
            if(FailStart)throw new InvalidOperationException("injected startup failure");
            Gateway=true;
        }
        public void StopGateway(){Require();Calls.Add("stop-gateway");if(FailStopGateway)throw new InvalidOperationException("injected stop failure");Gateway=false;}
        public void StopL4(){Require();Calls.Add("stop-l4");L4=false;}
        public (bool GatewayReady,bool L4Ready) Probe(AdcDeploymentBundle b)
        {Require();Probes++;if(ManagementRefusal)throw new AdcInitialManagementRefusal();return(Gateway&&!FailProbe,L4);}
    }
    private static void Must(bool ok,string text)
    {if(!ok)throw new Exception("FAIL: "+text);Console.WriteLine("PASS: "+text);}
    private static void Reject(Action action)
    {try{action();}catch(Exception e) when(e is InvalidOperationException or InvalidDataException or IOException){return;}throw new Exception("FAIL: expected activation refusal");}
    // Actual Raft transport, durable activation receipt and process interruption.
    // Host markers are deliberately synthetic: this test does NOT establish
    // commercial engine startup, authentication or native service acceptance.
    private sealed class PersistentHost(string directory,Action require,bool interrupt):IAdcHostLifecycle
    {
        private string Marker(string name)=>Path.Combine(directory,name+".running");
        private void Start(string name)
        {
            require();
            using(var f=new FileStream(Marker(name),new FileStreamOptions{
                Mode=FileMode.CreateNew,Access=FileAccess.Write,Share=FileShare.None,
                UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite}))
            {f.WriteByte(1);f.Flush(true);}
        }
        public IDisposable AcquireAuthority()=>throw new InvalidOperationException("Coordinator owns authority.");
        public void RequireAuthority()=>require();
        public string ReadApprovedRevision()=>new string('A',64);
        public void ValidateShippingConfigurations(AdcDeploymentBundle b)=>require();
        public bool GatewayStopped(){require();return !File.Exists(Marker("gateway"));}
        public bool L4Stopped(){require();return !File.Exists(Marker("l4"));}
        public void StartL4()
        {
            Start("l4");
            if(interrupt)Environment.Exit(79); // Actual abrupt process exit; no finally or rollback.
        }
        public void StartGateway()=>Start("gateway");
        public void StopGateway(){require();File.Delete(Marker("gateway"));}
        public void StopL4(){require();File.Delete(Marker("l4"));}
        public (bool GatewayReady,bool L4Ready) Probe(AdcDeploymentBundle b)
        {require();return(!GatewayStopped(),!L4Stopped());}
    }
    internal static int RunLive(string operation,string config,string directory)
    {
        if(!OperatingSystem.IsLinux()||Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true"||
           Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT")!="github-hosted"||
           !Path.IsPathFullyQualified(directory))
            throw new InvalidOperationException("Disposable hosted live activation fence fixture only.");
        var tx=Path.GetFileName(directory) switch
        {
            "adc-initial-live-interrupted"=>"rollout_314159265358979323846264",
            "adc-initial-live-success"=>"rollout_271828182845904523536028",
            _=>throw new InvalidDataException("Unknown fixture directory.")
        };
        var revision=new string('A',64);
        var rows=new AdcListenerPlan.Entry[]{
            new("gateway-http","127.0.0.1",18080,"HTTP"),new("gateway-https","127.0.0.1",18443,"HTTPS"),
            new("gateway-admin","127.0.0.2",19443,"ADMIN"),new("gateway-metrics","127.0.0.2",19444,"METRICS")};
        AdcDeploymentBundle Make(int port)=>new(
            JsonSerializer.SerializeToUtf8Bytes(new AdcListenerPlan.Document(1,[..rows,new("tcp","127.0.0.1",port,"TCP")]),new JsonSerializerOptions(JsonSerializerDefaults.Web)),
            Encoding.UTF8.GetBytes("{}"),
            Encoding.UTF8.GetBytes("{\"Tcp\":[{\"Name\":\"tcp\",\"ListenHost\":\"127.0.0.1\",\"ListenPort\":"+port+"}],\"Udp\":[]}"),
            revision,Encoding.UTF8.GetBytes("{}"));
        var before=Make(19000);var after=Make(19001);
        var doc=new AdcHostApproval.Document(3,"adc-live-activation",tx,1,0,revision,before.Identity,after.Identity,[]);
        var bytes=JsonSerializer.SerializeToUtf8Bytes(doc,new JsonSerializerOptions(JsonSerializerDefaults.Web));
        var path=Path.Combine(directory,"approval.json");
        if(operation=="init")
        {
            if(Directory.Exists(directory))throw new InvalidOperationException("Existing activation fixture.");
            Directory.CreateDirectory(directory,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute);
            foreach(var (file,contents) in new[]{(path,bytes),(Path.Combine(directory,"adc-host.lock"),new byte[]{0})})
            {
                using var stream=new FileStream(file,new FileStreamOptions{Mode=FileMode.CreateNew,Access=FileAccess.Write,
                    Share=FileShare.None,UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite});
                stream.Write(contents);stream.Flush(true);
            }
            return 0;
        }
        if(operation is not ("interrupt" or "success" or "recover"))
            throw new ArgumentException("Unknown activation fixture operation.");
        var pin=Convert.ToHexString(SHA256.HashData(bytes));
        var approval=new AdcHostApproval(path,pin);
        using var quorum=FleetQuorum.Open(config,true)??throw new InvalidOperationException("No live quorum.");
        var activation=new AdcInitialActivation(directory,pin,quorum.Scope,approval,new AdcRaftFence(quorum),
            require=>new PersistentHost(directory,require,operation=="interrupt"),()=>before,
            ()=>{
                if(!File.Exists(Path.Combine(directory,"gateway.running"))||!File.Exists(Path.Combine(directory,"l4.running")))
                    throw new InvalidOperationException("Fixture host not running.");
            },()=>!File.Exists(Path.Combine(directory,"gateway.running"))&&!File.Exists(Path.Combine(directory,"l4.running")));
        return activation.Run(operation=="recover");
    }
    internal static void Run()
    {
        // Pure query injection: deterministic retry and permanent-refusal checks
        // run on both Windows and Linux without changing the host clock or boot.
        int queries=0,pauses=0;
        const long bootTicks=123456789;
        var observed=AdcBootConfiguration.ReadWindowsBootTicks(attempt=>
        {
            queries++;
            Must(attempt==queries&&AdcBootConfiguration.WindowsBootProvider(attempt)==(attempt==2?"cim":"local-wmi"),"independent boot query provider order");
            if(queries==1)throw new InvalidOperationException("disposable command error");
            return queries==2?"not-a-timestamp":"123456789";
        },()=>pauses++,()=>bootTicks+1);
        Must(observed==bootTicks&&queries==3&&pauses==2,"boot identity retries preserve UTC ticks");
        queries=0;pauses=0;bool unavailable=false;
        try
        {
            _=AdcBootConfiguration.ReadWindowsBootTicks(_=>
            {
                queries++;
                return queries==1?"0":queries==2?"123456790":"";
            },()=>pauses++,()=>bootTicks);
        }
        catch(InvalidDataException){unavailable=true;}
        Must(unavailable&&queries==3&&pauses==2,"invalid boot identities fail closed after bounded queries");
        queries=0;pauses=0;
        Must(AdcBootConfiguration.ReadWindowsBootTicks(_=>{queries++;return "123456789";},
            ()=>pauses++,()=>bootTicks)==bootTicks&&queries==1&&pauses==0,"valid boot query does not retry");
        Must(AdcBootConfiguration.ClassifyBootCommandFailure("process-exit",41)=="permission-denied"&&
            AdcBootConfiguration.ClassifyBootCommandFailure("process-exit",42)=="query-unavailable"&&
            AdcBootConfiguration.ClassifyBootCommandFailure("process-exit",43)=="query-timeout"&&
            AdcBootConfiguration.ClassifyBootCommandFailure("process-exit",44)=="query-provider-failed"&&
            AdcBootConfiguration.ClassifyBootCommandFailure("process-exit",45)=="query-invalid-result"&&
            AdcBootConfiguration.ClassifyBootCommandFailure("process-exit",1)=="process-exit"&&
            AdcBootConfiguration.ClassifyBootCommandFailure("command-timeout",0)=="command-timeout",
            "boot query errors retain precise safe refusal category");
        if(OperatingSystem.IsWindows())
        {
            // Real read-only local WMI and stable native identity. Compare the
            // legacy CIM representation if the independent provider is available.
            var local=AdcBootConfiguration.QueryWindowsBootTicks(1).Trim();
            Must(long.TryParse(local,out var ticks)&&ticks>0&&ticks<=DateTime.UtcNow.Ticks,"native local WMI boot time");
            string? cim=null;
            try{cim=AdcBootConfiguration.QueryWindowsBootTicks(2).Trim();}
            catch(InvalidOperationException){}
            if(cim is not null)Must(cim==local,"local WMI and legacy CIM boot ticks agree");
            Must(AdcBootConfiguration.CurrentBootIdentity()==AdcBootConfiguration.CurrentBootIdentity(),"same native boot identity remains stable");
        }
        int dataCalls=0,isolationCalls=0;
        (bool GatewayReady,bool L4Ready) Data(){dataCalls++;return(true,true);}
        bool Isolation(){isolationCalls++;return true;}
        bool definitive=false;
        try
        {
            _=AdcNativeHostLifecycle.ProbeApplications(()=>throw new AdcInitialManagementRefusal(),Data,Isolation);
        }
        catch(AdcInitialManagementRefusal){definitive=true;}
        Must(definitive&&dataCalls==0&&isolationCalls==0,
            "pinned management refusal propagates before data and QUIC probes");
        Must(AdcNativeHostLifecycle.ProbeApplications(()=>false,Data,Isolation)==(false,false)&&
            dataCalls==0&&isolationCalls==0,"unconfirmed management cannot establish readiness");
        Must(AdcNativeHostLifecycle.ProbeApplications(()=>true,()=> (true,false),Isolation)==(false,false)&&
            isolationCalls==0,"failed L4 data probe cannot establish readiness");
        Must(AdcNativeHostLifecycle.ProbeApplications(()=>true,Data,()=>false)==(false,false),
            "failed QUIC isolation cannot establish readiness");
        Must(AdcNativeHostLifecycle.ProbeApplications(()=>true,Data,Isolation)==(true,true)&&
            dataCalls==2&&isolationCalls==1,"positive readiness requires management, data and isolation");
        foreach(var authorityBound in new[]{false,true})
        foreach(var scenario in new[]{"success","startup","readiness","management-refusal","forward-budget","stop-refusal","partition","lost-acquire","lost-release","provisioning-interrupted","boot-failure"})
        {
            var root=Path.Combine(Path.GetTempPath(),"adc-initial-test-"+Guid.NewGuid().ToString("N"));
            var dir=root;
            if(OperatingSystem.IsWindows()){dir=Path.Combine(root,"ControlPlane");WindowsStateProtection.InitializeStateDirectory(root,dir);}
            else Directory.CreateDirectory(dir,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute);
            try
            {
                var revision=new string('A',64);
                var rows=new AdcListenerPlan.Entry[]{
                    new("gateway-http","127.0.0.1",18080,"HTTP"),new("gateway-https","127.0.0.1",18443,"HTTPS"),
                    new("gateway-admin","127.0.0.2",19443,"ADMIN"),new("gateway-metrics","127.0.0.2",19444,"METRICS")};
                AdcDeploymentBundle Make(int port)=>new(
                    JsonSerializer.SerializeToUtf8Bytes(new AdcListenerPlan.Document(1,[..rows,new("tcp","127.0.0.1",port,"TCP")]),new JsonSerializerOptions(JsonSerializerDefaults.Web)),
                    Encoding.UTF8.GetBytes("{}"),
                    Encoding.UTF8.GetBytes("{\"Tcp\":[{\"Name\":\"tcp\",\"ListenHost\":\"127.0.0.1\",\"ListenPort\":"+port+"}],\"Udp\":[]}"),
                    revision,Encoding.UTF8.GetBytes("{}"),
                    authorityBound?Encoding.UTF8.GetBytes("{\"fixture\":\"gateway\"}"):null,
                    authorityBound?Encoding.UTF8.GetBytes("{\"fixture\":\"l4\"}"):null);
                var before=Make(19000);var after=Make(19001);
                var tx="rollout_0123456789ABCDEF01234567";
                var approval=new AdcHostApproval.Document(authorityBound?4:3,"node",tx,1,12,revision,before.Identity,after.Identity,[]);
                if(authorityBound)
                {
                    AdcInitialActivation.RequireStableAuthority(approval);
                    Reject(()=>AdcInitialActivation.RequireStableAuthority(approval with
                        {After=approval.After with {L4AuthoritySha256=new string('F',64)}}));
                }
                var bytes=JsonSerializer.SerializeToUtf8Bytes(approval,new JsonSerializerOptions(JsonSerializerDefaults.Web));
                var path=Path.Combine(dir,"approval.json");File.WriteAllBytes(path,bytes);
                var lockPath=Path.Combine(dir,"adc-host.lock");File.WriteAllBytes(lockPath,[0]);
                if(OperatingSystem.IsLinux())foreach(var file in new[]{path,lockPath})File.SetUnixFileMode(file,UnixFileMode.UserRead|UnixFileMode.UserWrite);
                var pin=Convert.ToHexString(SHA256.HashData(bytes));
                var a=new AdcHostApproval(path,pin,allowPersistence:authorityBound);
                var f=new Fence{LoseAcquire=scenario=="lost-acquire",LoseRelease=scenario=="lost-release"};
                var h=new Host{Fence=f,FailStart=scenario is "startup" or "provisioning-interrupted",FailProbe=scenario is "readiness" or "stop-refusal",ManagementRefusal=scenario=="management-refusal",LoseDuringStart=scenario=="partition",FailStopGateway=scenario=="stop-refusal"};
                var active=before;
                int compensationCalls=0;
                bool bootEnabled=false;
                void EnableBoot(Action require)
                {
                    require();
                    Must(h.Gateway&&h.L4,"boot mutation after both services start");
                    bootEnabled=true;
                    throw new IOException("injected failure after first boot mode mutation");
                }
                void RestoreBoot(Action require)
                {
                    require();
                    Must(f.Releases==0,"restore boot before fence release");
                    bootEnabled=false;
                }
                void Compensate(string outcome,Action require)
                {
                    Must(outcome=="rolled-back"&&!h.Gateway&&!h.L4,"provisioning compensation after stopped service outcome");
                    require();
                    Must(f.Releases==0,"provisioning compensation precedes original fence release");
                    if(++compensationCalls==1)throw new IOException("injected interruption during compensation");
                }
                AdcInitialActivation Open()=>new(dir,pin,new string('C',64),a,f,require=>{h.Require=require;return h;},()=>active,()=>{},()=>!h.Gateway&&!h.L4,
                    ()=>scenario!="forward-budget"||!h.L4,scenario=="provisioning-interrupted"?Compensate:null,
                    scenario=="boot-failure"?EnableBoot:null,scenario=="boot-failure"?RestoreBoot:null);
                Reject(()=>Open().Run(true));
                Must(f.Acquires==0,"activation recovery cannot acquire an absent transaction");
                h.Gateway=true;
                Reject(()=>Open().Run(false));
                Must(f.Acquires==0&&h.Calls.Count==0&&h.Gateway,"running baseline refused without fence or service mutation");
                h.Gateway=false;
                if(scenario=="boot-failure")
                {
                    Must(Open().Run(false)==78&&!bootEnabled&&!h.Gateway&&!h.L4&&f.Releases==1&&f.Outcome=="rolled-back",
                        "boot failure compensates startup and services before terminal release");
                    var mutations=h.Calls.Count;
                    Must(Open().Run(true)==78&&h.Calls.Count==mutations,"boot failure recovery is terminal");
                    continue;
                }
                if(scenario=="provisioning-interrupted")
                {
                    Reject(()=>Open().Run(false));
                    Must(compensationCalls==1&&f.Releases==0&&f.Epoch>0,"interrupted compensation retains original fence");
                    var mutations=h.Calls.Count;
                    Must(Open().Run(true)==78&&compensationCalls==2&&f.Releases==1&&h.Calls.Count==mutations,
                        "recovery completes compensation without repeating service mutations");
                    continue;
                }
                if(scenario is "success" or "startup" or "readiness" or "management-refusal" or "forward-budget")
                {
                    var success=scenario=="success";
                    Must(Open().Run(false)==(success?0:78),"activation result "+scenario);
                    Must(h.Gateway==success&&h.L4==success&&f.Outcome==(success?"activated":"rolled-back"),"exact terminal service baseline "+scenario);
                    if(scenario=="management-refusal")
                        Must(h.Probes==1&&h.Calls.SequenceEqual(new[]{"start-l4","start-gateway","stop-gateway","stop-l4"})&&f.Releases==1,
                            "definitive pinned management refusal rolls back once under original fence");
                    if(scenario=="forward-budget")
                        Must(h.Probes==0&&!h.Calls.Contains("start-gateway")&&f.Releases==1,
                            "forward deadline reserves fenced rollback instead of starting the second engine");
                    var count=h.Calls.Count;
                    Must(Open().Run(true)==(success?0:78)&&h.Calls.Count==count,"terminal recovery does not repeat service mutations "+scenario);
                }
                else
                {
                    Reject(()=>Open().Run(false));
                    if(scenario=="partition")Must(h.L4&&!h.Gateway&&f.Releases==0,"partition retains fence and refuses unfenced rollback");
                    if(scenario=="lost-acquire")Must(h.Calls.Count==0,"ambiguous acquisition cannot start services");
                    if(scenario=="stop-refusal")
                    {
                        Must(h.Gateway&&!h.L4&&f.Releases==0&&f.Epoch>0,"failed stop preserves original fence and stops other engine");
                        h.FailStopGateway=false;
                    }
                    f.Partition=false;
                    var calls=h.Calls.Count;
                    var committed=scenario=="lost-release";
                    Must(Open().Run(true)==(committed?0:78),"recover exact activation owner "+scenario);
                    Must(f.Acquires==1&&h.Gateway==committed&&h.L4==committed,"recovery does not reacquire and restores expected baseline "+scenario);
                    if(committed)Must(h.Calls.Count==calls,"lost completion reply retries release only");
                }
                Reject(()=>Open().Run(false));
                if(authorityBound)
                {
                    active=new AdcDeploymentBundle(before.PlanBytes(),before.GatewayBytes(),before.L4Bytes(),revision,
                        Encoding.UTF8.GetBytes("{}"),Encoding.UTF8.GetBytes("{\"fixture\":\"substituted\"}"),
                        Encoding.UTF8.GetBytes("{\"fixture\":\"l4\"}"));
                    var mutations=h.Calls.Count;
                    Reject(()=>Open().Run(true));
                    Must(h.Calls.Count==mutations,"terminal authority substitution cannot repeat service mutations");
                }
            }
            finally{Directory.Delete(root,true);}
        }
    }
}
