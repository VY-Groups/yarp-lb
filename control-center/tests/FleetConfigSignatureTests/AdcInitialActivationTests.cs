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
        internal bool Gateway,L4,FailStart,FailProbe,LoseDuringStart;
        internal Fence Fence=null!;
        internal readonly List<string> Calls=[];
        public IDisposable AcquireAuthority()=>throw new InvalidOperationException();
        public void RequireAuthority()=>Require();
        public string ReadApprovedRevision()=>new string('A',64);
        public void ValidateShippingConfigurations(AdcDeploymentBundle b)=>Require();
        public bool GatewayStopped()=>!Gateway;
        public bool L4Stopped()=>!L4;
        public void StartL4(){Require();Calls.Add("start-l4");L4=true;}
        public void StartGateway()
        {
            Require();Calls.Add("start-gateway");
            if(LoseDuringStart){Fence.Partition=true;throw new InvalidOperationException("lost authority");}
            if(FailStart)throw new InvalidOperationException("injected startup failure");
            Gateway=true;
        }
        public void StopGateway(){Require();Calls.Add("stop-gateway");Gateway=false;}
        public void StopL4(){Require();Calls.Add("stop-l4");L4=false;}
        public (bool GatewayReady,bool L4Ready) Probe(AdcDeploymentBundle b)
        {Require();return(Gateway&&!FailProbe,L4);}
    }
    private static void Must(bool ok,string text)
    {if(!ok)throw new Exception("FAIL: "+text);Console.WriteLine("PASS: "+text);}
    private static void Reject(Action action)
    {try{action();}catch(Exception e) when(e is InvalidOperationException or InvalidDataException or IOException){return;}throw new Exception("FAIL: expected activation refusal");}
    internal static void Run()
    {
        foreach(var scenario in new[]{"success","startup","readiness","partition","lost-acquire","lost-release"})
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
                    revision,Encoding.UTF8.GetBytes("{}"));
                var before=Make(19000);var after=Make(19001);
                var tx="rollout_0123456789ABCDEF01234567";
                var approval=new AdcHostApproval.Document(3,"node",tx,1,12,revision,before.Identity,after.Identity,[]);
                var bytes=JsonSerializer.SerializeToUtf8Bytes(approval,new JsonSerializerOptions(JsonSerializerDefaults.Web));
                var path=Path.Combine(dir,"approval.json");File.WriteAllBytes(path,bytes);
                var lockPath=Path.Combine(dir,"adc-host.lock");File.WriteAllBytes(lockPath,[0]);
                if(OperatingSystem.IsLinux())foreach(var file in new[]{path,lockPath})File.SetUnixFileMode(file,UnixFileMode.UserRead|UnixFileMode.UserWrite);
                var pin=Convert.ToHexString(SHA256.HashData(bytes));
                var a=new AdcHostApproval(path,pin);
                var f=new Fence{LoseAcquire=scenario=="lost-acquire",LoseRelease=scenario=="lost-release"};
                var h=new Host{Fence=f,FailStart=scenario=="startup",FailProbe=scenario=="readiness",LoseDuringStart=scenario=="partition"};
                AdcInitialActivation Open()=>new(dir,pin,new string('C',64),a,f,require=>{h.Require=require;return h;},()=>before,()=>{});
                Reject(()=>Open().Run(true));
                Must(f.Acquires==0,"activation recovery cannot acquire an absent transaction");
                if(scenario is "success" or "startup" or "readiness")
                {
                    var success=scenario=="success";
                    Must(Open().Run(false)==(success?0:78),"activation result "+scenario);
                    Must(h.Gateway==success&&h.L4==success&&f.Outcome==(success?"activated":"rolled-back"),"exact terminal service baseline "+scenario);
                    var count=h.Calls.Count;
                    Must(Open().Run(true)==(success?0:78)&&h.Calls.Count==count,"terminal recovery does not repeat service mutations "+scenario);
                }
                else
                {
                    Reject(()=>Open().Run(false));
                    if(scenario=="partition")Must(h.L4&&!h.Gateway&&f.Releases==0,"partition retains fence and refuses unfenced rollback");
                    if(scenario=="lost-acquire")Must(h.Calls.Count==0,"ambiguous acquisition cannot start services");
                    f.Partition=false;
                    var calls=h.Calls.Count;
                    var committed=scenario=="lost-release";
                    Must(Open().Run(true)==(committed?0:78),"recover exact activation owner "+scenario);
                    Must(f.Acquires==1&&h.Gateway==committed&&h.L4==committed,"recovery does not reacquire and restores expected baseline "+scenario);
                    if(committed)Must(h.Calls.Count==calls,"lost completion reply retries release only");
                }
                Reject(()=>Open().Run(false));
            }
            finally{Directory.Delete(root,true);}
        }
    }
}
