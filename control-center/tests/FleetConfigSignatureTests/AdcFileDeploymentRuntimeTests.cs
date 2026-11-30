using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Security.AccessControl;
using Phase=AdcDeploymentJournal.Phase;

internal static class AdcFileDeploymentRuntimeTests
{
    // Tests actual protected files and coordinator recovery. Service controls
    // here are deliberately a fault-injection double, not native OS evidence.
    private sealed class Host(string manifest,string gateway,string l4,string revision) : IAdcHostLifecycle
    {
        internal bool Held, Gateway=true, L4=true, FailGatewayOnce;
        internal readonly List<string> Calls=[];
        private sealed class Lease(Host owner):IDisposable { public void Dispose()=>owner.Held=false; }
        public IDisposable AcquireAuthority()
        {
            if(Held) throw new InvalidOperationException("competing authority");
            Held=true; return new Lease(this);
        }
        public void RequireAuthority() { if(!Held) throw new InvalidOperationException("no authority"); }
        public string ReadApprovedRevision() { RequireAuthority(); return revision; }
        public void ValidateShippingConfigurations(AdcDeploymentBundle b) { RequireAuthority(); }
        public bool GatewayStopped()=>!Gateway;
        public bool L4Stopped()=>!L4;
        public void StopGateway() { RequireAuthority(); Calls.Add("stop-gateway"); Gateway=false; }
        public void StopL4() { RequireAuthority(); Calls.Add("stop-l4"); L4=false; }
        public void StartL4() { RequireAuthority(); Calls.Add("start-l4"); L4=true; }
        public void StartGateway()
        {
            RequireAuthority(); Calls.Add("start-gateway");
            if(FailGatewayOnce)
            {
                FailGatewayOnce=false;
                // Simulate a partial, malformed write while candidate starts.
                File.WriteAllText(l4,"{broken");
                throw new InvalidOperationException("candidate gateway failed after L4 start");
            }
            Gateway=true;
        }
        public (bool GatewayReady,bool L4Ready) Probe(AdcDeploymentBundle b)
        { RequireAuthority(); return (Gateway,L4); }
    }
    internal static void Run()
    {
        static void Must(bool ok,string label)
        {
            if(!ok) throw new Exception("FAIL: "+label);
            Console.WriteLine("PASS: "+label);
        }
        var root=Path.Combine(Path.GetTempPath(),"adc-file-runtime-"+Guid.NewGuid().ToString("N"));
        var dir=root;
        if(OperatingSystem.IsWindows())
        {
            dir=Path.Combine(root,"ControlPlane");
            WindowsStateProtection.InitializeStateDirectory(root,dir);
        }
        else Directory.CreateDirectory(dir,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute);
        try
        {
            var plan=Path.Combine(dir,"manifest.json");
            var gateway=Path.Combine(dir,"gateway.json");
            var l4=Path.Combine(dir,"l4.json");
            var settings=Path.Combine(dir,"listeners.json");
            var revision=new string('A',64);
            var rows=new AdcListenerPlan.Entry[]{
                new("gateway-http","127.0.0.1",18080,"HTTP"),new("gateway-https","127.0.0.1",18443,"HTTPS"),
                new("gateway-admin","127.0.0.2",19443,"ADMIN"),new("gateway-metrics","127.0.0.2",19444,"METRICS")};
            AdcDeploymentBundle Make(int port)=>new(
                JsonSerializer.SerializeToUtf8Bytes(new AdcListenerPlan.Document(1,[..rows,new("tcp","127.0.0.1",port,"TCP")]),
                    new JsonSerializerOptions(JsonSerializerDefaults.Web){WriteIndented=true}),
                Encoding.UTF8.GetBytes("{ \"port\" : "+port+" }\n"),
                Encoding.UTF8.GetBytes("{\"Tcp\":[{\"Name\":\"tcp\",\"ListenHost\":\"127.0.0.1\",\"ListenPort\":"+port+"}],\"Udp\":[]}"),revision,Encoding.UTF8.GetBytes("{\"testListenerPort\":"+port+"}"));
            var before=Make(19000); var after=Make(19001);
            void Seed(string path,byte[] data)
            {
                File.WriteAllBytes(path,data);
                if(OperatingSystem.IsLinux()) File.SetUnixFileMode(path,UnixFileMode.UserRead|UnixFileMode.UserWrite);
            }
            Seed(plan,before.PlanBytes()); Seed(gateway,before.GatewayBytes()); Seed(l4,before.L4Bytes());
            Seed(settings,before.GatewayListenerSettingsBytes()!);
            string Security(string path) => OperatingSystem.IsWindows()
                ? new FileInfo(path).GetAccessControl(AccessControlSections.Access|AccessControlSections.Owner|AccessControlSections.Group)
                    .GetSecurityDescriptorSddlForm(AccessControlSections.Access|AccessControlSections.Owner|AccessControlSections.Group)
                : File.GetUnixFileMode(path).ToString();
            var security=new[]{plan,gateway,l4,settings}.Select(Security).ToArray();
            var host=new Host(plan,gateway,l4,revision);
            var runtime=new AdcFileDeploymentRuntime(host,plan,gateway,l4,settings);
            var journal=new AdcDeploymentJournal(dir);
            var backups=new AdcDeploymentBackupStore(dir);
            using var key=ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var pub=key.ExportSubjectPublicKeyInfoPem();
            var pinned=new Dictionary<string,string>{{FleetConfigSignature.KeyIdFromPublicKey(pub),pub}};
            var coordinator=new AdcDeploymentCoordinator(journal,backups,runtime,"node",pinned);
            string id="rollout_0123456789ABCDEF01234567";
            var grant=AdcDeploymentAuthorization.Sign(key.ExportPkcs8PrivateKeyPem(),id,"node",before,after,1,
                DateTimeOffset.UtcNow.ToUnixTimeSeconds()+120);
            host.FailGatewayOnce=true;
            bool rejected=false;
            try { coordinator.Deploy(id,before,after,[],grant); }
            catch(InvalidOperationException) { rejected=true; }
            Must(rejected && journal.Read()?.Phase==Phase.RolledBack,
                "malformed partial application automatically restores from protected archive");
            Must(File.ReadAllBytes(plan).SequenceEqual(before.PlanBytes()) &&
                File.ReadAllBytes(gateway).SequenceEqual(before.GatewayBytes()) &&
                File.ReadAllBytes(l4).SequenceEqual(before.L4Bytes()) &&
                File.ReadAllBytes(settings).SequenceEqual(before.GatewayListenerSettingsBytes()!),"all four active files restored byte-for-byte");
            Must(journal.Read()?.Schema==3,"four-file rollback uses schema 3 journal");
            Must(security.SequenceEqual(new[]{plan,gateway,l4,settings}.Select(Security)),"active file security metadata preserved");
            Must(host.Calls.SequenceEqual(new[]{"stop-gateway","stop-l4","start-l4","start-gateway",
                "stop-gateway","stop-l4","start-l4","start-gateway"}),"both services stopped before forward and rollback restart");
            id="rollout_1123456789ABCDEF01234567";
            grant=AdcDeploymentAuthorization.Sign(key.ExportPkcs8PrivateKeyPem(),id,"node",before,after,2,
                DateTimeOffset.UtcNow.ToUnixTimeSeconds()+120);
            Must(coordinator.Deploy(id,before,after,[],grant).Phase==Phase.Committed &&
                File.ReadAllBytes(l4).SequenceEqual(after.L4Bytes()) &&
                File.ReadAllBytes(settings).SequenceEqual(after.GatewayListenerSettingsBytes()!),"successful deployment commits independently read four active files");
            Must(security.SequenceEqual(new[]{plan,gateway,l4,settings}.Select(Security)),"successful replacement preserves security metadata");
        }
        finally { Directory.Delete(root,true); }
    }
}
