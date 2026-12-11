using System.Text.Json;
using System.Security.Cryptography;
using System.Text;
using Snapshot=AdcDeploymentJournal.Snapshot;

internal static class AdcHostApprovalTests
{
    internal static void Run()
    {
        string root=Path.Combine(Path.GetTempPath(),"adc-approved-"+Guid.NewGuid().ToString("N"));
        string dir=root;
        if(OperatingSystem.IsWindows())
        {
            dir=Path.Combine(root,"ControlPlane");
            WindowsStateProtection.InitializeStateDirectory(root,dir);
        }
        else Directory.CreateDirectory(dir,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute);
        try
        {
            if(OperatingSystem.IsWindows())
            {
                var inherited=Path.Combine(dir,"inherited-worker");
                Directory.CreateDirectory(inherited);
                bool refused=false;
                try{AdcHostApproval.PrivateDirectory(inherited);}
                catch(InvalidOperationException){refused=true;}
                if(!refused)throw new InvalidOperationException("FAIL: inherited detached worker ACL accepted");
                var worker=Path.Combine(dir,"protected-worker");
                WindowsStateProtection.CreateNewOfflinePrivateDirectory(worker);
                AdcHostApproval.PrivateDirectory(worker);
                Console.WriteLine("ADC_WINDOWS_DETACHED_ROOT_ACL_REGRESSION_PASS");
            }
            var path=Path.Combine(dir,"approval.json");
            var revision=new string('A',64);
            var rows=new AdcListenerPlan.Entry[]{
                new("gateway-http","127.0.0.1",18080,"HTTP"),new("gateway-https","127.0.0.1",18443,"HTTPS"),
                new("gateway-admin","127.0.0.2",19443,"ADMIN"),new("gateway-metrics","127.0.0.2",19444,"METRICS")};
            AdcDeploymentBundle Make(int port)=>new(
                JsonSerializer.SerializeToUtf8Bytes(new AdcListenerPlan.Document(1,[..rows,new("tcp","127.0.0.1",port,"TCP")]),
                    new JsonSerializerOptions(JsonSerializerDefaults.Web)),
                Encoding.UTF8.GetBytes("{}"),
                Encoding.UTF8.GetBytes("{\"Tcp\":[{\"Name\":\"tcp\",\"ListenHost\":\"127.0.0.1\",\"ListenPort\":"+port+"}],\"Udp\":[]}"),revision);
            var before=Make(19000);var after=Make(19001);
            const string tx="rollout_0123456789ABCDEF01234567";
            var approval=new AdcHostApproval.Document(2,"node1",tx,1,123,revision,before.Identity,after.Identity,[]);
            var bytes=JsonSerializer.SerializeToUtf8Bytes(approval,new JsonSerializerOptions(JsonSerializerDefaults.Web));
            File.WriteAllBytes(path,bytes);
            if(OperatingSystem.IsLinux())File.SetUnixFileMode(path,UnixFileMode.UserRead|UnixFileMode.UserWrite);
            var policy=new AdcHostApproval(path,Convert.ToHexString(SHA256.HashData(bytes)));
            policy.RequireOperation("node1",tx,1);
            policy.RequireBundle(before);policy.RequireBundle(after);
            Console.WriteLine("PASS: exact locally approved transaction and both snapshots");
            static void Reject(Action action,string label)
            {
                try{action();}
                catch(Exception e) when(e is InvalidOperationException or InvalidDataException or IOException)
                {Console.WriteLine("PASS: "+label);return;}
                throw new Exception("FAIL: "+label);
            }
            AdcDeploymentBundle Gateway(string config)=>new(before.PlanBytes(),
                Encoding.UTF8.GetBytes(config),before.L4Bytes(),revision);
            const string validGateway="""{"ReverseProxy":{"Routes":{"web":{"ClusterId":"pool"}},"Clusters":{"pool":{"Destinations":{"app":{"Address":"https://app.invalid/"}}}}}}""";
            _=AdcHostApproval.ValidateGatewaySnapshot(Gateway(validGateway),[]);
            Console.WriteLine("PASS: native host enforces shared shipping Gateway ADC validator");
            Reject(()=>AdcHostApproval.ValidateGatewaySnapshot(before,[]),"missing shipping ReverseProxy rejected");
            Reject(()=>AdcHostApproval.ValidateGatewaySnapshot(Gateway(validGateway.Replace("ClusterId\":\"pool","ClusterId\":\"missing")),[]),
                "dangling Gateway route cluster rejected");
            Reject(()=>AdcHostApproval.ValidateGatewaySnapshot(Gateway(validGateway),["unlisted"]),
                "independent Gateway reference mismatch rejected");
            var routeBound=validGateway.Replace("\"ClusterId\":\"pool\"","\"ClusterId\":\"pool\",\"Metadata\":{\"ADC.VirtualServer.Id\":\"missing\"}");
            Reject(()=>AdcHostApproval.ValidateGatewaySnapshot(Gateway(routeBound),["missing"]),
                "missing approved virtual socket rejected");
            Reject(()=>policy.RequireOperation("node2",tx,1),"wrong node refused");
            Reject(()=>policy.RequireOperation("node1",tx,2),"wrong sequence refused");
            Reject(()=>policy.RequireBundle(Make(19002)),"unapproved configuration refused");
            File.AppendAllText(path," ");
            Reject(()=>policy.Read(),"changed approval bytes refused");
            File.WriteAllBytes(path,bytes);
            if(OperatingSystem.IsLinux())
            {
                File.SetUnixFileMode(path,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.GroupRead);
                Reject(()=>policy.Read(),"nonprivate approval refused");
                File.SetUnixFileMode(path,UnixFileMode.UserRead|UnixFileMode.UserWrite);
            }
            policy.RequireOperation("node1",tx,1);
            Console.WriteLine("PASS: original protected approval remains valid");
            var unchangedPlan=approval with { After=before.Identity with { L4ConfigSha256=new string('F',64) } };
            var objectBytes=JsonSerializer.SerializeToUtf8Bytes(unchangedPlan,new JsonSerializerOptions(JsonSerializerDefaults.Web));
            File.WriteAllBytes(path,objectBytes);
            var objectPolicy=new AdcHostApproval(path,Convert.ToHexString(SHA256.HashData(objectBytes)));
            objectPolicy.RequireOperation("node1",tx,1);
            objectPolicy.RequireBundle(before);
            var disguised=unchangedPlan with { After=unchangedPlan.After with { ManifestBytesSha256=new string('F',64) } };
            var disguisedBytes=JsonSerializer.SerializeToUtf8Bytes(disguised,new JsonSerializerOptions(JsonSerializerDefaults.Web));
            File.WriteAllBytes(path,disguisedBytes);
            Reject(()=>new AdcHostApproval(path,Convert.ToHexString(SHA256.HashData(disguisedBytes))),
                "same-socket approval refuses manifest substitution");
            Console.WriteLine("PASS: independently pinned same-socket engine update");
            byte[] Authority(string fixture)=>Encoding.UTF8.GetBytes("{\"fixture\":\""+fixture+"\"}");
            AdcDeploymentBundle Rotate(string marker)=>new(before.PlanBytes(),before.GatewayBytes(),before.L4Bytes(),
                revision,Encoding.UTF8.GetBytes("{}"),Authority("gateway-"+marker),Authority("l4-"+marker));
            var oldAuthority=Rotate("old");
            var newAuthority=Rotate("new");
            var rotation=approval with {Schema=4,Before=oldAuthority.Identity,After=newAuthority.Identity};
            string WriteApproval(AdcHostApproval.Document row)
            {
                var raw=JsonSerializer.SerializeToUtf8Bytes(row,new JsonSerializerOptions(JsonSerializerDefaults.Web));
                File.WriteAllBytes(path,raw);
                return Convert.ToHexString(SHA256.HashData(raw));
            }
            var rotationPin=WriteApproval(rotation);
            Reject(()=>new AdcHostApproval(path,rotationPin),"legacy operator refuses schema-4 authority approval");
            var rotationPolicy=new AdcHostApproval(path,rotationPin,allowPersistence:true);
            rotationPolicy.RequireOperation("node1",tx,1);
            rotationPolicy.RequireBundle(oldAuthority);
            rotationPolicy.RequireBundle(newAuthority);
            Reject(()=>rotationPolicy.RequireBundle(Rotate("substituted")),"independent approval refuses authority substitution");
            var incompletePin=WriteApproval(rotation with {After=rotation.After with {L4AuthoritySha256=null}});
            Reject(()=>new AdcHostApproval(path,incompletePin,allowPersistence:true),"partial authority approval refused");
            var downgradePin=WriteApproval(rotation with {Schema=3});
            Reject(()=>new AdcHostApproval(path,downgradePin),"authority fields refused in legacy schema");
            Reject(()=>new AdcHostApproval(path,downgradePin,allowPersistence:true),"rotation refuses downgraded approval");
            Console.WriteLine("PASS: exact separately authorized paired authority rotation");
            var enrollment=rotation with {Schema=5,Before=oldAuthority.Identity with
                {GatewayAuthoritySha256=null,L4AuthoritySha256=null},After=oldAuthority.Identity};
            var enrollmentPin=WriteApproval(enrollment);
            Reject(()=>new AdcHostApproval(path,enrollmentPin,allowPersistence:true),"rotation cannot enroll history implicitly");
            var enrollmentPolicy=new AdcHostApproval(path,enrollmentPin,allowPersistence:true,allowEnrollment:true);
            enrollmentPolicy.RequireBundle(oldAuthority);
            var changedRouting=WriteApproval(enrollment with {Before=enrollment.Before with {GatewayConfigSha256=new string('F',64)}});
            Reject(()=>new AdcHostApproval(path,changedRouting,allowPersistence:true,allowEnrollment:true),"enrollment cannot change routing bytes");

        }
        finally{Directory.Delete(root,true);}
    }
}
