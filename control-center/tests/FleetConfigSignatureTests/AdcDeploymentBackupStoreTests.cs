using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

internal static class AdcDeploymentBackupStoreTests
{
    internal static void Run()
    {
        static void Must(bool ok,string label)
        {
            if (!ok) throw new Exception("FAIL: "+label);
            Console.WriteLine("PASS: "+label);
        }
        static void Reject(Action action,string label)
        {
            try { action(); }
            catch (Exception e) when (e is IOException or InvalidDataException or InvalidOperationException or UnauthorizedAccessException)
            { Console.WriteLine("PASS: "+label); return; }
            throw new Exception("FAIL: "+label);
        }
        var root=Path.Combine(Path.GetTempPath(),"adc-backup-"+Guid.NewGuid().ToString("N"));
        var dir=root;
        if (OperatingSystem.IsWindows())
        {
            dir=Path.Combine(root,"ControlPlane");
            WindowsStateProtection.InitializeStateDirectory(root,dir);
        }
        else Directory.CreateDirectory(dir,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute);
        try
        {
            var rows=new AdcListenerPlan.Entry[] {
                new("gateway-http","127.0.0.1",18080,"HTTP"),new("gateway-https","127.0.0.1",18443,"HTTPS"),
                new("gateway-admin","127.0.0.2",19443,"ADMIN"),new("gateway-metrics","127.0.0.2",19444,"METRICS"),
                new("tcp","127.0.0.1",19000,"TCP") };
            var plan=JsonSerializer.SerializeToUtf8Bytes(new AdcListenerPlan.Document(1,rows),
                new JsonSerializerOptions(JsonSerializerDefaults.Web){WriteIndented=true});
            var gateway=Encoding.UTF8.GetBytes("{ \"test\" : true }\n");
            var l4=Encoding.UTF8.GetBytes("{ \"Tcp\":[{\"Name\":\"tcp\",\"ListenHost\":\"127.0.0.1\",\"ListenPort\":19000}],\"Udp\":[] }\n");
            var before=new AdcDeploymentBundle(plan,gateway,l4,new string('A',64));
            const string id="rollout_0123456789ABCDEF01234567";
            // Directly exercise the same native publication primitive used by
            // the archive and journal. Reopen verifies the successful barrier;
            // duplicate and cross-directory refusal must preserve original data.
            var staged=Path.Combine(dir,".publish-test");
            var published=Path.Combine(dir,"publish-test");
            void Stage(string value)
            {
                using var stream=new FileStream(staged,FileMode.CreateNew,FileAccess.Write,FileShare.None);
                stream.Write(Encoding.UTF8.GetBytes(value));
                stream.Flush(true);
            }
            Stage("original");
            AdcDurablePublication.Publish(staged,published,false);
            Must(!File.Exists(staged)&&File.ReadAllText(published)=="original","native durable no-replace publication");
            Stage("replacement");
            Reject(()=>AdcDurablePublication.Publish(staged,published,false),"native publication refuses existing archive");
            Must(File.ReadAllText(published)=="original"&&File.Exists(staged),"failed publication preserves original and staged bytes");
            Reject(()=>AdcDurablePublication.Publish(staged,Path.Combine(Path.GetDirectoryName(dir)!,"other-"+Guid.NewGuid()),false),
                "cross-directory publication refused");
            AdcDurablePublication.Publish(staged,published,true);
            Must(!File.Exists(staged)&&File.ReadAllText(published)=="replacement","native durable journal replacement");
            File.Delete(published);
            var store=new AdcDeploymentBackupStore(dir);
            store.Store(id,1,before);
            var restored=new AdcDeploymentBackupStore(dir).Load(id,1,before.Identity);
            Must(restored.PlanBytes().SequenceEqual(plan) && restored.GatewayBytes().SequenceEqual(gateway) &&
                restored.L4Bytes().SequenceEqual(l4),"all three exact configuration byte sequences survive store reopen");
            Reject(()=>store.Store(id,1,before),"backup cannot overwrite an existing transaction archive");
            Reject(()=>store.Load(id,2,before.Identity),"missing sequence rejected");
            Reject(()=>store.Load("../escape",1,before.Identity),"invalid archive identity rejected");
            var path=Path.Combine(dir,id+"-1.json");
            var original=File.ReadAllBytes(path);
            var compact=JsonSerializer.SerializeToUtf8Bytes(new AdcListenerPlan.Document(1,rows),
                new JsonSerializerOptions(JsonSerializerDefaults.Web));
            var changed=new AdcDeploymentBundle(compact,gateway,l4,before.Identity.ApprovedRevision);
            Must(changed.Identity.PlanSha256==before.Identity.PlanSha256 && changed.Identity!=before.Identity,
                "equivalent normalized plan with changed raw bytes has distinct recovery identity");
            var json=JsonNode.Parse(original)!.AsObject();
            json["plan"]=Convert.ToBase64String(compact);
            File.WriteAllText(path,json.ToJsonString());
            Reject(()=>store.Load(id,1,before.Identity),"manifest whitespace tampering rejected");
            File.WriteAllBytes(path,original);
            json=JsonNode.Parse(original)!.AsObject();
            json["gateway"]=Convert.ToBase64String(Encoding.UTF8.GetBytes("{}"));
            File.WriteAllText(path,json.ToJsonString());
            Reject(()=>store.Load(id,1,before.Identity),"gateway byte tampering rejected");
            File.WriteAllBytes(path,original);
            if (OperatingSystem.IsLinux())
            {
                File.SetUnixFileMode(path,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.GroupRead);
                Reject(()=>store.Load(id,1,before.Identity),"nonprivate archive refused");
                File.SetUnixFileMode(path,UnixFileMode.UserRead|UnixFileMode.UserWrite);
                File.Move(path,path+".real");
                File.CreateSymbolicLink(path,path+".real");
                Reject(()=>store.Load(id,1,before.Identity),"linked archive refused");
                File.Delete(path);
                File.Move(path+".real",path);
            }
            Must(store.Load(id,1,before.Identity).Identity==before.Identity,"original archive remains recoverable");
            var gw=AdcRedisCredentialVerifier.Create();
            var lp=AdcRedisCredentialVerifier.Create();
            byte[] Authority((byte[] Credential,string Salt,string Verifier) v) =>
                JsonSerializer.SerializeToUtf8Bytes(new { redisCredentialSaltBase64=v.Salt,
                    redisCredentialVerifierBase64=v.Verifier });
            try
            {
                var gwAuthority=Authority(gw);
                var lpAuthority=Authority(lp);
                var bound=new AdcDeploymentBundle(plan,gateway,l4,before.Identity.ApprovedRevision,
                    Encoding.UTF8.GetBytes("{}"),gwAuthority,lpAuthority,gw.Credential,lp.Credential);
                Must(bound.Identity.GatewayCredentialSha256 is not null && bound.Identity.L4CredentialSha256 is not null,
                    "credential digests bound to signed snapshot");
                Reject(()=>new AdcDeploymentBundle(plan,gateway,l4,before.Identity.ApprovedRevision,
                    Encoding.UTF8.GetBytes("{}"),gwAuthority,lpAuthority,lp.Credential,gw.Credential),
                    "cross-role credential substitution refused");
                const string credentialId="rollout_2123456789ABCDEF01234567";
                store.Store(credentialId,1,bound);
                var reopened=store.Load(credentialId,1,bound.Identity);
                Must(reopened.Identity==bound.Identity,"protected credential archive reopens with bound identity");
                var credentialPath=Path.Combine(dir,credentialId+"-1.json");
                var altered=JsonNode.Parse(File.ReadAllBytes(credentialPath))!.AsObject();
                altered["gatewayCredential"]=Convert.ToBase64String(lp.Credential);
                File.WriteAllText(credentialPath,altered.ToJsonString());
                Reject(()=>store.Load(credentialId,1,bound.Identity),"credential archive substitution refused");
            }
            finally
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(gw.Credential);
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(lp.Credential);
            }
            const string fourId="rollout_1123456789ABCDEF01234567";
            var settings=Encoding.UTF8.GetBytes("{\"listener\":true}");
            var four=new AdcDeploymentBundle(plan,gateway,l4,before.Identity.ApprovedRevision,settings);
            store.Store(fourId,2,four);
            Must(store.Load(fourId,2,four.Identity).GatewayListenerSettingsBytes()!.SequenceEqual(settings),"fourth file exact archive readback");
            var fourPath=Path.Combine(dir,fourId+"-2.json");
            var fourArchive=JsonNode.Parse(File.ReadAllBytes(fourPath))!.AsObject();
            fourArchive["gatewayListenerSettings"]=Convert.ToBase64String(Encoding.UTF8.GetBytes("{ }"));
            File.WriteAllText(fourPath,fourArchive.ToJsonString());
            Reject(()=>store.Load(fourId,2,four.Identity),"fourth file archive tampering rejected");
        }
        finally { Directory.Delete(root,true); }
    }
}
