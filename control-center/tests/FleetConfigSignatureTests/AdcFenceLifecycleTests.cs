using System.Text.Json;
using System.Security.Cryptography;
using Phase=AdcDeploymentJournal.Phase;

internal static class AdcFenceLifecycleTests
{
    private sealed class Transport:IAdcFenceTransport
    {
        internal int Acquires,Releases;
        internal long Epoch;
        internal bool LoseAcquireReply=true,LoseReleaseReply=true,Partition;
        internal string? Completed;
        public long Acquire(string tx,long minimum)
        {Acquires++;Epoch=minimum+1;if(LoseAcquireReply){LoseAcquireReply=false;throw new IOException("lost CAS reply");}return Epoch;}
        public long Recover(string tx)=>Epoch>0?Epoch:throw new InvalidOperationException("no original owner");
        public void Assert(string tx,long epoch)
        {if(Partition||Epoch!=epoch)throw new InvalidOperationException("authority lost");}
        public void Release(string tx,long epoch,string outcome)
        {
            Releases++;
            if(Completed==outcome)return;
            Assert(tx,epoch);Completed=outcome;Epoch=0;
            if(LoseReleaseReply){LoseReleaseReply=false;throw new IOException("lost completion reply");}
        }
    }
    internal static void Run()
    {
        var root=Path.Combine(Path.GetTempPath(),"adc-fence-"+Guid.NewGuid().ToString("N"));
        var dir=root;
        if(OperatingSystem.IsWindows()){dir=Path.Combine(root,"ControlPlane");WindowsStateProtection.InitializeStateDirectory(root,dir);}
        else Directory.CreateDirectory(dir,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute);
        try
        {
            string Hash(char c)=>new(c,64);
            var before=new AdcDeploymentJournal.Snapshot(Hash('A'),Hash('B'),Hash('C'),Hash('D'),Hash('E'));
            var after=before with {PlanSha256=Hash('F'),ManifestBytesSha256=Hash('A')};
            const string tx="rollout_0123456789ABCDEF01234567";
            var a=new AdcHostApproval.Document(2,"node",tx,1,120,Hash('D'),before,after,[]);
            var bytes=JsonSerializer.SerializeToUtf8Bytes(a,new JsonSerializerOptions(JsonSerializerDefaults.Web));
            var path=Path.Combine(dir,"approval.json");File.WriteAllBytes(path,bytes);
            if(OperatingSystem.IsLinux())File.SetUnixFileMode(path,UnixFileMode.UserRead|UnixFileMode.UserWrite);
            var approval=new AdcHostApproval(path,Convert.ToHexString(SHA256.HashData(bytes)));
            var transport=new Transport();
            AdcFenceLifecycle Open()=>new(dir,approval,transport);
            static void Reject(Action action)
            {try{action();}catch(Exception e) when(e is IOException or InvalidOperationException){return;}throw new Exception("FAIL: expected refusal");}
            static void Must(bool ok,string label){if(!ok)throw new Exception("FAIL: "+label);Console.WriteLine("PASS: "+label);}
            // The original receipt must be present even when the CAS
            // reply is lost; reopen through the production reader below.
            Reject(()=>Open().Acquire());
            var receiptPath=Path.Combine(dir,"adc-fence-"+tx+".json");
            using(var receipt=JsonDocument.Parse(File.ReadAllBytes(receiptPath)))
                Must(receipt.RootElement.GetProperty("epoch").GetInt64()==0 &&
                    receipt.RootElement.GetProperty("outcome").ValueKind==JsonValueKind.Null,
                    "durably published acquisition intent precedes ambiguous CAS");

            var lifecycle=Open();lifecycle.Acquire();lifecycle.Assert();
            Must(transport.Acquires==1,"lost acquisition response recovered exact original owner, no duplicate CAS");
            transport.Partition=true;Reject(()=>lifecycle.Assert());transport.Partition=false;
            var pending=new AdcDeploymentJournal.State(2,tx,1,Phase.Applying,before,after,null);
            Reject(()=>lifecycle.Complete(pending));
            Must(transport.Releases==0,"unresolved journal retains fence");
            var terminal=pending with {Phase=Phase.RolledBack,Evidence=new(before,true,true)};
            Reject(()=>lifecycle.Complete(terminal with {Evidence=new(after,true,true)}));
            Reject(()=>lifecycle.Complete(terminal));
            lifecycle=Open();lifecycle.Complete(terminal);
            Must(transport.Releases==2&&transport.Completed=="rolled-back","lost release response retried immutable completion");
            lifecycle.Complete(terminal);
            Must(transport.Releases==2,"completed receipt is idempotent");
            Reject(()=>lifecycle.Acquire());
            Reject(()=>lifecycle.Complete(terminal with {Phase=Phase.Committed,Evidence=new(after,true,true)}));
            Must(transport.Acquires==1,"terminal acquisition and conflicting completion refused");
        }
        finally{Directory.Delete(root,true);}
    }
}
