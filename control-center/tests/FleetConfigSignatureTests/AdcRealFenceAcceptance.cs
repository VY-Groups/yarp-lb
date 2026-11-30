using System.Security.Cryptography;
using System.Text.Json;
using Phase=AdcDeploymentJournal.Phase;

// Runs only against the existing disposable real three-member pinned mTLS
// cluster in hosted CI. New process per command; receipt persisted on disk.
internal static class AdcRealFenceAcceptance
{
    internal static void Run(string operation,string config,string directory)
    {
        if(!OperatingSystem.IsLinux()||Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true"||
            Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT")!="github-hosted")
            throw new InvalidOperationException("Disposable hosted quorum fixture only.");
        const string tx="rollout_112233445566778899AABBCC";
        string Hash(char c)=>new(c,64);
        var before=new AdcDeploymentJournal.Snapshot(Hash('A'),Hash('B'),Hash('C'),Hash('D'),Hash('E'));
        var after=before with{PlanSha256=Hash('F'),ManifestBytesSha256=Hash('A')};
        var doc=new AdcHostApproval.Document(2,"adc-quorum-ci",tx,1,0,Hash('D'),before,after,[]);
        var bytes=JsonSerializer.SerializeToUtf8Bytes(doc,new JsonSerializerOptions(JsonSerializerDefaults.Web));
        var path=Path.Combine(directory,"approval.json");
        if(operation=="init")
        {
            Directory.CreateDirectory(directory,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute);
            using var file=new FileStream(path,new FileStreamOptions{Mode=FileMode.CreateNew,Access=FileAccess.Write,
                Share=FileShare.None,UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite});
            file.Write(bytes);file.Flush(true);
            return;
        }
        var approval=new AdcHostApproval(path,Convert.ToHexString(SHA256.HashData(bytes)));
        using var quorum=FleetQuorum.Open(config,true)??throw new InvalidOperationException("No quorum");
        var lifecycle=new AdcFenceLifecycle(directory,approval,new AdcRaftFence(quorum));
        var pending=new AdcDeploymentJournal.State(2,tx,1,Phase.Applying,before,after,null);
        // Synthetic terminal evidence here intentionally isolates the real
        // fencing transport. This is not a real engine readiness test.
        switch(operation)
        {
            case "acquire":lifecycle.Acquire();break;
            case "assert":lifecycle.Assert();break;
            case "pending":lifecycle.Complete(pending);break;
            case "release":lifecycle.Complete(pending with{Phase=Phase.RolledBack,Evidence=new(before,true,true)});break;
            default:throw new ArgumentException("Unknown fixture command");
        }
        Console.WriteLine("ADC_REAL_FENCE_"+operation.ToUpperInvariant()+"_PASS");
    }
}
