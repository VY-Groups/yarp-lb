using System.Text;
using System.Text.Json;

internal static class AdcManagementReadinessTests
{
    internal static void Run()
    {
        var snapshot=new AdcDeploymentJournal.Snapshot(new string('A',64),new string('B',64),
            new string('C',64),new string('D',64),new string('E',64));
        byte[] Reply(bool ready,string plan,string config)=>JsonSerializer.SerializeToUtf8Bytes(new{
            ready,planSha256=plan,gatewayConfigSha256=config});
        void Must(bool ok,string name){if(!ok)throw new Exception("FAIL: "+name);Console.WriteLine("PASS: "+name);}
        Must(AdcManagementReadiness.Matches(Reply(true,snapshot.PlanSha256,snapshot.GatewayConfigSha256),snapshot),"exact management readiness evidence");
        Must(!AdcManagementReadiness.Matches(Reply(false,snapshot.PlanSha256,snapshot.GatewayConfigSha256),snapshot),"unready management response refused");
        Must(!AdcManagementReadiness.Matches(Reply(true,new string('F',64),snapshot.GatewayConfigSha256),snapshot),"stale loaded plan refused");
        Must(!AdcManagementReadiness.Matches(Reply(true,snapshot.PlanSha256,new string('F',64)),snapshot),"wrong gateway configuration refused");
        Must(!AdcManagementReadiness.Matches(Encoding.UTF8.GetBytes("{\"ready\":true,\"ready\":false}"),snapshot),"duplicate management evidence refused");
        Must(!AdcManagementReadiness.Matches(new byte[4097],snapshot),"oversized management evidence refused");
    }
}
