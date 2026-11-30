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
        var four=snapshot with {GatewayListenerSettingsSha256=new string('F',64)};
        byte[] FourReply(string digest)=>JsonSerializer.SerializeToUtf8Bytes(new {ready=true,
            planSha256=four.PlanSha256,gatewayConfigSha256=four.GatewayConfigSha256,gatewayListenerSettingsSha256=digest});
        Must(AdcManagementReadiness.Matches(FourReply(four.GatewayListenerSettingsSha256!),four),"exact loaded listener settings accepted");
        Must(!AdcManagementReadiness.Matches(FourReply(new string('A',64)),four),"stale listener settings refused");
        Must(!AdcManagementReadiness.Matches(Reply(true,four.PlanSha256,four.GatewayConfigSha256),four),"missing listener-settings evidence refused");
    }
}
