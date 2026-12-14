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
        var six=four with {GatewayAuthoritySha256=new string('A',64),L4AuthoritySha256=new string('B',64)};
        byte[] SixReply(string authority)=>JsonSerializer.SerializeToUtf8Bytes(new {ready=true,
            planSha256=six.PlanSha256,gatewayConfigSha256=six.GatewayConfigSha256,
            gatewayListenerSettingsSha256=six.GatewayListenerSettingsSha256,gatewayAuthoritySha256=authority});
        Must(AdcManagementReadiness.Matches(SixReply(six.GatewayAuthoritySha256!),six),"actual loaded Gateway authority proof accepted");
        Must(!AdcManagementReadiness.Matches(FourReply(four.GatewayListenerSettingsSha256!),six),"missing Gateway authority proof refused");
        Must(!AdcManagementReadiness.Matches(SixReply(new string('C',64)),six),"wrong loaded Gateway authority refused");
        Must(!AdcManagementReadiness.Matches(SixReply(six.GatewayAuthoritySha256!),four),"legacy proof cannot silently accept extra authority fields");
        var now=DateTimeOffset.UtcNow;
        byte[] L4Reply(string authority,bool ready,int process,DateTimeOffset at,bool running=true)
            =>JsonSerializer.SerializeToUtf8Bytes(new{schema=1,configSha256=six.L4ConfigSha256,
                authoritySha256=authority,authorityReady=ready,running,processId=process,instance=Guid.NewGuid().ToString("N"),
                publishedUtc=at,members=new[]{new{listener="tcp"}}});
        bool L4Match(byte[] evidence)=>AdcManagementReadiness.MatchesL4Authority(evidence,six,123,
            now.AddSeconds(-20).UtcDateTime.Ticks,now);
        Must(L4Match(L4Reply(six.L4AuthoritySha256!,true,123,now)),"fresh process-bound L4 authority proof accepted");
        Must(!L4Match(L4Reply(six.L4AuthoritySha256!,false,123,now)),"unreachable L4 authority refused");
        Must(!L4Match(L4Reply(six.L4AuthoritySha256!,true,124,now)),"different L4 process refused");
        Must(!L4Match(L4Reply(six.L4AuthoritySha256!,true,123,now.AddSeconds(-11))),"stale L4 evidence refused");
        Must(!L4Match(L4Reply(new string('C',64),true,123,now)),"different loaded L4 authority refused");
        Must(!L4Match(L4Reply(six.L4AuthoritySha256!,true,123,now,false)),"stopped L4 process refused");
    }
}
