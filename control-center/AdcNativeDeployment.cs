using System.Security.Cryptography.X509Certificates;
using Engine=AdcNativeServiceControl.Engine;
using Pin=AdcNativeServiceControl.Pin;

/// <summary>Integration boundary for a privileged, independently provisioned
/// host. There is intentionally no default authority, validator, management
/// probe or probe catalog. These must be provided by the trusted host, never
/// by a deployment request. Losing authority must refuse further mutations.</summary>
internal interface IAdcDeploymentHostPolicy
{
    IDisposable AcquireAuthority();
    void RequireAuthority();
    string ReadApprovedRevision();
    void ValidateShippingConfigurations(AdcDeploymentBundle bundle);
    AdcProtocolReadiness ReadinessFor(AdcDeploymentBundle bundle);
    bool VerifyManagement(AdcDeploymentBundle bundle);
}

internal sealed class AdcNativeHostLifecycle : IAdcHostLifecycle
{
    private readonly IAdcDeploymentHostPolicy policy;
    private readonly AdcNativeServiceControl gateway,l4;
    internal AdcNativeHostLifecycle(IAdcDeploymentHostPolicy policy,Pin gatewayPin,Pin l4Pin,TimeSpan nativeTimeout)
    {
        this.policy=policy??throw new ArgumentNullException(nameof(policy));
        gateway=new(Engine.Gateway,gatewayPin,policy.RequireAuthority,nativeTimeout);
        l4=new(Engine.L4,l4Pin,policy.RequireAuthority,nativeTimeout);
    }
    public IDisposable AcquireAuthority()=>policy.AcquireAuthority();
    public void RequireAuthority()=>policy.RequireAuthority();
    public string ReadApprovedRevision(){RequireAuthority();return policy.ReadApprovedRevision();}
    public void ValidateShippingConfigurations(AdcDeploymentBundle bundle)
    {
        RequireAuthority();
        policy.ValidateShippingConfigurations(bundle);
        policy.ReadinessFor(bundle).RequireCoverage(bundle.Plan);
        RequireAuthority();
    }
    public bool GatewayStopped()=>gateway.IsStopped();
    public bool L4Stopped()=>l4.IsStopped();
    public void StopGateway()=>gateway.Stop();
    public void StopL4()=>l4.Stop();
    public void StartL4()=>l4.Start();
    public void StartGateway()=>gateway.Start();

    public (bool GatewayReady,bool L4Ready) Probe(AdcDeploymentBundle observed)
    {
        // SCM running / systemd Type=exec does not mean that Kestrel,
        // QUIC, L4 and active health have finished starting. Observe the
        // same exact snapshot and pinned identities on each bounded attempt.
        var watch=System.Diagnostics.Stopwatch.StartNew();
        Exception? last=null;
        do
        {
            RequireAuthority();
            try
            {
                var result=ProbeOnce(observed);
                if(result.GatewayReady&&result.L4Ready)return result;
                last=null;
            }
            catch(Exception ex) when(ex is InvalidOperationException or IOException or
                System.ComponentModel.Win32Exception or ArgumentException)
            {
                last=ex;
            }
            // Authority loss is never converted into a readiness retry.
            RequireAuthority();
            if(watch.Elapsed>=TimeSpan.FromSeconds(30))break;
            Thread.Sleep(250);
        }while(watch.Elapsed<TimeSpan.FromSeconds(30));
        if(last is not null)throw new InvalidOperationException("Native readiness not confirmed before startup deadline.",last);
        return(false,false);
    }
    private (bool GatewayReady,bool L4Ready) ProbeOnce(AdcDeploymentBundle observed)
    {
        RequireAuthority();
        // RunningIdentity independently checks the pinned SCM definition,
        // actual principal, process and PID twice. A separate stopped-state
        // query only repeats the same expensive fenced native inspection.
        Console.Error.WriteLine("ADC_INITIAL_STAGE readiness-process");
        var g=gateway.RunningIdentity();
        var l=l4.RunningIdentity();
        if(g.Pid==l.Pid)throw new InvalidOperationException("Independent engine processes required.");
        var gatewayRows=observed.Plan.Entries.Where(x=>!AdcListenerPlan.IsL4(x)).ToArray();
        var l4Rows=observed.Plan.Entries.Where(AdcListenerPlan.IsL4).ToArray();
        Console.Error.WriteLine("ADC_INITIAL_STAGE readiness-sockets");
        AdcSocketOwnership.Require(g,gatewayRows);
        AdcSocketOwnership.Require(l,l4Rows);
        var probes=policy.ReadinessFor(observed);
        var result=ProbeApplications(
            ()=>
            {
                Console.Error.WriteLine("ADC_INITIAL_STAGE readiness-management");
                return policy.VerifyManagement(observed);
            },
            ()=>
            {
                Console.Error.WriteLine("ADC_INITIAL_STAGE readiness-data");
                using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(10));
                return probes.VerifyAsync(observed.Plan,deadline.Token).GetAwaiter().GetResult();
            },
            ()=>
            {
                Console.Error.WriteLine("ADC_INITIAL_STAGE readiness-isolation");
                using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(10));
                return probes.VerifyQuicManagementIsolationAsync(observed.Plan,deadline.Token).GetAwaiter().GetResult();
            });
        RequireAuthority();
        // Failed probes cannot establish a positive deployment receipt.
        // Avoid repeated expensive native inspections on an already failed
        // attempt; the next attempt observes fresh identities under the fence.
        if(!result.GatewayReady||!result.L4Ready)return(false,false);
        Console.Error.WriteLine("ADC_INITIAL_STAGE readiness-recheck");
        if(gateway.RunningIdentity()!=g||l4.RunningIdentity()!=l)
            throw new InvalidOperationException("Engine process changed during application probes.");
        AdcSocketOwnership.Require(g,gatewayRows);
        AdcSocketOwnership.Require(l,l4Rows);
        RequireAuthority();
        return result;
    }

    // A definitive management refusal is propagated without waiting for
    // unrelated TCP/UDP/HTTP3 probes. Successful readiness still requires
    // every data-plane probe and positive/negative QUIC isolation.
    internal static (bool GatewayReady,bool L4Ready) ProbeApplications(
        Func<bool> management,Func<(bool GatewayReady,bool L4Ready)> data,Func<bool> isolation)
    {
        if(!management())return(false,false);
        var result=data();
        if(!result.GatewayReady||!result.L4Ready)return(false,false);
        return isolation()?result:(false,false);
    }
}

/// <summary>Single composition root for native file deployment and recovery.
/// Requires protected paths, independently pinned services and an explicit
/// trusted policy. Not automatically registered in the shipping web host.</summary>
internal sealed class AdcNativeDeployment
{
    private readonly AdcDeploymentCoordinator coordinator;
    internal AdcNativeDeployment(string journalDirectory,string backupDirectory,
        string manifestPath,string gatewayPath,string l4Path,string listenerSettingsPath,string localNode,
        IReadOnlyDictionary<string,string> pinnedKeys,IAdcDeploymentHostPolicy policy,
        Pin gatewayPin,Pin l4Pin,TimeSpan nativeTimeout,AdcProvisionedActiveStorage? provisioned=null)
    {
        var host=new AdcNativeHostLifecycle(policy,gatewayPin,l4Pin,nativeTimeout);
        var files=new AdcFileDeploymentRuntime(host,manifestPath,gatewayPath,l4Path,listenerSettingsPath,provisioned);
        coordinator=new(new AdcDeploymentJournal(journalDirectory),new AdcDeploymentBackupStore(backupDirectory),
            files,localNode,new Dictionary<string,string>(pinnedKeys,StringComparer.Ordinal));
    }
    internal AdcDeploymentJournal.State Deploy(string transaction,AdcDeploymentBundle before,AdcDeploymentBundle after,
        IEnumerable<string> approvedRouteReferences,FleetConfigSignature.SignedV2 grant)=>
        coordinator.Deploy(transaction,before,after,approvedRouteReferences,grant);
    internal AdcDeploymentJournal.State Recover(string transaction,long sequence,
        Func<(AdcDeploymentBundle Before,AdcDeploymentBundle After)>? undispatched=null,
        IEnumerable<string>? routeReferences=null)=>coordinator.Recover(transaction,sequence,undispatched,routeReferences);
}
