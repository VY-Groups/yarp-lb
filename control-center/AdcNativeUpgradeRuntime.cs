using System.Diagnostics;
using System.Security.Cryptography;
using GatewayCore.Gslb.Contracts;
using Snapshot=AdcDeploymentJournal.Snapshot;
using Engine=AdcNativeServiceControl.Engine;

// The independently authenticated detached Gateway worker owns this adapter;
// it must not execute from the installed or exchange trees. Its controller
// account remains the permanent commissioned licensed identity.
internal sealed class AdcNativeUpgradeRuntime : IAdcUpgradeRuntime
{
    internal sealed record ReleasePolicy(string PreviousSource,string TargetSource,string WorkerPayload,
        AdcShippingOperator.PinnedFile Verifier,AdcShippingOperator.PinnedFile Trust,
        bool GatewayBoot,bool L4Boot);
    private readonly ReleasePolicy release;
    private readonly AdcShippingOperator.HostDocument cfg;
    private readonly AdcHostApproval approval;
    private readonly AdcCustomerMigrationPreparation preparation;
    private readonly AdcProvisionedActiveStorage storage;
    private readonly AdcPersistenceDeploymentFiles? persistence;
    private readonly AdcNativeUpgradeServices services;
    private readonly Func<AdcDeploymentBundle> readActive,readCandidate;
    private readonly Func<AdcDeploymentBundle,AdcNativeHostLifecycle> host;
    private readonly Action authority;
    private static readonly TimeSpan Timeout=TimeSpan.FromSeconds(30);
    private static bool Windows=>OperatingSystem.IsWindows();
    private static string Root=>Windows?Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"GatewayCore","ADC"):"/opt/gatewaycore/adc";
    private static StringComparison Compare=>Windows?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal;
    private static bool Contains(string outer,string inner)=>string.Equals(outer,inner,Compare)||
        inner.StartsWith(Path.TrimEndingDirectorySeparator(outer)+Path.DirectorySeparatorChar,Compare);
    private static bool Commit(string s)=>s is {Length:40}&&s.All(c=>c is >= 'a' and <= 'f' or >= '0' and <= '9');
    internal AdcNativeUpgradeRuntime(ReleasePolicy release,AdcShippingOperator.HostDocument cfg,AdcHostApproval approval,
        AdcCustomerMigrationPreparation preparation,AdcProvisionedActiveStorage storage,
        Func<AdcDeploymentBundle> readActive,Func<AdcDeploymentBundle> readCandidate,
        Func<AdcDeploymentBundle,AdcNativeHostLifecycle> host,string scope,Action authority,
        AdcPersistenceDeploymentFiles? persistence=null)
    {
        this.release=release;this.cfg=cfg;this.approval=approval;this.preparation=preparation;this.storage=storage;
        this.readActive=readActive;this.readCandidate=readCandidate;this.host=host;this.authority=authority;
        this.persistence=persistence;
        var approved=approval.Read();
        if((persistence is not null)!=approved.Before.HasPersistence||
            (persistence?.IncludesCredentials??false)!=(approved.Before.GatewayCredentialSha256 is not null))
            throw new InvalidDataException("Explicit upgrade authority and credential storage required.");
        AdcUpgradeCoordinator.RequireStablePersistence(approved.Before,approved.After);
        if(!Commit(release.PreviousSource)||!Commit(release.TargetSource)||release.PreviousSource==release.TargetSource||
            !Path.IsPathFullyQualified(release.WorkerPayload)||release.Verifier is null||release.Trust is null)
            throw new InvalidDataException("Invalid independently pinned two-version release policy.");
        Console.Error.WriteLine("ADC_UPGRADE_STAGE runtime-worker-path");
        var worker=Path.GetFullPath(release.WorkerPayload);
        if(Contains(Path.GetDirectoryName(Root)!,worker)||Contains(worker,Root)||
            !string.Equals(Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory),Path.Combine(worker,"gateway"),Compare))
            throw new InvalidDataException("Upgrade controller must execute from a separately authenticated detached package.");
        Console.Error.WriteLine("ADC_UPGRADE_STAGE runtime-worker-acl");
        AdcHostApproval.PrivateDirectory(worker);
        Console.Error.WriteLine("ADC_UPGRADE_STAGE runtime-authority-path");
        foreach(var f in new[]{release.Verifier,release.Trust})
        {
            if(!Path.IsPathFullyQualified(f.Path)||!FleetRolloutJournal.IsDigest(f.Sha256)||
                Contains(Path.GetDirectoryName(Root)!,Path.GetFullPath(f.Path))||Contains(worker,Path.GetFullPath(f.Path)))
                throw new InvalidDataException("Independent external release authority required.");
        }
        Console.Error.WriteLine("ADC_UPGRADE_STAGE runtime-service-pins");
        if(!string.Equals(Path.GetFullPath(cfg.GatewayService.ExecutablePath),Path.Combine(Root,"gateway",Windows?"GatewayCoreYarp.exe":"GatewayCoreYarp"),Compare)||
            !string.Equals(Path.GetFullPath(cfg.L4Service.ExecutablePath),Path.Combine(Root,"l4",Windows?"L4Proxy.exe":"L4Proxy"),Compare))
            throw new InvalidDataException("Fixed installed native apphosts required for upgrade.");
        services=new(cfg.GatewayService,cfg.L4Service,release.GatewayBoot,release.L4Boot,scope,authority);
        Console.Error.WriteLine("ADC_UPGRADE_STAGE runtime-ready");
    }
    internal static AdcProvisionedActiveStorage Storage(AdcShippingOperator.HostDocument cfg)
    {
        string Principal(string name)
        {
            if(OperatingSystem.IsWindows())
                return new System.Security.Principal.NTAccount("NT SERVICE",name).Translate(typeof(System.Security.Principal.SecurityIdentifier)).Value;
            return AdcNativeServiceControl.Run("/usr/bin/id",["-u","--",name],Timeout).Trim();
        }
        var g=Principal(Windows?"GatewayCoreYarp":"gateway-gateway");
        var l=Principal(Windows?"GatewayCoreL4":"gateway-l4");
        AdcNativeServiceControl.RequireIndependentPrincipals(g,l,AdcNativeServiceControl.CurrentPrincipal(Timeout),Windows);
        return new(cfg.Active.Manifest,cfg.Active.Gateway,cfg.Active.L4,cfg.Active.ListenerSettings,g,l);
    }
    public void RequireAuthority()=>authority();
    private static void PinFile(AdcShippingOperator.PinnedFile f,long limit)
    {
        AdcHostApproval.PrivateDirectory(Path.GetDirectoryName(f.Path)!);
        using var stream=PrivateKeyFileSecurity.OpenPrivateFileRead(f.Path,"ADC detached release authority",requireSingleLink:true);
        if(stream.Length<1||stream.Length>limit||
            !CryptographicOperations.FixedTimeEquals(SHA256.HashData(stream),Convert.FromHexString(f.Sha256)))
            throw new InvalidDataException("Detached release authority digest mismatch.");
    }
    private (int Code,string Output) Invoke(string command,string path,string source,params string[] trailing)
    {
        RequireAuthority();
        PinFile(release.Verifier,536870912);PinFile(release.Trust,16384);
        var info=new ProcessStartInfo(release.Verifier.Path){UseShellExecute=false,CreateNoWindow=true,
            RedirectStandardOutput=true,RedirectStandardError=true,WorkingDirectory=Path.GetDirectoryName(release.Verifier.Path)!};
        info.Environment.Clear();
        if(Windows)
        {
            foreach(var key in new[]{"SystemRoot","WINDIR","SystemDrive","USERPROFILE","LOCALAPPDATA","APPDATA","ProgramFiles","ProgramData"})
                if(Environment.GetEnvironmentVariable(key) is {} value)info.Environment[key]=value;
            info.Environment["PATH"]=Environment.SystemDirectory;
            info.Environment["TEMP"]=info.WorkingDirectory;info.Environment["TMP"]=info.WorkingDirectory;
        }
        else
        {
            info.Environment["PATH"]="/usr/bin:/bin";info.Environment["HOME"]="/root";
            info.Environment["TMPDIR"]=info.WorkingDirectory;
            info.Environment["DOTNET_BUNDLE_EXTRACT_BASE_DIR"]=Path.Combine(info.WorkingDirectory,"bundle");
        }
        foreach(var arg in new[]{command,path,source,release.Trust.Path,release.Trust.Sha256}.Concat(trailing))info.ArgumentList.Add(arg);
        using var child=Process.Start(info)??throw new InvalidOperationException("Independent verifier unavailable.");
        var output=child.StandardOutput.ReadToEndAsync();var error=child.StandardError.ReadToEndAsync();
        using var deadline=new CancellationTokenSource(TimeSpan.FromMinutes(3));
        try
        {
            // The durable Raft owner cannot expire or transfer during an
            // in-flight native rename. Recheck live licensed authority while
            // the independent verifier runs, not only at its boundaries.
            // On loss, interrupt the child and leave its exact-pair journal
            // recoverable; do not infer that the last rename completed.
            while(!child.WaitForExit(2000))
            {
                deadline.Token.ThrowIfCancellationRequested();
                RequireAuthority();
            }
            Task.WhenAll(output,error).WaitAsync(deadline.Token).GetAwaiter().GetResult();
            RequireAuthority();
        }
        catch
        {
            if(!child.HasExited){child.Kill(true);child.WaitForExit();}
            throw new InvalidOperationException("Release operation interrupted; recover the original intent.");
        }
        RequireAuthority();
        if(output.Result.Length>8192||error.Result.Length>8192)throw new InvalidDataException("Unexpected release verifier output.");
        return(child.ExitCode,output.Result.Trim());
    }
    private void Verified(string command,string path,string source,string marker,params string[] trailing)
    {
        if(Invoke(command,path,source,trailing)!=(0,marker))throw new InvalidOperationException("Exact independent release evidence absent.");
    }
    internal void VerifyWorkerAndPair()
    {
        Verified("verify-private-adc",release.WorkerPayload,release.TargetSource,"ADC_RELEASE_PACKAGES_VERIFIED "+release.TargetSource);
        Verified("verify-exchange-pair",Root,release.TargetSource,"ADC_EXCHANGE_PAIR_VERIFIED "+release.PreviousSource+" "+release.TargetSource,
            release.PreviousSource,release.TargetSource);
    }
    public void VerifyPrepared(string previous,string target,Snapshot before,Snapshot after)
    {
        RequireAuthority();
        if(previous!=release.PreviousSource||target!=release.TargetSource||before!=approval.Read().Before||after!=approval.Read().After)
            throw new InvalidDataException("Upgrade pair differs from approval.");
        preparation.RequirePrepared();VerifyWorkerAndPair();
    }
    public void StopAndInhibitBoth(){RequireAuthority();services.StopAndInhibitBoth();}
    public void VerifyStoppedAndInhibited(){RequireAuthority();services.VerifyStoppedAndInhibited();}
    public void SelectRelease(string desired,string other)
    {
        VerifyStoppedAndInhibited();
        if(!((desired==release.PreviousSource&&other==release.TargetSource)||(desired==release.TargetSource&&other==release.PreviousSource)))
            throw new InvalidDataException("Unexpected upgrade pair.");
        Verified(Windows?"exchange-windows-adc":"exchange-linux-adc",Root,desired,
            (Windows?"ADC_WINDOWS_BINARY_EXCHANGE_COMMITTED ":"ADC_LINUX_BINARY_EXCHANGE_COMMITTED ")+desired,other,release.TargetSource);
        VerifyStoppedAndInhibited();
        Verified("verify-installed-adc",Root,desired,"ADC_RELEASE_PACKAGES_VERIFIED "+desired);
    }
    public void RestoreOrMigrateConfiguration(Snapshot desired)
    {
        VerifyStoppedAndInhibited();
        var a=approval.Read();
        var b=desired==a.Before?preparation.LoadBefore():desired==a.After?readCandidate():
            throw new InvalidDataException("Unapproved upgrade configuration.");
        if(b.Identity!=desired)throw new InvalidDataException("Upgrade configuration identity differs.");
        storage.ReplaceForUpgrade(cfg.Active.Manifest,b.PlanBytes(),65536,VerifyStoppedAndInhibited);
        storage.ReplaceForUpgrade(cfg.Active.Gateway,b.GatewayBytes(),262144,VerifyStoppedAndInhibited);
        storage.ReplaceForUpgrade(cfg.Active.L4,b.L4Bytes(),262144,VerifyStoppedAndInhibited);
        storage.ReplaceForUpgrade(cfg.Active.ListenerSettings,b.GatewayListenerSettingsBytes()!,65536,VerifyStoppedAndInhibited);
        // Restore the exact role settings AND their digest files from the
        // protected rollback archive or signed candidate. Do not infer
        // success from unchanged routing bytes. Partial writes remain
        // recoverable under the original fence; never recreate missing or
        // incorrectly protected commissioning destinations.
        if(persistence is not null)persistence.Replace(b,VerifyStoppedAndInhibited);
        VerifyStoppedAndInhibited();
        if(readActive().Identity!=desired)throw new InvalidDataException("Restored upgrade snapshot differs.");
    }
    public void RestoreApprovedStartupAndStart(){RequireAuthority();services.RestoreApprovedStartupAndStart();}
    public AdcUpgradeObservation Observe()
    {
        Console.Error.WriteLine("ADC_UPGRADE_STAGE observe-services");
        RequireAuthority();var identities=services.VerifyBaseline();
        string source;
        Console.Error.WriteLine("ADC_UPGRADE_STAGE observe-inventory");
        var first=Invoke("verify-installed-adc",Root,release.PreviousSource);
        if(first==(0,"ADC_RELEASE_PACKAGES_VERIFIED "+release.PreviousSource))source=release.PreviousSource;
        else
        {
            if(first.Code!=78)throw new InvalidOperationException("Installed release identity unavailable.");
            Verified("verify-installed-adc",Root,release.TargetSource,"ADC_RELEASE_PACKAGES_VERIFIED "+release.TargetSource);
            source=release.TargetSource;
        }
        Console.Error.WriteLine("ADC_UPGRADE_STAGE observe-config");
        var observed=readActive();
        var native=host(observed);
        native.ValidateShippingConfigurations(observed);
        Console.Error.WriteLine("ADC_UPGRADE_STAGE observe-readiness");
        var ready=native.Probe(observed);
        if(services.VerifyBaseline()!=identities)
            throw new InvalidOperationException("Native process identity changed during authenticated readiness.");
        if(readActive().Identity!=observed.Identity)throw new InvalidOperationException("Upgrade configuration changed during readiness.");
        Console.Error.WriteLine("ADC_UPGRADE_STAGE observe-final-inventory");
        Verified("verify-installed-adc",Root,source,"ADC_RELEASE_PACKAGES_VERIFIED "+source);
        if(services.VerifyBaseline()!=identities||readActive().Identity!=observed.Identity)
            throw new InvalidOperationException("Native process or configuration changed during final signed inventory verification.");
        RequireAuthority();return new(source,observed.Identity,ready.GatewayReady,ready.L4Ready);
    }
}
