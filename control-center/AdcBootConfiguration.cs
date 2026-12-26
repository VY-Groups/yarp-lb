using System.Text.Json;
using System.Text.Json.Serialization;
using GatewayCore.Gslb.Contracts;
using Engine=AdcNativeServiceControl.Engine;
using Pin=AdcNativeServiceControl.Pin;

// Post-commit local boot policy only; no process or configuration changes.
internal sealed class AdcBootConfiguration(string directory,string transaction,string policyPin,
    Pin gateway,Pin l4,Action requireCommitted,Action requireMajority)
{
    private sealed record Receipt(int Schema,string Transaction,string PolicyPin,string State,string? BootIdentity=null);
    private static readonly JsonSerializerOptions Json=new(JsonSerializerDefaults.Web)
    {UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow};
    private string ReceiptPath=>Path.Combine(directory,"adc-boot-"+transaction+".json");
    private static readonly TimeSpan Timeout=TimeSpan.FromSeconds(30);
    private Receipt? Read()
    {
        if(new FileInfo(ReceiptPath).LinkTarget is not null)throw new InvalidDataException("Linked boot receipt.");
        if(!Path.Exists(ReceiptPath))return null;
        var bytes=PrivateKeyFileSecurity.ReadPrivateFileBytes(ReceiptPath,"ADC boot receipt",4096,requireSingleLink:true);
        if(!StrictJsonPropertyNames.HasNoDuplicates(bytes))throw new InvalidDataException("Ambiguous boot receipt.");
        var r=JsonSerializer.Deserialize<Receipt>(bytes,Json);
        if(r is null||r.Schema!=1||r.Transaction!=transaction||r.PolicyPin!=policyPin||r.State is not ("prepared" or "enabled" or "restored")||
            (r.BootIdentity is not null&&(!FleetRolloutJournal.IsDigest(r.BootIdentity)||r.State!="enabled")))
            throw new InvalidDataException("Mismatched boot receipt.");
        return r;
    }
    private void Save(string state,bool create=false,string? bootIdentity=null)
    {
        var r=new Receipt(1,transaction,policyPin,state,bootIdentity);
        var tmp=Path.Combine(directory,".adc-boot-"+Guid.NewGuid().ToString("N"));
        try
        {
            var options=new FileStreamOptions{Mode=FileMode.CreateNew,Access=FileAccess.Write,Share=FileShare.None};
            if(OperatingSystem.IsLinux())options.UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite;
            using(var f=new FileStream(tmp,options)){JsonSerializer.Serialize(f,r,Json);f.Flush(true);}
            AdcDurablePublication.Publish(tmp,ReceiptPath,overwrite:!create);
            if(Read()!=r)throw new InvalidDataException("Boot receipt readback differs.");
        }
        finally{if(File.Exists(tmp))File.Delete(tmp);}
    }
    private ((Pin Current,bool Enabled) Gateway,(Pin Current,bool Enabled) L4) States()=>
        (AdcNativeServiceControl.BootState(Engine.Gateway,gateway,Timeout),
         AdcNativeServiceControl.BootState(Engine.L4,l4,Timeout));
    private void VerifyRunning(bool enabled)
    {
        var s=States();
        if(s.Gateway.Enabled!=enabled||s.L4.Enabled!=enabled)
            throw new InvalidOperationException("Mixed startup modes.");
        AdcNativeServiceControl.VerifyIndependentRunning(s.Gateway.Current,s.L4.Current,Timeout);
    }
    private void Restore(Action? requireFence=null)
    {
        // Legacy boot recovery is a local safety action. Integrated
        // activation must retain its original distributed fence.
        Exception? first=null;
        requireFence?.Invoke();
        try{AdcNativeServiceControl.SetBoot(Engine.Gateway,gateway,false,Timeout);}
        catch(Exception e){first=e;}
        requireFence?.Invoke();
        AdcNativeServiceControl.SetBoot(Engine.L4,l4,false,Timeout);
        var s=States();
        if(first is not null||s.Gateway.Enabled||s.L4.Enabled)
            throw new InvalidOperationException("Manual-start baseline not restored.",first);
        requireFence?.Invoke();
        Save("restored");
    }
    // Caller owns adc-host.lock and the original activation fence. Never
    // reacquire the lock or publish a successful boot before readback.
    internal void EnableWithinActivation(Action? afterL4Enabled=null)
    {
        if(RunCore(false,integrated:true,afterL4Enabled:afterL4Enabled)!=0)
            throw new InvalidOperationException("Integrated automatic startup refused.");
    }
    internal void RestoreWithinActivation()
    {
        requireMajority();
        var r=Read();
        var s=States();
        if(r is null)
        {
            if(s.Gateway.Enabled||s.L4.Enabled)
                throw new InvalidOperationException("Unjournaled startup mode change refused.");
            return;
        }
        if(r.State=="restored"&&!s.Gateway.Enabled&&!s.L4.Enabled)return;
        Restore(requireMajority);
    }
    // A real OS boot identity, not service PID or wall-clock uptime.
    internal static string CurrentBootIdentity()
    {
        string value;
        if(OperatingSystem.IsLinux())
        {
            var raw=File.ReadAllText("/proc/sys/kernel/random/boot_id").Trim();
            if(!Guid.TryParseExact(raw,"D",out var id)||id==Guid.Empty)
                throw new InvalidDataException("Linux boot identity unavailable.");
            value="linux:"+id.ToString("D");
        }
        else if(OperatingSystem.IsWindows())
        {
            // Both providers read the same Win32_OperatingSystem boot property.
            // Local WMI avoids the failing CIM cmdlet path under the controller.
            var ticks=ReadWindowsBootTicks(QueryWindowsBootTicks,
                ()=>System.Threading.Thread.Sleep(200),()=>DateTime.UtcNow.Ticks);
            value="windows:"+ticks.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }
        else throw new PlatformNotSupportedException();
        return Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(value)));
    }

    private sealed class BootQueryRefused(string reason):InvalidOperationException("Windows boot query refused.")
    {
        internal string Reason { get; }=reason;
    }
    internal static string ClassifyBootCommandFailure(string kind,int code)=>kind=="process-exit"?code switch
    {
        41=>"permission-denied",
        42=>"query-unavailable",
        43=>"query-timeout",
        44=>"query-provider-failed",
        45=>"query-invalid-result",
        _=>"process-exit"
    }:kind;

    internal static string WindowsBootProvider(int attempt)=>attempt switch
    {
        1 or 3=>"local-wmi",
        2=>"cim",
        _=>throw new ArgumentOutOfRangeException(nameof(attempt))
    };
    internal static string QueryWindowsBootTicks(int attempt)
    {
        // Fixed read-only commands, no caller-supplied script, remote computer,
        // module path or credentials. Preserve the original UTC-tick format.
        var query=WindowsBootProvider(attempt)=="local-wmi"?
            @"$o=@(Get-WmiObject -Namespace 'root\cimv2' -Class Win32_OperatingSystem -Property LastBootUpTime); if($o.Count -ne 1 -or [string]::IsNullOrWhiteSpace([string]$o[0].LastBootUpTime)){exit 45}; $stamp=[System.Management.ManagementDateTimeConverter]::ToDateTime([string]$o[0].LastBootUpTime);" :
            "$o=@(Get-CimInstance -ClassName Win32_OperatingSystem -Property LastBootUpTime -OperationTimeoutSec 8); if($o.Count -ne 1 -or $o[0].LastBootUpTime -isnot [datetime]){exit 45}; $stamp=$o[0].LastBootUpTime;";
        var script="$ErrorActionPreference='Stop'; try { "+query+
            " [Console]::WriteLine($stamp.ToUniversalTime().Ticks.ToString([Globalization.CultureInfo]::InvariantCulture)) } catch { switch ([string]$_.CategoryInfo.Category) { "+
            "'PermissionDenied' {exit 41}; 'SecurityError' {exit 41}; 'ObjectNotFound' {exit 42}; 'ResourceUnavailable' {exit 42}; 'OperationTimeout' {exit 43}; default {exit 44} } }";
        var encoded=Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(script));
        string? refusal=null;
        try
        {
            return AdcNativeServiceControl.Run(AdcNativeServiceControl.Ps(),
                ["-NoLogo","-NoProfile","-NonInteractive","-EncodedCommand",encoded],
                TimeSpan.FromSeconds(12),(kind,code)=>refusal=ClassifyBootCommandFailure(kind,code));
        }
        catch(InvalidOperationException) when(refusal is not null){throw new BootQueryRefused(refusal);}
    }

    // No raw command output, exception text, host identity or credentials in diagnostics.
    internal static long ReadWindowsBootTicks(Func<int,string> query,Action pause,Func<long> utcNow)
    {
        for(int attempt=1;attempt<=3;attempt++)
        {
            string reason;
            try
            {
                var raw=query(attempt).Trim();
                if(long.TryParse(raw,System.Globalization.NumberStyles.None,
                    System.Globalization.CultureInfo.InvariantCulture,out var ticks)&&
                    ticks>0&&ticks<=utcNow())return ticks;
                reason="invalid-output";
            }
            catch(BootQueryRefused refused){reason=refused.Reason;}
            catch(InvalidOperationException){reason="command-refused";}
            catch(System.ComponentModel.Win32Exception){reason="command-launch-refused";}
            Console.Error.WriteLine("ADC_BOOT_IDENTITY_QUERY_REFUSED attempt="+attempt+" provider="+WindowsBootProvider(attempt)+" reason="+reason);
            if(attempt<3)pause();
        }
        throw new InvalidDataException("Windows boot identity unavailable after bounded queries.");
    }

    // Read-only post-install proof. Never starts services, rewrites a boot
    // receipt or recovers a mixed startup policy by itself.
    internal int VerifyAfterReboot(Action verifyRuntime)
    {
        if(!FleetRolloutJournal.IsTransaction(transaction)||!FleetRolloutJournal.IsDigest(policyPin))
            throw new InvalidDataException("Pinned boot transaction required.");
        AdcHostApproval.PrivateDirectory(directory);
        var lockPath=Path.Combine(directory,"adc-host.lock");
        using(var verified=PrivateKeyFileSecurity.OpenPrivateFileRead(lockPath,"ADC host lock",requireSingleLink:true)){}
        using var gate=new FileStream(lockPath,FileMode.Open,FileAccess.ReadWrite,FileShare.None);
        requireCommitted();
        var r=Read();
        if(r is not {State:"enabled",BootIdentity:not null})
            throw new InvalidOperationException("Boot receipt lacks original operating-system identity.");
        var current=CurrentBootIdentity();
        if(current==r.BootIdentity)
            throw new InvalidOperationException("Actual operating-system reboot has not been observed.");
        requireMajority();
        VerifyRunning(true);
        var before=States();
        verifyRuntime();
        VerifyRunning(true);
        if(States()!=before||Read()!=r||CurrentBootIdentity()!=current)
            throw new InvalidOperationException("Boot proof changed during inspection.");
        requireCommitted();
        requireMajority();
        Console.WriteLine("ADC_POST_REBOOT_VERIFIED previous="+r.BootIdentity+" current="+current);
        return 0;
    }
    internal int Run(bool recovery)
    {
        if(!FleetRolloutJournal.IsTransaction(transaction)||!FleetRolloutJournal.IsDigest(policyPin))
            throw new InvalidDataException("Pinned boot transaction required.");
        AdcHostApproval.PrivateDirectory(directory);
        var lockPath=Path.Combine(directory,"adc-host.lock");
        using(var verified=PrivateKeyFileSecurity.OpenPrivateFileRead(lockPath,"ADC host lock",requireSingleLink:true)){}
        using var gate=new FileStream(lockPath,FileMode.Open,FileAccess.ReadWrite,FileShare.None);
        return RunCore(recovery,integrated:false);
    }
    private int RunCore(bool recovery,bool integrated,Action? afterL4Enabled=null)
    {
        AdcInitialTiming.Mark("boot-require-committed");
        requireCommitted();
        AdcInitialTiming.Mark("boot-read-receipt");
        var r=Read();
        if(r?.State=="enabled"){VerifyRunning(true);return 0;}
        if(r?.State=="restored")
        {
            var s=States();
            if(s.Gateway.Enabled||s.L4.Enabled)throw new InvalidOperationException("Restored boot policy changed.");
            return 78;
        }
        if(recovery)
        {
            if(r is null)throw new InvalidOperationException("No boot operation to recover.");
            Restore();return 78;
        }
        if(r is not null)throw new InvalidOperationException("Interrupted boot configuration requires recovery.");
        AdcInitialTiming.Mark("boot-verify-manual");
        requireMajority();VerifyRunning(false);
        AdcInitialTiming.Mark("boot-read-identity");
        var originalBoot=CurrentBootIdentity();
        AdcInitialTiming.Mark("boot-save-prepared");
        if(integrated)requireMajority();
        Save("prepared",create:true);
        try
        {
            AdcInitialTiming.Mark("boot-enable-l4");
            requireMajority();AdcNativeServiceControl.SetBoot(Engine.L4,l4,true,Timeout);
            // In-process disposable acceptance seam only. The shipping
            // caller supplies no callback; no CLI/environment fault switch.
            afterL4Enabled?.Invoke();
            AdcInitialTiming.Mark("boot-enable-gateway");
            requireMajority();AdcNativeServiceControl.SetBoot(Engine.Gateway,gateway,true,Timeout);
            AdcInitialTiming.Mark("boot-verify-running");
            VerifyRunning(true);requireCommitted();requireMajority();
            AdcInitialTiming.Mark("boot-recheck-identity");
            if(CurrentBootIdentity()!=originalBoot)throw new InvalidOperationException("Operating-system boot changed during enablement.");
            AdcInitialTiming.Mark("boot-save-enabled");
            if(integrated)requireMajority();
            Save("enabled",bootIdentity:originalBoot);
            AdcInitialTiming.Mark("boot-enabled");
            Console.WriteLine("ADC_AUTOMATIC_STARTUP_ENABLED");
            return 0;
        }
        catch
        {
            AdcInitialTiming.Mark("boot-restore");
            Restore(integrated?requireMajority:null);
            AdcInitialTiming.Mark("boot-restored");
            Console.Error.WriteLine("ADC_AUTOMATIC_STARTUP_ROLLED_BACK");
            return 78;
        }
    }
}
