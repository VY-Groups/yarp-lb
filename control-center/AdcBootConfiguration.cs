using System.Text.Json;
using System.Text.Json.Serialization;
using GatewayCore.Gslb.Contracts;
using Engine=AdcNativeServiceControl.Engine;
using Pin=AdcNativeServiceControl.Pin;

// Post-commit local boot policy only; no process or configuration changes.
internal sealed class AdcBootConfiguration(string directory,string transaction,string policyPin,
    Pin gateway,Pin l4,Action requireCommitted,Action requireMajority)
{
    private sealed record Receipt(int Schema,string Transaction,string PolicyPin,string State);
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
        if(r is null||r.Schema!=1||r.Transaction!=transaction||r.PolicyPin!=policyPin||r.State is not ("prepared" or "enabled" or "restored"))
            throw new InvalidDataException("Mismatched boot receipt.");
        return r;
    }
    private void Save(string state,bool create=false)
    {
        var r=new Receipt(1,transaction,policyPin,state);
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
    private void Restore()
    {
        // Reducing automatic startup is a local safety action.
        Exception? first=null;
        try{AdcNativeServiceControl.SetBoot(Engine.Gateway,gateway,false,Timeout);}
        catch(Exception e){first=e;}
        AdcNativeServiceControl.SetBoot(Engine.L4,l4,false,Timeout);
        var s=States();
        if(first is not null||s.Gateway.Enabled||s.L4.Enabled)
            throw new InvalidOperationException("Manual-start baseline not restored.",first);
        Save("restored");
    }
    internal int Run(bool recovery)
    {
        if(!FleetRolloutJournal.IsTransaction(transaction)||!FleetRolloutJournal.IsDigest(policyPin))
            throw new InvalidDataException("Pinned boot transaction required.");
        AdcHostApproval.PrivateDirectory(directory);
        var lockPath=Path.Combine(directory,"adc-host.lock");
        using(var verified=PrivateKeyFileSecurity.OpenPrivateFileRead(lockPath,"ADC host lock",requireSingleLink:true)){}
        using var gate=new FileStream(lockPath,FileMode.Open,FileAccess.ReadWrite,FileShare.None);
        requireCommitted();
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
        requireMajority();VerifyRunning(false);Save("prepared",create:true);
        try
        {
            requireMajority();AdcNativeServiceControl.SetBoot(Engine.L4,l4,true,Timeout);
            requireMajority();AdcNativeServiceControl.SetBoot(Engine.Gateway,gateway,true,Timeout);
            VerifyRunning(true);requireCommitted();requireMajority();Save("enabled");
            Console.WriteLine("ADC_AUTOMATIC_STARTUP_ENABLED");
            return 0;
        }
        catch
        {
            Restore();
            Console.Error.WriteLine("ADC_AUTOMATIC_STARTUP_ROLLED_BACK");
            return 78;
        }
    }
}
