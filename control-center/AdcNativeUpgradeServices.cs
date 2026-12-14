using Engine=AdcNativeServiceControl.Engine;
using Pin=AdcNativeServiceControl.Pin;

// Fixed native service maintenance. Linux currently requires vendor units
// which can be persistently masked without moving customer unit definitions.
internal sealed class AdcNativeUpgradeServices(Pin gateway,Pin l4,bool gatewayBoot,bool l4Boot,
    string scope,Action require)
{
    private static readonly TimeSpan Timeout=TimeSpan.FromSeconds(30);
    private static bool Windows=>OperatingSystem.IsWindows();
    private Pin Approved(Engine e)=>e==Engine.Gateway?gateway:l4;
    private bool Boot(Engine e)=>e==Engine.Gateway?gatewayBoot:l4Boot;
    private static string Name(Engine e)=>AdcNativeServiceControl.Name(e);
    private static string Systemctl(params string[] args)=>AdcNativeServiceControl.Run("/usr/bin/systemctl",args,Timeout);
    private static string Sc(params string[] args)=>AdcNativeServiceControl.Run(Path.Combine(Environment.SystemDirectory,"sc.exe"),args,Timeout);
    private bool LinuxMasked(Engine e)
    {
        var p=Path.Combine("/etc/systemd/system",Name(e));
        var link=new FileInfo(p).LinkTarget;
        if(link is not null&&link!="/dev/null")throw new InvalidOperationException("Unexpected native unit link.");
        return link=="/dev/null";
    }
    private static bool SamePath(string a,string b)=>string.Equals(Path.GetFullPath(a),Path.GetFullPath(b),
        Windows?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal);
    private Pin Loaded(Engine e,bool allowDisabled)
    {
        require();
        var p=Approved(e);
        var native=Windows?AdcNativeServiceControl.TryInspectWindowsNative(e):null;
        // Only use the faster inspection when it reproduces the exact
        // approved startup-mode projection. All original checks follow.
        var s=native is not null&&(Boot(e)?native.AutomaticDefinition:native.ManualDefinition)==p.DefinitionSha256
            ?native:AdcNativeServiceControl.Inspect(e,Timeout);
        if(!SamePath(s.ConfiguredExecutablePath,p.ExecutablePath)||s.ManagedScope!=scope)
            throw new InvalidOperationException("Upgrade service executable or licensed scope differs.");
        if(Windows)
        {
            if(p.DefinitionSha256!=(Boot(e)?s.AutomaticDefinition:s.ManualDefinition)||
               s.StartupMode is not ("Manual" or "Auto" or "Disabled")||
               s.DefinitionSha256!=(s.StartupMode=="Auto"?s.AutomaticDefinition:s.StartupMode=="Manual"?s.ManualDefinition:s.DisabledDefinition)||
               (!allowDisabled&&s.DefinitionSha256!=p.DefinitionSha256))
                throw new InvalidOperationException("Unapproved SCM definition or startup mode.");
            // Only the approved mode and its disabled projection are accepted.
            if(s.StartupMode!="Disabled"&&s.DefinitionSha256!=p.DefinitionSha256)
                throw new InvalidOperationException("Unapproved SCM startup mode.");
        }
        else
        {
            if(s.DefinitionSha256!=p.DefinitionSha256)throw new InvalidOperationException("Unapproved systemd definition.");
            var fragment=Systemctl("show",Name(e),"--property=FragmentPath","--value").Trim();
            if(fragment!="/usr/lib/systemd/system/"+Name(e)&&fragment!="/lib/systemd/system/"+Name(e))
                throw new InvalidOperationException("Upgrade requires a persistently maskable vendor unit.");
            var mode=Systemctl("show",Name(e),"--property=UnitFileState","--value").Trim();
            if(mode is not ("enabled" or "disabled")||(!allowDisabled&&(mode=="enabled")!=Boot(e)))
                throw new InvalidOperationException("Unapproved systemd startup mode.");
        }
        require();return new(s.DefinitionSha256,p.ExecutablePath);
    }
    internal (AdcNativeServiceControl.ProcessIdentity Gateway,AdcNativeServiceControl.ProcessIdentity L4) VerifyBaseline()
    {
        var g=Loaded(Engine.Gateway,false);var l=Loaded(Engine.L4,false);
        AdcNativeServiceControl.VerifyIndependentRunning(g,l,Timeout);
        var identities=(new AdcNativeServiceControl(Engine.Gateway,g,require,Timeout).RunningIdentity(),
            new AdcNativeServiceControl(Engine.L4,l,require,Timeout).RunningIdentity());
        require();return identities;
    }
    private void Offline(Engine e)
    {
        require();
        if(Windows)
        {
            _=Loaded(e,true);
            var s=AdcNativeServiceControl.Inspect(e,Timeout);
            if(s.StartupMode!="Disabled"||s.State!="Stopped"||s.Pid!=0)
                throw new InvalidOperationException("SCM service is not disabled and stopped.");
        }
        else
        {
            if(!LinuxMasked(e))throw new InvalidOperationException("Persistent native mask absent.");
            var rows=Systemctl("show",Name(e),"--property=LoadState,UnitFileState,ActiveState,SubState,MainPID,ControlPID")
                .Split('\n',StringSplitOptions.RemoveEmptyEntries).Select(x=>x.Split('=',2))
                .ToDictionary(x=>x[0],x=>x.Length==2?x[1]:"",StringComparer.Ordinal);
            if(rows.GetValueOrDefault("LoadState")!="masked"||rows.GetValueOrDefault("UnitFileState")!="masked"||
               rows.GetValueOrDefault("ActiveState")!="inactive"||rows.GetValueOrDefault("SubState")!="dead"||
               rows.GetValueOrDefault("MainPID")!="0"||rows.GetValueOrDefault("ControlPID")!="0")
                throw new InvalidOperationException("Systemd service is not persistently masked and stopped.");
        }
        require();
    }
    private void Inhibit(Engine e)
    {
        require();
        if(!Windows&&LinuxMasked(e)){Offline(e);return;}
        var current=Loaded(e,true);
        var native=new AdcNativeServiceControl(e,current,require,Timeout);
        native.Stop();require();
        if(Windows)
        {
            if(AdcNativeServiceControl.Inspect(e,Timeout).StartupMode!="Disabled")
            {require();_=Sc("config",Name(e),"start=","disabled");}
        }
        else
        {
            require();_=Systemctl("disable",Name(e));
            require();_=Systemctl("mask",Name(e));
            require();_=Systemctl("daemon-reload");
        }
        Offline(e);
    }
    internal void StopAndInhibitBoth()
    {
        Inhibit(Engine.Gateway);Inhibit(Engine.L4);VerifyStoppedAndInhibited();
    }
    internal void VerifyStoppedAndInhibited(){Offline(Engine.Gateway);Offline(Engine.L4);}
    private void Restore(Engine e)
    {
        Offline(e);
        require();
        if(Windows)_=Sc("config",Name(e),"start=",Boot(e)?"auto":"demand");
        else
        {
            _=Systemctl("unmask",Name(e));require();_=Systemctl("daemon-reload");
            _=Loaded(e,true);
            require();_=Systemctl(Boot(e)?"enable":"disable",Name(e));
        }
        _=Loaded(e,false);
    }
    internal void RestoreApprovedStartupAndStart()
    {
        VerifyStoppedAndInhibited();
        Restore(Engine.L4);Restore(Engine.Gateway);
        new AdcNativeServiceControl(Engine.L4,Loaded(Engine.L4,false),require,Timeout).Start();
        require();
        new AdcNativeServiceControl(Engine.Gateway,Loaded(Engine.Gateway,false),require,Timeout).Start();
        VerifyBaseline();
    }
}
