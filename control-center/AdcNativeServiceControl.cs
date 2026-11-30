using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

/// <summary>Fixed native service names; pins must be provisioned locally from
/// independently reviewed installed definitions, never from a deployment
/// request. The caller owns the exclusive/fenced authority and ensures the
/// service definitions and executable directories cannot be changed by peers.
/// A running process is not proof of socket or application readiness.</summary>
internal sealed class AdcNativeServiceControl
{
    internal enum Engine { Gateway, L4 }
    internal sealed record Pin(string DefinitionSha256,string ExecutablePath);
    internal sealed record Status(string DefinitionSha256,string State,int Pid,string ConfiguredExecutablePath);
    internal sealed record ProcessIdentity(int Pid,long StartUtcTicks,string ExecutablePath);
    private readonly Engine engine;
    private readonly Pin pin;
    private readonly Action requireAuthority;
    private readonly TimeSpan timeout;
    private static bool Windows=>OperatingSystem.IsWindows();

    internal AdcNativeServiceControl(Engine engine,Pin pin,Action requireAuthority,TimeSpan timeout)
    {
        if(!Enum.IsDefined(engine) || !FleetRolloutJournal.IsDigest(pin.DefinitionSha256) ||
            !Path.IsPathFullyQualified(pin.ExecutablePath) || timeout<=TimeSpan.Zero || timeout>TimeSpan.FromSeconds(60))
            throw new InvalidDataException("Invalid locally provisioned service pin.");
        if(!Windows && !OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        this.engine=engine;this.pin=pin;this.requireAuthority=requireAuthority;this.timeout=timeout;
    }

    private static string Name(Engine engine) => (Windows,engine) switch
    {
        (true,Engine.Gateway)=>"GatewayCoreYarp",
        (true,Engine.L4)=>"GatewayCoreL4",
        (false,Engine.Gateway)=>"gatewaycore-yarp.service",
        (false,Engine.L4)=>"gatewaycore-l4.service",
        _=>throw new InvalidDataException("Unknown engine.")
    };
    private static string Digest(string value)=>Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
    internal static string Run(string executable,IEnumerable<string> args,TimeSpan timeout)
    {
        if(!Path.IsPathFullyQualified(executable)||!File.Exists(executable))
            throw new InvalidOperationException("Native service executable unavailable.");
        var info=new ProcessStartInfo(executable){UseShellExecute=false,CreateNoWindow=true,
            RedirectStandardOutput=true,RedirectStandardError=true};
        foreach(var arg in args)info.ArgumentList.Add(arg);
        using var process=Process.Start(info)??throw new InvalidOperationException("Service command failed to launch.");
        var stdout=process.StandardOutput.ReadToEndAsync();
        var stderr=process.StandardError.ReadToEndAsync();
        using var deadline=new CancellationTokenSource(timeout);
        try
        {
            process.WaitForExitAsync(deadline.Token).GetAwaiter().GetResult();
            Task.WhenAll(stdout,stderr).WaitAsync(deadline.Token).GetAwaiter().GetResult();
        }
        catch(OperationCanceledException)
        {
            try{if(!process.HasExited)process.Kill(entireProcessTree:true);}
            catch(Exception e) when(e is InvalidOperationException or System.ComponentModel.Win32Exception){}
            throw new InvalidOperationException("Native command deadline expired; service state is unconfirmed.");
        }
        if(process.ExitCode!=0 || stdout.Result.Length>262144 || stderr.Result.Length>262144)
            throw new InvalidOperationException("Native service command failed or exceeded output bound.");
        return stdout.Result;
    }
    internal static string Ps()=>Path.Combine(Environment.SystemDirectory,"WindowsPowerShell","v1.0","powershell.exe");
    private static string Sc()=>Path.Combine(Environment.SystemDirectory,"sc.exe");
    private const string Systemctl="/usr/bin/systemctl";

    // Read native service configuration, not process names or caller
    // supplied command strings. Status is not included in the definition hash.
    internal static Status Inspect(Engine engine,TimeSpan timeout)
    {
        var name=Name(engine);
        if(Windows)
        {
            // The only interpolated value is the fixed service name above.
            var script="$ErrorActionPreference='Stop'; "+
                "$s=Get-CimInstance Win32_Service -Filter \"Name='"+name+"'\"; "+
                "if($null -eq $s){throw 'Missing service'}; "+
                "$r=Get-ItemProperty -LiteralPath 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\"+name+"'; "+
                "$raw=[Environment]::ExpandEnvironmentVariables([string]$s.PathName); "+
                "if($raw -match '^\\s*\"([^\"]+)\"'){$exe=$Matches[1]} "+
                "elseif($raw -match '^\\s*(.+?\\.exe)(?:\\s|$)'){$exe=$Matches[1]} "+
                "else{throw 'Unsupported service executable path'}; "+
                "$d=[ordered]@{path=$s.PathName;account=$s.StartName;type=$s.ServiceType;"+
                "start=$s.StartMode;environment=@($r.Environment);dependencies=@($r.DependOnService)}; "+
                "[ordered]@{definition=($d|ConvertTo-Json -Compress -Depth 5);state=$s.State;pid=[int]$s.ProcessId;executable=$exe}|ConvertTo-Json -Compress";
            using var json=JsonDocument.Parse(Run(Ps(),["-NoLogo","-NoProfile","-NonInteractive","-Command",script],timeout));
            var row=json.RootElement;
            return new(Digest(row.GetProperty("definition").GetString()!),row.GetProperty("state").GetString()!,
                row.GetProperty("pid").GetInt32(),row.GetProperty("executable").GetString()!);
        }
        if(!OperatingSystem.IsLinux())throw new PlatformNotSupportedException();
        var output=Run(Systemctl,["--no-ask-password","show",name,"--no-pager","--all",
            "--property=LoadState,ActiveState,SubState,MainPID,NeedDaemonReload,FragmentPath,DropInPaths,User,Group,ExecStart,Environment,EnvironmentFiles,Type,Restart"],timeout);
        var properties=new Dictionary<string,string>(StringComparer.Ordinal);
        foreach(var line in output.Split('\n',StringSplitOptions.RemoveEmptyEntries))
        {
            var at=line.IndexOf('=');
            if(at<=0||!properties.TryAdd(line[..at],line[(at+1)..].TrimEnd('\r')))
                throw new InvalidDataException("Invalid systemd property response.");
        }
        string Get(string key)=>properties.TryGetValue(key,out var value)?value:
            throw new InvalidDataException("Missing native service property: "+key);
        if(Get("LoadState")!="loaded"||Get("NeedDaemonReload")!="no"||
            string.IsNullOrWhiteSpace(Get("FragmentPath"))||string.IsNullOrWhiteSpace(Get("User")))
            throw new InvalidOperationException("Unloaded, stale or unowned systemd definition.");
        var exec=Get("ExecStart");
        // systemd appends changing execution timestamps and PID data. Pin
        // the loaded executable/argv and ignore only its volatile suffix.
        var split=exec.IndexOf(" ; ignore_errors=",StringComparison.Ordinal);
        if(!exec.StartsWith("{ path=",StringComparison.Ordinal)||split<0)
            throw new InvalidDataException("Unsupported systemd ExecStart representation.");
        var cat=Run(Systemctl,["--no-ask-password","cat",name,"--no-pager"],timeout);
        // systemd versions may omit the unset EnvironmentFiles property
        // even with --all. External environment files are not supported by
        // this pin contract: their contents would not be pinned by unit cat.
        // Reject directives (including resets) in all fragments/drop-ins.
        // A missing property is accepted only for this explicit unsupported
        // feature, never for the remaining required native properties.
        if ((properties.TryGetValue("EnvironmentFiles",out var files) && !string.IsNullOrWhiteSpace(files)) ||
            System.Text.RegularExpressions.Regex.IsMatch(cat,@"(?m)^\s*EnvironmentFile\s*="))
            throw new InvalidDataException("External systemd EnvironmentFile is unsupported by deployment pinning.");
        var pathEnd=exec.IndexOf(" ; argv[]=",StringComparison.Ordinal);
        if(pathEnd<0||pathEnd>=split)throw new InvalidDataException("Missing systemd executable path.");
        var configuredExecutable=exec["{ path=".Length..pathEnd].Trim();
        configuredExecutable=System.Text.RegularExpressions.Regex.Replace(configuredExecutable,
            @"\\x([0-9A-Fa-f]{2})",m=>((char)Convert.ToInt32(m.Groups[1].Value,16)).ToString());
        var definition=JsonSerializer.Serialize(new[]{
            Get("FragmentPath"),Get("DropInPaths"),Get("User"),Get("Group"),exec[..split],
            Get("Environment"),"external-environment-files-forbidden",Get("Type"),Get("Restart"),cat});
        if(!int.TryParse(Get("MainPID"),System.Globalization.NumberStyles.None,
            System.Globalization.CultureInfo.InvariantCulture,out int pid)||pid<0)
            throw new InvalidDataException("Invalid systemd PID.");
        return new(Digest(definition),Get("ActiveState")+"/"+Get("SubState"),pid,configuredExecutable);
    }

    private static string CanonicalExecutablePath(string path)
    {
        var full=Path.GetFullPath(path);
        try{return Path.GetFullPath(new FileInfo(full).ResolveLinkTarget(true)?.FullName??full);}
        catch(IOException){return full;}
    }
    private Status Read()
    {
        requireAuthority();
        var state=Inspect(engine,timeout);
        if(state.DefinitionSha256!=pin.DefinitionSha256)
            throw new InvalidOperationException("Native service definition differs from locally approved pin.");
        var expected=CanonicalExecutablePath(pin.ExecutablePath);
        var configured=CanonicalExecutablePath(state.ConfiguredExecutablePath);
        if(!string.Equals(expected,configured,Windows?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal))
            throw new InvalidOperationException("Native service executable differs from locally approved pin.");
        return state;
    }

    private static bool Stopped(Status s)=>s.Pid==0 &&
        (Windows?s.State=="Stopped":s.State is "inactive/dead" or "failed/failed");
    private static bool Running(Status s)=>s.Pid>0 &&
        (Windows?s.State=="Running":s.State=="active/running");

    internal static ProcessIdentity Identify(int pid)
    {
        using var process=Process.GetProcessById(pid);
        var path=process.MainModule?.FileName;
        if(string.IsNullOrEmpty(path)||!Path.IsPathFullyQualified(path)||process.HasExited)
            throw new InvalidOperationException("Native service process identity unavailable.");
        return new(pid,process.StartTime.ToUniversalTime().Ticks,Path.GetFullPath(path));
    }
    internal bool IsStopped()=>Stopped(Read());
    internal ProcessIdentity RunningIdentity()
    {
        var before=Read();
        if(!Running(before))throw new InvalidOperationException("Native service is not running.");
        var identity=Identify(before.Pid);
        if(!string.Equals(identity.ExecutablePath,Path.GetFullPath(pin.ExecutablePath),
            Windows?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal))
            throw new InvalidOperationException("Running service executable differs from pin.");
        var after=Read();
        if(!Running(after)||after.Pid!=identity.Pid||Identify(after.Pid)!=identity)
            throw new InvalidOperationException("Native service identity changed during inspection.");
        return identity;
    }

    private void Change(bool start)
    {
        var initial=Read();
        if(start&&Running(initial)){_ = RunningIdentity();return;}
        if(start&&!Stopped(initial))throw new InvalidOperationException("Service is not confirmed stopped.");
        if(!start)
        {
            // A failed candidate can be queued for an automatic systemd
            // restart, or still be completing an SCM/systemd transition.
            // Never rewrite its files until the manager confirms stopped.
            // No PID kill: only stop the exact pinned, fixed native service.
            var settle=Stopwatch.StartNew();
            while(true)
            {
                if(Stopped(initial))return;
                if(Running(initial)){_ = RunningIdentity();break;}
                if(!Windows&&initial.Pid==0&&initial.State=="activating/auto-restart")
                {
                    // No current process to identify. A manager-level stop
                    // cancels its pending restart job under the same pin.
                    var confirmed=Read();
                    if(confirmed==initial)break;
                    initial=confirmed;
                    if(settle.Elapsed>=timeout)
                        throw new InvalidOperationException("Native service restart state did not settle.");
                    continue;
                }
                if(!(Windows?initial.State is "Start Pending" or "Stop Pending":
                    initial.State.StartsWith("activating/",StringComparison.Ordinal)||
                    initial.State.StartsWith("deactivating/",StringComparison.Ordinal)))
                    throw new InvalidOperationException("Native service state is not safely stoppable.");
                if(settle.Elapsed>=timeout)
                    throw new InvalidOperationException("Native service transition not confirmed before stop.");
                Thread.Sleep(150);
                initial=Read();
            }
        }
        requireAuthority();
        var name=Name(engine);
        _=Windows?Run(Sc(),[start?"start":"stop",name],timeout):
            Run(Systemctl,["--no-ask-password",start?"start":"stop",name],timeout);
        var watch=Stopwatch.StartNew();
        while(watch.Elapsed<timeout)
        {
            var state=Read();
            if(start&&Running(state)){_ = RunningIdentity();return;}
            if(!start&&Stopped(state))return;
            if(start&&Stopped(state))throw new InvalidOperationException("Native service failed startup.");
            Thread.Sleep(150);
        }
        throw new InvalidOperationException("Native service transition not confirmed.");
    }
    internal void Start()=>Change(true);
    internal void Stop()=>Change(false);
}
