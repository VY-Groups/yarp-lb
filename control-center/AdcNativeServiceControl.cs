using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using Microsoft.Win32;
using System.Text.Encodings.Web;
using System.Text.RegularExpressions;

/// <summary>Fixed native service names; pins must be provisioned locally from
/// independently reviewed installed definitions, never from a deployment
/// request. The caller owns the exclusive/fenced authority and ensures the
/// service definitions and executable directories cannot be changed by peers.
/// A running process is not proof of socket or application readiness.</summary>
internal sealed class AdcNativeServiceControl
{
    internal enum Engine { Gateway, L4 }
    internal sealed record Pin(string DefinitionSha256,string ExecutablePath);
    internal sealed record Status(string DefinitionSha256,string State,int Pid,string ConfiguredExecutablePath,string Principal,
        string? StartupMode=null,string? ManualDefinition=null,string? AutomaticDefinition=null,string? ManagedScope=null,string? DisabledDefinition=null);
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

    internal static string Name(Engine engine) => (Windows,engine) switch
    {
        (true,Engine.Gateway)=>"GatewayCoreYarp",
        (true,Engine.L4)=>"GatewayCoreL4",
        (false,Engine.Gateway)=>"gatewaycore-yarp.service",
        (false,Engine.L4)=>"gatewaycore-l4.service",
        _=>throw new InvalidDataException("Unknown engine.")
    };
    private static string Digest(string value)=>Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
    internal static string Run(string executable,IEnumerable<string> args,TimeSpan timeout,Action<string,int>? onFailure=null)
    {
        if(!Path.IsPathFullyQualified(executable)||!File.Exists(executable))
        {
            onFailure?.Invoke("executable-unavailable",0);
            throw new InvalidOperationException("Native service executable unavailable.");
        }
        var info=new ProcessStartInfo(executable){UseShellExecute=false,CreateNoWindow=true,
            RedirectStandardOutput=true,RedirectStandardError=true};
        // Resolve only Windows PowerShell 5.1 modules, never inherited PS7 modules.
        if(Windows&&string.Equals(executable,Ps(),StringComparison.OrdinalIgnoreCase))
            info.Environment["PSModulePath"]=string.Join(Path.PathSeparator,
                Path.Combine(Path.GetDirectoryName(Ps())!,"Modules"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"WindowsPowerShell","Modules"));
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
            onFailure?.Invoke("command-timeout",0);
            throw new InvalidOperationException("Native command deadline expired; service state is unconfirmed.");
        }
        if(process.ExitCode!=0 || stdout.Result.Length>262144 || stderr.Result.Length>262144)
        {
            onFailure?.Invoke(stdout.Result.Length>262144||stderr.Result.Length>262144?"output-limit":"process-exit",process.ExitCode);
            throw new InvalidOperationException("Native service command failed or exceeded output bound.");
        }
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
                "$account=[string]$s.StartName; "+
                "if($account -eq 'LocalSystem'){$account='NT AUTHORITY\\SYSTEM'}; "+
                "if($account.StartsWith('.\\')){$account=$env:COMPUTERNAME+$account.Substring(1)}; "+
                "$sid=([Security.Principal.NTAccount]::new($account)).Translate([Security.Principal.SecurityIdentifier]).Value; "+
                "$scope=@($r.Environment|Where-Object {$_ -cmatch '^GATEWAYCORE_ADC_LICENSE_SCOPE=[A-F0-9]{64}$'}); "+
                "$managed=@($r.Environment|Where-Object {$_ -cmatch '^GATEWAYCORE_ADC_MANAGED_RUNTIME=1$'}); "+
                "$bound=if($scope.Count -eq 1 -and $managed.Count -eq 1){$scope[0].Substring($scope[0].IndexOf('=')+1)}else{$null}; "+
                "$actual=$d|ConvertTo-Json -Compress -Depth 5; $d.start='Manual'; $manual=$d|ConvertTo-Json -Compress -Depth 5; "+
                "$d.start='Auto'; $automatic=$d|ConvertTo-Json -Compress -Depth 5; "+
                "$d.start='Disabled'; $disabled=$d|ConvertTo-Json -Compress -Depth 5; "+
                "[ordered]@{definition=$actual;manual=$manual;automatic=$automatic;disabled=$disabled;startup=$s.StartMode;scope=$bound;state=$s.State;pid=[int]$s.ProcessId;executable=$exe;principal=$sid}|ConvertTo-Json -Compress";
            using var json=JsonDocument.Parse(Run(Ps(),["-NoLogo","-NoProfile","-NonInteractive","-Command",script],timeout));
            var row=json.RootElement;
            var state=row.GetProperty("state").GetString()!;
            var windowsPid=row.GetProperty("pid").GetInt32();
            var principal=row.GetProperty("principal").GetString()!;
            // Query the actual primary process token with minimal native
            // access rights. Avoid a second WMI query/method dispatch in
            // every SCM observation; preserve the exact configured SID.
            if(state=="Running"&&(windowsPid<=0||WindowsProcessSid(windowsPid)!=principal))
                throw new InvalidOperationException("Service process principal mismatch.");
            return new(Digest(row.GetProperty("definition").GetString()!),state,
                windowsPid,row.GetProperty("executable").GetString()!,principal,
                row.GetProperty("startup").GetString(),Digest(row.GetProperty("manual").GetString()!),Digest(row.GetProperty("automatic").GetString()!),row.GetProperty("scope").GetString(),Digest(row.GetProperty("disabled").GetString()!));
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
        var uidText=Run("/usr/bin/id",["-u","--",Get("User")],timeout).Trim();
        if(!uint.TryParse(uidText,System.Globalization.NumberStyles.None,
            System.Globalization.CultureInfo.InvariantCulture,out uint uid))
            throw new InvalidDataException("Unresolved systemd service UID.");
        if(Get("ActiveState")=="active"&&Get("SubState")=="running")
        {
            if(pid<=0)throw new InvalidDataException("Missing running service PID.");
            var uidRows=File.ReadLines("/proc/"+pid.ToString(System.Globalization.CultureInfo.InvariantCulture)+"/status")
                .Where(line=>line.StartsWith("Uid:",StringComparison.Ordinal)).ToArray();
            if(uidRows.Length!=1)throw new InvalidDataException("Missing running service credentials.");
            var values=uidRows[0][4..].Split((char[]?)null,StringSplitOptions.RemoveEmptyEntries);
            if(values.Length!=4||values.Any(value=>!uint.TryParse(value,out uint actual)||actual!=uid))
                throw new InvalidOperationException("Running systemd service UID differs from configured identity.");
        }
        var env=Get("Environment").Split(' ',StringSplitOptions.RemoveEmptyEntries);
        var scopes=env.Where(x=>x.StartsWith("GATEWAYCORE_ADC_LICENSE_SCOPE=",StringComparison.Ordinal)).ToArray();
        var modes=env.Where(x=>x.StartsWith("GATEWAYCORE_ADC_MANAGED_RUNTIME=",StringComparison.Ordinal)).ToArray();
        var bound=scopes.Length==1&&modes.Length==1&&modes[0]=="GATEWAYCORE_ADC_MANAGED_RUNTIME=1"?
            scopes[0]["GATEWAYCORE_ADC_LICENSE_SCOPE=".Length..]:null;
        return new(Digest(definition),Get("ActiveState")+"/"+Get("SubState"),pid,configuredExecutable,
            uid.ToString(System.Globalization.CultureInfo.InvariantCulture),ManagedScope:bound);
    }

    [DllImport("kernel32.dll",SetLastError=true,ExactSpelling=true)]
    private static extern SafeProcessHandle OpenProcess(uint access,[MarshalAs(UnmanagedType.Bool)]bool inherit,int pid);
    [DllImport("advapi32.dll",SetLastError=true,ExactSpelling=true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(SafeProcessHandle process,uint access,out SafeAccessTokenHandle token);

    private static string WindowsProcessSid(int pid)
    {
        if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException();
        using var process=OpenProcess(0x1000,false,pid); // PROCESS_QUERY_LIMITED_INFORMATION
        if(process.IsInvalid)throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        if(!OpenProcessToken(process,0x0008,out var token)) // TOKEN_QUERY
        {
            var error=Marshal.GetLastWin32Error();token?.Dispose();
            throw new System.ComponentModel.Win32Exception(error);
        }
        using(token)
        using(var identity=new WindowsIdentity(token.DangerousGetHandle()))
            return identity.User?.Value??throw new InvalidDataException("Native service process SID unavailable.");
    }

    private static void RequireScope(Status observed,string scope)
    {
        if(!FleetRolloutJournal.IsDigest(scope)||observed.ManagedScope!=scope)
            throw new InvalidOperationException("Approved service definition must bind the exact controller licensed scope.");
    }
    internal static void RequireManagedScope(Engine engine,Pin approved,string scope,TimeSpan timeout)
    {
        var service=new AdcNativeServiceControl(engine,approved,()=>{},timeout);
        RequireScope(service.Read(),scope);
    }
    internal static (Pin Current,bool Enabled) BootState(Engine engine,Pin manual,TimeSpan timeout)
    {
        var native=Windows?TryInspectWindowsNative(engine):null;
        var s=native is not null&&native.ManualDefinition==manual.DefinitionSha256?native:Inspect(engine,timeout);
        var comparison=Windows?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal;
        if(!string.Equals(CanonicalExecutablePath(s.ConfiguredExecutablePath),CanonicalExecutablePath(manual.ExecutablePath),comparison))
            throw new InvalidOperationException("Boot configuration executable differs.");
        if(Windows)
        {
            if(s.ManualDefinition!=manual.DefinitionSha256||s.StartupMode is not ("Manual" or "Auto")||
               s.DefinitionSha256!=(s.StartupMode=="Auto"?s.AutomaticDefinition:s.ManualDefinition))
                throw new InvalidOperationException("Boot configuration differs beyond approved startup mode.");
            return(new(s.DefinitionSha256,manual.ExecutablePath),s.StartupMode=="Auto");
        }
        if(s.DefinitionSha256!=manual.DefinitionSha256)
            throw new InvalidOperationException("systemd definition differs from approval.");
        var mode=Run(Systemctl,["--no-ask-password","show",Name(engine),"--property=UnitFileState","--value"],timeout).Trim();
        if(mode is not ("enabled" or "disabled"))
            throw new InvalidOperationException("Unsupported initial boot policy.");
        return(manual,mode=="enabled");
    }
    internal static void SetBoot(Engine engine,Pin manual,bool enable,TimeSpan timeout)
    {
        var before=BootState(engine,manual,timeout);
        if(before.Enabled==enable)return;
        _=Windows?Run(Sc(),["config",Name(engine),"start=",enable?"auto":"demand"],timeout):
            Run(Systemctl,["--no-ask-password",enable?"enable":"disable",Name(engine)],timeout);
        var after=BootState(engine,manual,timeout);
        if(after.Enabled!=enable)throw new InvalidOperationException("Boot mode readback differs.");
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
        // Existing independently approved legacy digests remain authoritative.
        // Native inspection is usable only when it reproduces the exact pin;
        // unsupported definitions retain the original full inspection.
        var state=Windows?InspectWindowsPinned(engine,pin,timeout):Inspect(engine,timeout);
        if(state.DefinitionSha256!=pin.DefinitionSha256)
            throw new InvalidOperationException("Native service definition differs from locally approved pin.");
        var expected=CanonicalExecutablePath(pin.ExecutablePath);
        var configured=CanonicalExecutablePath(state.ConfiguredExecutablePath);
        if(!string.Equals(expected,configured,Windows?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal))
            throw new InvalidOperationException("Native service executable differs from locally approved pin.");
        return state;
    }

    // Production identity preflight is independent from the existing
    // same-principal disposable deployment fixture. Compare canonical OS
    // identifiers, never display names which may alias one account.
    internal static void RequireIndependentPrincipals(string gateway,string l4,string controller,bool windows)
    {
        if(string.IsNullOrWhiteSpace(gateway)||string.IsNullOrWhiteSpace(l4)||string.IsNullOrWhiteSpace(controller)||
            gateway==l4||gateway==controller||l4==controller||
            (windows?(gateway is "S-1-5-18" or "S-1-5-19" or "S-1-5-20"||
                      l4 is "S-1-5-18" or "S-1-5-19" or "S-1-5-20"):
                     gateway=="0"||l4=="0"))
            throw new InvalidDataException("Independent non-shared Gateway and L4 service principals required.");
    }

    internal static string CurrentPrincipal(TimeSpan timeout)
    {
        if(Windows)
        {
            using var identity=System.Security.Principal.WindowsIdentity.GetCurrent();
            return identity.User?.Value??throw new InvalidDataException("Controller SID unavailable.");
        }
        return Run("/usr/bin/id",["-u"],timeout).Trim();
    }

    internal static (string Gateway,string L4) VerifyIndependentConfigured(Pin gatewayPin,Pin l4Pin,TimeSpan timeout,string? managedScope=null)
    {
        var gateway=new AdcNativeServiceControl(Engine.Gateway,gatewayPin,()=>{},timeout);
        var l4=new AdcNativeServiceControl(Engine.L4,l4Pin,()=>{},timeout);
        var g=gateway.Read();var l=l4.Read();
        RequireIndependentPrincipals(g.Principal,l.Principal,CurrentPrincipal(timeout),Windows);
        // Bind the scope to the same independently validated definition and
        // principal snapshot, not two extra potentially divergent SCM reads.
        if(managedScope is not null){RequireScope(g,managedScope);RequireScope(l,managedScope);}
        return(g.Principal,l.Principal);
    }

    internal static void VerifyIndependentRunning(Pin gatewayPin,Pin l4Pin,TimeSpan timeout)
    {
        var gateway=new AdcNativeServiceControl(Engine.Gateway,gatewayPin,()=>{},timeout);
        var l4=new AdcNativeServiceControl(Engine.L4,l4Pin,()=>{},timeout);
        var g=gateway.RunningIdentity(gateway.Read(),out var firstG);
        var l=l4.RunningIdentity(l4.Read(),out var firstL);
        var gs=gateway.Read();var ls=l4.Read();
        if(!Running(gs)||!Running(ls)||gs.Pid!=g.Pid||ls.Pid!=l.Pid||
            gs.Principal!=firstG.Principal||ls.Principal!=firstL.Principal||
            Identify(gs.Pid)!=g||Identify(ls.Pid)!=l)
            throw new InvalidOperationException("Service principal observation changed.");
        RequireIndependentPrincipals(gs.Principal,ls.Principal,CurrentPrincipal(timeout),Windows);
    }

    private static bool Stopped(Status s)=>s.Pid==0 &&
        (Windows?s.State=="Stopped":s.State is "inactive/dead" or "failed/failed");
    private static bool Running(Status s)=>s.Pid>0 &&
        (Windows?s.State=="Running":s.State=="active/running");

    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true,ExactSpelling=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageNameW(SafeProcessHandle process,uint flags,StringBuilder path,ref uint size);
    [DllImport("kernel32.dll",SetLastError=true,ExactSpelling=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetProcessTimes(SafeProcessHandle process,out long creation,out long exit,out long kernel,out long user);
    private static ProcessIdentity IdentifyWindows(int pid)
    {
        if(pid<=0)throw new InvalidOperationException("Native service process identity unavailable.");
        // One limited-information handle binds image and creation time to
        // the same process. Avoid cross-account module enumeration/VM_READ.
        using var process=OpenProcess(0x1000,false,pid);
        if(process.IsInvalid)throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        var path=new StringBuilder(32768);
        uint size=(uint)path.Capacity;
        if(!QueryFullProcessImageNameW(process,0,path,ref size)||
           !GetProcessTimes(process,out long creation,out long exit,out _,out _))
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        var image=path.ToString();
        if(exit!=0||creation<=0||size==0||!Path.IsPathFullyQualified(image))
            throw new InvalidOperationException("Native service process identity unavailable.");
        return new(pid,DateTime.FromFileTimeUtc(creation).Ticks,Path.GetFullPath(image));
    }
    internal static ProcessIdentity Identify(int pid)
    {
        if(Windows)return IdentifyWindows(pid);
        using var process=Process.GetProcessById(pid);
        var path=process.MainModule?.FileName;
        if(string.IsNullOrEmpty(path)||!Path.IsPathFullyQualified(path)||process.HasExited)
            throw new InvalidOperationException("Native service process identity unavailable.");
        return new(pid,process.StartTime.ToUniversalTime().Ticks,Path.GetFullPath(path));
    }
    // Read-only stopped-baseline inspection before distributed acquisition.
    // No service mutation or unfenced lifecycle adapter is returned.
    internal static bool InspectStoppedBaseline(Pin gatewayPin,Pin l4Pin,TimeSpan timeout)
    {
        var gateway=new AdcNativeServiceControl(Engine.Gateway,gatewayPin,()=>{},timeout);
        var l4=new AdcNativeServiceControl(Engine.L4,l4Pin,()=>{},timeout);
        var g=gateway.Read();var l=l4.Read();
        RequireIndependentPrincipals(g.Principal,l.Principal,CurrentPrincipal(timeout),Windows);
        return Stopped(g)&&Stopped(l);
    }
    internal bool IsStopped()=>Stopped(Read());
    internal ProcessIdentity RunningIdentity()=>RunningIdentity(Read(),out _);
    private ProcessIdentity RunningIdentity(Status before,out Status after)
    {
        if(!Running(before))throw new InvalidOperationException("Native service is not running.");
        var identity=Identify(before.Pid);
        if(!string.Equals(identity.ExecutablePath,Path.GetFullPath(pin.ExecutablePath),
            Windows?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal))
            throw new InvalidOperationException("Running service executable differs from pin.");
        after=Read();
        if(!Running(after)||after.Pid!=identity.Pid||after.Principal!=before.Principal||Identify(after.Pid)!=identity)
            throw new InvalidOperationException("Native service identity changed during inspection.");
        return identity;
    }

    // Poll the SCM directly during a transition. Polling is observational
    // only: full definition/SID/image and fence checks still bracket every
    // native command and its terminal observation.
    private sealed class ScmHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public ScmHandle():base(true){}
        protected override bool ReleaseHandle()=>CloseServiceHandle(handle);
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct ScmStatus
    {
        public uint Type,State,ControlsAccepted,Win32ExitCode,ServiceExitCode,
            Checkpoint,WaitHint,Pid,Flags;
    }
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true,ExactSpelling=true)]
    private static extern ScmHandle OpenSCManagerW(string? machine,string? database,uint access);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true,ExactSpelling=true)]
    private static extern ScmHandle OpenServiceW(ScmHandle manager,string service,uint access);
    [DllImport("advapi32.dll",SetLastError=true,ExactSpelling=true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatusEx(ScmHandle service,int level,out ScmStatus status,uint size,out uint needed);
    [DllImport("advapi32.dll",SetLastError=true,ExactSpelling=true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr handle);

    [StructLayout(LayoutKind.Sequential)]
    private struct ScmConfig
    {
        public uint Type,Start,ErrorControl;
        public IntPtr BinaryPath,LoadOrderGroup;
        public uint Tag;
        public IntPtr Dependencies,Account,DisplayName;
    }
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true,ExactSpelling=true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceConfigW(ScmHandle service,IntPtr buffer,uint size,out uint needed);

    // Native query of the loaded SCM definition plus the same registry fields
    // included by the original PowerShell 5.1 pin contract. Only support the
    // unambiguous own-process service representation; all other encodings/
    // service types stay on the existing full inspection. No new pin format.
    // Decode only within the actual returned allocation; no unbounded
    // PtrToStringUni scans or dereferences of out-of-range SCM pointers.
    internal static bool TryReadScmString(byte[] bytes,int offset,out string value,out int next)
    {
        value="";next=offset;
        if(offset<0||(offset&1)!=0||offset>bytes.Length-2)return false;
        for(int i=offset;i<=bytes.Length-2;i+=2)
        {
            if(bytes[i]!=0||bytes[i+1]!=0)continue;
            value=Encoding.Unicode.GetString(bytes,offset,i-offset);
            next=i+2;
            return true;
        }
        return false;
    }
    internal static Status? TryInspectWindowsNative(Engine engine)
    {
        if(!OperatingSystem.IsWindows())return null;
        using var manager=OpenSCManagerW(null,null,1);
        if(manager.IsInvalid)throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        using var service=OpenServiceW(manager,Name(engine),5); // QUERY_CONFIG | QUERY_STATUS
        if(service.IsInvalid)throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        ScmStatus Snapshot()
        {
            if(!QueryServiceStatusEx(service,0,out var value,(uint)Marshal.SizeOf<ScmStatus>(),out _))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            return value;
        }
        var first=Snapshot();
        if(QueryServiceConfigW(service,IntPtr.Zero,0,out uint needed)||
            Marshal.GetLastWin32Error()!=122||needed==0||needed>65536)
            throw new InvalidOperationException("Native service configuration size unavailable.");
        var buffer=Marshal.AllocHGlobal(checked((int)needed));
        try
        {
            if(!QueryServiceConfigW(service,buffer,needed,out _))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            if(needed<(uint)Marshal.SizeOf<ScmConfig>())return null;
            var cfg=Marshal.PtrToStructure<ScmConfig>(buffer);
            var bytes=new byte[checked((int)needed)];
            Marshal.Copy(buffer,bytes,0,bytes.Length);
            int Offset(IntPtr pointer)
            {
                long delta=pointer.ToInt64()-buffer.ToInt64();
                return delta>=Marshal.SizeOf<ScmConfig>()&&delta<bytes.Length?(int)delta:-1;
            }
            if(cfg.Type!=16||first.Type!=16)return null; // SERVICE_WIN32_OWN_PROCESS
            var startup=cfg.Start switch {2=>"Auto",3=>"Manual",4=>"Disabled",_=>null};
            var state=first.State switch {1=>"Stopped",2=>"Start Pending",3=>"Stop Pending",4=>"Running",
                5=>"Continue Pending",6=>"Pause Pending",7=>"Paused",_=>null};
            if(!TryReadScmString(bytes,Offset(cfg.BinaryPath),out var path,out _)||
                !TryReadScmString(bytes,Offset(cfg.Account),out var account,out _))return null;
            if(startup is null||state is null||string.IsNullOrWhiteSpace(path)||string.IsNullOrWhiteSpace(account))return null;
            using var registry=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\"+Name(engine),false)
                ??throw new InvalidOperationException("Native service registry definition unavailable.");
            // PowerShell @($null) is a single null array element.
            string?[]? Values(string key)=>registry.GetValue(key,null,RegistryValueOptions.DoNotExpandEnvironmentNames) switch
            {
                null=>new string?[]{null},
                string[] values=>values,
                string value=>new string?[]{value},
                _=>null
            };
            var environment=Values("Environment");var dependencies=Values("DependOnService");
            if(environment is null||dependencies is null)return null;
            bool Simple(string? value)=>value is null||value.All(c=>c>=0x20&&c<=0x7e);
            if(!Simple(path)||!Simple(account)||!environment.All(Simple)||!dependencies.All(Simple))return null;
            // Restrict fast path to SCM and registry agreeing on the exact
            // dependency sequence. Group dependencies are not supported here.
            var scmDependencies=new List<string>();
            if(cfg.Dependencies!=IntPtr.Zero)
            {
                int offset=Offset(cfg.Dependencies);
                while(true)
                {
                    if(!TryReadScmString(bytes,offset,out var item,out var next))return null;
                    if(item.Length==0)break;
                    scmDependencies.Add(item);
                    offset=next;
                }
            }
            if(!scmDependencies.SequenceEqual(dependencies.Where(x=>x is not null).Select(x=>x!)))return null;
            var expanded=Environment.ExpandEnvironmentVariables(path);
            var match=Regex.Match(expanded,"^\\s*\"([^\"]+)\"");
            if(!match.Success)match=Regex.Match(expanded,"^\\s*(.+?\\.exe)(?:\\s|$)",RegexOptions.IgnoreCase);
            if(!match.Success)return null;
            var executable=match.Groups[1].Value;
            var normalized=account.Equals("LocalSystem",StringComparison.OrdinalIgnoreCase)?@"NT AUTHORITY\SYSTEM":account;
            if(normalized.StartsWith(@".\",StringComparison.Ordinal))
                normalized=Environment.MachineName+normalized[1..];
            var principal=((SecurityIdentifier)new NTAccount(normalized).Translate(typeof(SecurityIdentifier))).Value;
            var scopes=environment.Where(x=>x is not null&&Regex.IsMatch(x,@"\AGATEWAYCORE_ADC_LICENSE_SCOPE=[A-F0-9]{64}\z")).ToArray();
            var managed=environment.Count(x=>x=="GATEWAYCORE_ADC_MANAGED_RUNTIME=1");
            var scope=scopes.Length==1&&managed==1?scopes[0]!["GATEWAYCORE_ADC_LICENSE_SCOPE=".Length..]:null;
            var options=new JsonSerializerOptions{Encoder=JavaScriptEncoder.UnsafeRelaxedJsonEscaping};
            string Definition(string mode)=>Digest(JsonSerializer.Serialize(new
            {path,account,type="Own Process",start=mode,environment,dependencies},options));
            var second=Snapshot();
            if(first.State!=second.State||first.Pid!=second.Pid||first.Type!=second.Type)return null;
            if(second.Pid>int.MaxValue)return null;
            int pid=(int)second.Pid;
            if(state=="Running"&&(pid<=0||WindowsProcessSid(pid)!=principal))
                throw new InvalidOperationException("Service process principal mismatch.");
            return new(Definition(startup),state,pid,executable,principal,startup,
                Definition("Manual"),Definition("Auto"),scope,Definition("Disabled"));
        }
        finally{Marshal.FreeHGlobal(buffer);}
    }

    private static Status InspectWindowsPinned(Engine engine,Pin approved,TimeSpan timeout)
    {
        var native=TryInspectWindowsNative(engine);
        if(native is not null&&native.DefinitionSha256==approved.DefinitionSha256)
            return native;
        return Inspect(engine,timeout);
    }

    private Status WaitWindowsTransition(bool start,bool settlingStart,Stopwatch watch)
    {
        using var manager=OpenSCManagerW(null,null,1); // SC_MANAGER_CONNECT
        if(manager.IsInvalid)throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        using var service=OpenServiceW(manager,Name(engine),4); // SERVICE_QUERY_STATUS
        if(service.IsInvalid)throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        while(watch.Elapsed<timeout)
        {
            if(!QueryServiceStatusEx(service,0,out var native,(uint)Marshal.SizeOf<ScmStatus>(),out _))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            bool stopped=native.State==1&&native.Pid==0;
            bool running=native.State==4&&native.Pid>0;
            if((start&&running)||(!start&&stopped)||(settlingStart&&(stopped||running)))
            {
                var verified=Read();
                if((stopped&&Stopped(verified))||(running&&Running(verified)&&verified.Pid==native.Pid))
                    return verified;
                throw new InvalidOperationException("Native transition changed during full pin verification.");
            }
            if(start&&stopped)throw new InvalidOperationException("Native service failed startup.");
            if(native.State is not (2 or 3) && !(running&&!start))
                throw new InvalidOperationException("Unexpected native service transition.");
            Thread.Sleep(150);
        }
        throw new InvalidOperationException("Native service transition not confirmed before deadline.");
    }
    private void ChangeWindows(bool start,Status initial)
    {
        if(start&&Running(initial)){_ = RunningIdentity(initial,out _);return;}
        if(start&&!Stopped(initial))throw new InvalidOperationException("Service is not confirmed stopped.");
        if(!start)
        {
            if(Stopped(initial))return;
            if(initial.State=="Stop Pending")
            {
                _=WaitWindowsTransition(false,false,Stopwatch.StartNew());
                return;
            }
            if(initial.State=="Start Pending")
                initial=WaitWindowsTransition(false,true,Stopwatch.StartNew());
            if(Stopped(initial))return;
            if(!Running(initial))throw new InvalidOperationException("Native service state is not safely stoppable.");
            _=RunningIdentity(initial,out _);
        }
        requireAuthority();
        var watch=Stopwatch.StartNew();
        _=Run(Sc(),[start?"start":"stop",Name(engine)],timeout);
        var terminal=WaitWindowsTransition(start,false,watch);
        if(start)_=RunningIdentity(terminal,out _);
        else if(!Stopped(terminal))throw new InvalidOperationException("Native service is not stopped.");
    }

    private void Change(bool start)
    {
        var initial=Read();
        if(Windows){ChangeWindows(start,initial);return;}
        if(start&&Running(initial)){_ = RunningIdentity(initial,out _);return;}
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
                if(Running(initial)){_ = RunningIdentity(initial,out _);break;}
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
            if(start&&Running(state)){_ = RunningIdentity(state,out _);return;}
            if(!start&&Stopped(state))return;
            if(start&&Stopped(state))throw new InvalidOperationException("Native service failed startup.");
            Thread.Sleep(150);
        }
        throw new InvalidOperationException("Native service transition not confirmed.");
    }
    internal void Start()=>Change(true);
    internal void Stop()=>Change(false);
}
