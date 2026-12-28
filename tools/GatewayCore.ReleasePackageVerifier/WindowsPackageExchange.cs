using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;

// Offline, recoverable Windows binary exchange. SCM services must remain
// disabled and stopped. No customer state is copied, migrated or deleted.
[SupportedOSPlatform("windows")]
internal static class WindowsPackageExchange
{
    private static string Parent => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"GatewayCore");
    private static string Root => Path.Combine(Parent,"ADC");
    private static bool Commit(string value)=>value.Length==40&&value.All(c=>c is >= 'a' and <= 'f' or >= '0' and <= '9');
    private static string Slot(string commit)=>Commit(commit)?Path.Combine(Parent,".adc-exchange-"+commit):
        throw new InvalidDataException("Invalid exchange slot.");
    private static string Holding(string commit)=>Path.Combine(Parent,".adc-exchange-holding-"+commit);
    private static bool Exists(string path)
    {
        if(new DirectoryInfo(path).LinkTarget is not null)throw new InvalidDataException("Linked exchange path.");
        if(File.Exists(path))throw new InvalidDataException("Unexpected exchange file.");
        return Directory.Exists(path);
    }
    private static void Locked(Action operation,bool offline=true)
    {
        using var identity=WindowsIdentity.GetCurrent();
        if(!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            throw new UnauthorizedAccessException("Elevated maintenance required.");
        using var mutex=new Mutex(false,@"Global\GatewayCoreADC-FreshCommissioning");
        var held=false;
        try
        {
            try{held=mutex.WaitOne(0);}catch(AbandonedMutexException){held=true;}
            if(!held)throw new IOException("Installer lock held.");
            PackageStage.RequirePrivateDirectory(Parent,true,installedWindows:true);
            if(offline)RequireOffline();
            operation();
            if(offline)RequireOffline();
        }
        finally{if(held)mutex.ReleaseMutex();}
    }
    private static void RequireOffline()
    {
        var manager=OpenSCManager(null,null,1);
        if(manager==IntPtr.Zero)throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            foreach(var name in new[]{"GatewayCoreYarp","GatewayCoreL4"})
            {
                // Query the live SCM configuration, not a registry value
                // that may have changed without updating the running SCM.
                var service=OpenService(manager,name,1|4);
                if(service==IntPtr.Zero)throw new Win32Exception(Marshal.GetLastWin32Error());
                try
                {
                    if(QueryServiceConfig(service,IntPtr.Zero,0,out var needed)||Marshal.GetLastWin32Error()!=122||
                        needed<Marshal.SizeOf<ServiceConfig>()||needed>8192)
                        throw new InvalidDataException("Native SCM configuration unavailable.");
                    var buffer=Marshal.AllocHGlobal(needed);
                    try
                    {
                        if(!QueryServiceConfig(service,buffer,needed,out _))
                            throw new Win32Exception(Marshal.GetLastWin32Error());
                        var config=Marshal.PtrToStructure<ServiceConfig>(buffer);
                        if(config.StartType!=4)
                            throw new InvalidDataException("Both native services must be disabled in SCM.");
                    }
                    finally{Marshal.FreeHGlobal(buffer);}
                    if(!QueryServiceStatusEx(service,0,out var status,Marshal.SizeOf<ServiceStatus>(),out _))
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                    if(status.CurrentState!=1||status.ProcessId!=0)
                        throw new InvalidDataException("Both native services must be stopped.");
                }
                finally{CloseServiceHandle(service);}
            }
        }
        finally{CloseServiceHandle(manager);}
    }
    internal static void Prepare(string source,string target,Action<string> verify)
    {
        var slot=Slot(target);
        Locked(()=>{
            PackageStage.VerifyInstalledWindowsTree(Root);
            if(Exists(Holding(target)))throw new InvalidDataException("Interrupted exchange requires recovery.");
            PackageStage.InstallWindows(source,verify,slot);
        },offline:false);
    }
    internal static void Exchange(string root,string target,string expected,string slotCommit,Action<string,string> verify)
    {
        if(!string.Equals(root,Root,StringComparison.OrdinalIgnoreCase)||!Commit(target)||!Commit(expected)||
            target==expected||(slotCommit!=target&&slotCommit!=expected))
            throw new InvalidDataException("Invalid fixed exchange pair.");
        var slot=Slot(slotCommit);
        var holding=Holding(slotCommit);
        Locked(()=>{
            // The three recognized filesystem states are the durable intent.
            // Resume only the exact signed pair; no rename overwrites anything.
            if(!Exists(holding))
            {
                if(!Exists(Root)||!Exists(slot))throw new InvalidDataException("Incomplete exchange pair.");
                Inspect(Root);Inspect(slot);
                if(Matches(Root,target)&&Matches(slot,expected))return;
                verify(Root,expected);verify(slot,target);
                RequireOffline();Move(Root,holding);
            }
            if(!Exists(Root))
            {
                if(!Exists(slot)||!Exists(holding))throw new InvalidDataException("Incomplete exchange recovery pair.");
                Inspect(holding);Inspect(slot);
                // Recovery may request either side, irrespective of the
                // direction of the interrupted exchange.
                if(Matches(holding,target))
                {
                    verify(slot,expected);RequireOffline();Move(holding,Root);
                }
                else
                {
                    verify(holding,expected);verify(slot,target);RequireOffline();Move(slot,Root);
                }
            }
            if(Exists(holding))
            {
                if(Exists(slot))throw new InvalidDataException("Unexpected exchange recovery state.");
                Inspect(Root);Inspect(holding);
                if(Matches(Root,target))
                {
                    verify(holding,expected);RequireOffline();Move(holding,slot);
                }
                else
                {
                    verify(Root,expected);verify(holding,target);
                    RequireOffline();Move(Root,slot);
                    RequireOffline();Move(holding,Root);
                }
            }
            Inspect(Root);Inspect(slot);verify(Root,target);verify(slot,expected);
        });
        void Inspect(string path)=>PackageStage.VerifyInstalledWindowsTree(path);
        bool Matches(string path,string commit)
        {
            try{verify(path,commit);return true;}
            catch(Exception e) when(e is InvalidDataException or IOException or System.Security.Cryptography.CryptographicException or ArgumentException or InvalidOperationException){return false;}
        }
    }
    private static void Move(string from,string to)
    {
        if(Exists(to)||!MoveFileEx(from,to,8))
            throw new IOException("Durable non-overwriting directory move failed.",new Win32Exception(Marshal.GetLastWin32Error()));
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceConfig
    {
        public uint ServiceType,StartType,ErrorControl;
        public IntPtr BinaryPathName,LoadOrderGroup;
        public uint TagId;
        public IntPtr Dependencies,ServiceStartName,DisplayName;
    }
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceConfig(IntPtr service,IntPtr config,int size,out int needed);
    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        public uint ServiceType,CurrentState,ControlsAccepted,Win32ExitCode,ServiceSpecificExitCode,CheckPoint,WaitHint,ProcessId,ServiceFlags;
    }
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    private static extern IntPtr OpenSCManager(string? machine,string? database,uint access);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    private static extern IntPtr OpenService(IntPtr manager,string name,uint access);
    [DllImport("advapi32.dll",SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatusEx(IntPtr service,int level,out ServiceStatus status,int size,out int needed);
    [DllImport("advapi32.dll")]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr service);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool MoveFileEx(string existing,string target,uint flags);
}
