using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using GatewayCore.Gslb.Contracts;

// Offline binary-only transaction. No customer state or service definitions
// are modified. Both fixed service units must remain masked and stopped.
// Linux renameat2(RENAME_EXCHANGE) swaps two complete directories atomically;
// neither pathname ever names a partially copied release.
[SupportedOSPlatform("linux")]
internal static class LinuxPackageExchange
{
    private const string Root=PackageStage.LinuxInstallRoot;
    private const string Lock="/run/gatewaycore-adc-install.lock";
    private static readonly string Parent=Path.GetDirectoryName(Root)!;
    private static bool Commit(string value)=>value is {Length:40}&&value.All(c=>c is >= 'a' and <= 'f' or >= '0' and <= '9');
    private static string Slot(string commit)=>Commit(commit)?Path.Combine(Parent,".adc-exchange-"+commit):
        throw new InvalidDataException("Invalid exchange slot commit.");
    private static void RootOnly()
    {
        if(GetEffectiveUid()!=0)throw new UnauthorizedAccessException("Root offline maintenance required.");
        PrivateKeyFileSecurity.ValidateLinuxTrustedExecutableDirectory(Parent,"ADC exchange parent");
        PrivateKeyFileSecurity.ValidateLinuxTrustedExecutableDirectory("/run","ADC installer lock parent");
        if(File.GetUnixFileMode(Parent)!=(UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute|
            UnixFileMode.GroupRead|UnixFileMode.GroupExecute|UnixFileMode.OtherRead|UnixFileMode.OtherExecute))
            throw new InvalidDataException("Unexpected installation parent mode.");
    }
    private static void WithLock(Action operation)
    {
        RootOnly();
        // mkdir is atomic and cooperates with the existing commissioning
        // scripts; Directory.CreateDirectory alone is not exclusive.
        if(Mkdir(Lock,448)!=0)throw new IOException("Installer lock held or interrupted.",new Win32Exception(Marshal.GetLastPInvokeError()));
        try{operation();}
        finally{Directory.Delete(Lock);}
    }
    private static string Systemctl(params string[] args)
    {
        var info=new ProcessStartInfo("/usr/bin/systemctl"){UseShellExecute=false,RedirectStandardOutput=true,RedirectStandardError=true};
        info.Environment.Clear();info.Environment["PATH"]="/usr/bin:/bin";info.Environment["LC_ALL"]="C";
        foreach(var arg in args)info.ArgumentList.Add(arg);
        using var p=Process.Start(info)??throw new InvalidOperationException("Systemd inspection unavailable.");
        var stdout=p.StandardOutput.ReadToEndAsync();var stderr=p.StandardError.ReadToEndAsync();
        using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(10));
        try{p.WaitForExitAsync(timeout.Token).GetAwaiter().GetResult();Task.WhenAll(stdout,stderr).WaitAsync(timeout.Token).GetAwaiter().GetResult();}
        catch(OperationCanceledException){try{if(!p.HasExited)p.Kill(true);}catch(InvalidOperationException){}throw new InvalidOperationException("Systemd inspection timed out.");}
        if(p.ExitCode!=0||stdout.Result.Length>4096||stderr.Result.Length>4096)
            throw new InvalidOperationException("Systemd inspection failed.");
        return stdout.Result;
    }
    private static void RequireOffline()
    {
        foreach(var unit in new[]{"gatewaycore-yarp.service","gatewaycore-l4.service"})
        {
            var values=Systemctl("--no-ask-password","show",unit,"--property=LoadState,UnitFileState,ActiveState,SubState,MainPID,ControlPID")
                .Split('\n',StringSplitOptions.RemoveEmptyEntries).Select(x=>x.Split('=',2))
                .ToDictionary(x=>x[0],x=>x.Length==2?x[1]:"",StringComparer.Ordinal);
            if(values.GetValueOrDefault("LoadState")!="masked"||values.GetValueOrDefault("UnitFileState")!="masked"||
                values.GetValueOrDefault("ActiveState")!="inactive"||values.GetValueOrDefault("SubState")!="dead"||
                values.GetValueOrDefault("MainPID")!="0"||values.GetValueOrDefault("ControlPID")!="0")
                throw new InvalidOperationException("Both native services must be persistently masked and stopped.");
        }
    }
    internal static void Prepare(string source,string target,Action<string> verify)
    {
        var slot=Slot(target);
        WithLock(()=>{PackageStage.VerifyInstalledLinuxTree(Root);PackageStage.InstallLinux(source,verify,slot);});
    }
    private static bool Matches(string path,string commit,Action<string,string> verify)
    {
        try{verify(path,commit);return true;}
        catch(Exception e) when(e is InvalidDataException or CryptographicException or IOException or ArgumentException or InvalidOperationException){return false;}
    }
    internal static void Exchange(string root,string target,string expected,string slotCommit,Action<string,string> verify)
    {
        if(root!=Root||!Commit(target)||!Commit(expected)||target==expected||
            (slotCommit!=target&&slotCommit!=expected))
            throw new InvalidDataException("Invalid fixed binary exchange compare-and-swap.");
        var slot=Slot(slotCommit);
        WithLock(()=>{
            RequireOffline();
            PackageStage.VerifyInstalledLinuxTree(Root);PackageStage.VerifyInstalledLinuxTree(slot);
            // Lost reply is idempotent only for the exact pair of signed
            // inventories; never rotate or delete an unrecognized release.
            if(Matches(Root,target,verify)&&Matches(slot,expected,verify))
            {
                PackageSelection.FlushDirectory(Parent);RequireOffline();return;
            }
            verify(Root,expected);verify(slot,target);
            RequireOffline();
            if(RenameAt2(-100,Root,-100,slot,2)!=0)
                throw new IOException("Atomic directory exchange unavailable.",new Win32Exception(Marshal.GetLastPInvokeError()));
            PackageSelection.FlushDirectory(Parent);
            PackageStage.VerifyInstalledLinuxTree(Root);PackageStage.VerifyInstalledLinuxTree(slot);
            verify(Root,target);verify(slot,expected);RequireOffline();
        });
    }
    [DllImport("libc",EntryPoint="geteuid")]private static extern uint GetEffectiveUid();
    [DllImport("libc",EntryPoint="mkdir",SetLastError=true)]private static extern int Mkdir(string path,uint mode);
    [DllImport("libc",EntryPoint="renameat2",SetLastError=true)]private static extern int RenameAt2(int olddir,string oldpath,int newdir,string newpath,uint flags);
}
