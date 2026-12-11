using System.Runtime.InteropServices;
using GatewayCore.Gslb.Contracts;

internal static class AdcHostPathLayoutTests
{
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateHardLinkW(string link,string existing,IntPtr reserved);
    [DllImport("libc",EntryPoint="link",SetLastError=true)]
    private static extern int Link(string existing,string link);

    internal static void Run()
    {
        var root=Path.Combine(Path.GetTempPath(),"adc-layout-"+Guid.NewGuid().ToString("N"));
        static void Reject(Action action,string label)
        {
            try{action();}
            catch(InvalidDataException){Console.WriteLine("PASS: "+label);return;}
            throw new Exception("FAIL: "+label);
        }
        string[] Files(string dir)=>new[]{"manifest.json","gateway.json","l4.json","listeners.json"}
            .Select(f=>Path.Combine(root,dir,f)).ToArray();
        var active=Files("active");var candidate=Files("candidate");
        var input=Path.Combine(root,"secrets","policy.json");
        var state=Path.Combine(root,"journal");
        AdcHostPathLayout.Validate(active,candidate,[input],[state,state,state]);
        var rotationActive=active.Concat(new[]{"gateway-authority.json","gateway-authority.sha256","l4-authority.json","l4-authority.sha256"}
            .Select(x=>Path.Combine(root,"active",x))).ToArray();
        var rotationCandidate=candidate.Concat(new[]{"gateway-authority.json","l4-authority.json"}
            .Select(x=>Path.Combine(root,"candidate",x))).ToArray();
        AdcHostPathLayout.Validate(rotationActive,rotationCandidate,[input],[state],persistence:true);
        Reject(()=>AdcHostPathLayout.Validate(rotationActive,rotationCandidate,[input],[state]),"legacy layout refuses additional authority files");
        Reject(()=>AdcHostPathLayout.Validate(rotationActive,rotationCandidate[..^1],[input],[state],persistence:true),"partial candidate authority refused");
        var aliasAuthority=(string[])rotationCandidate.Clone();
        aliasAuthority[^1]=rotationActive[^1];
        Reject(()=>AdcHostPathLayout.Validate(rotationActive,aliasAuthority,[input],[state],persistence:true),"candidate authority aliases active pin");
        Reject(()=>AdcHostPathLayout.Validate(rotationActive,rotationCandidate,[rotationCandidate[^1]],[state],persistence:true),"authority candidate aliases control input");
        Reject(()=>AdcHostPathLayout.Validate(rotationActive,rotationCandidate,[input],[Path.Combine(root,"candidate")],persistence:true),"authority candidate overlaps journal storage");
        var overlap=(string[])candidate.Clone();
        overlap[0]=active[0];
        Reject(()=>AdcHostPathLayout.Validate(active,overlap,[input],[state]),"active candidate path alias refused");
        overlap[0]=Path.Combine(root,"candidate","..","active","manifest.json");
        Reject(()=>AdcHostPathLayout.Validate(active,overlap,[input],[state]),"normalized path alias refused");
        if(OperatingSystem.IsWindows())
        {
            overlap[0]=active[0].ToUpperInvariant();
            Reject(()=>AdcHostPathLayout.Validate(active,overlap,[input],[state]),"Windows case alias refused");
            overlap[0]=active[0]+":stream";
            Reject(()=>AdcHostPathLayout.Validate(active,overlap,[input],[state]),"Windows alternate data stream refused");
        }
        Reject(()=>AdcHostPathLayout.Validate(active,candidate,[active[1]],[state]),"operator input alias refused");
        Reject(()=>AdcHostPathLayout.Validate(active,candidate,[input],[Path.Combine(root,"active")]),"active state directory overlap refused");
        Reject(()=>AdcHostPathLayout.Validate(active,candidate,[Path.Combine(state,"policy.json")],[state]),"operator input in mutable journal refused");
        Directory.CreateDirectory(root);
        if(OperatingSystem.IsLinux())File.SetUnixFileMode(root,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute);
        try
        {
            var original=Path.Combine(root,"original.json");var alias=Path.Combine(root,"alias.json");
            File.WriteAllText(original,"protected test");
            if(OperatingSystem.IsLinux())File.SetUnixFileMode(original,UnixFileMode.UserRead|UnixFileMode.UserWrite);
            _=PrivateKeyFileSecurity.ReadPrivateFileBytes(original,"ADC test",4096,requireSingleLink:true);
            bool linked=OperatingSystem.IsWindows()?CreateHardLinkW(alias,original,IntPtr.Zero):Link(original,alias)==0;
            if(!linked)throw new System.ComponentModel.Win32Exception(Marshal.GetLastPInvokeError(),"Create test hard link");
            Reject(()=>PrivateKeyFileSecurity.ReadPrivateFileBytes(original,"ADC test",4096,requireSingleLink:true),"original with hard link refused");
            Reject(()=>PrivateKeyFileSecurity.ReadPrivateFileBytes(alias,"ADC test",4096,requireSingleLink:true),"hard link alias refused");
            File.Delete(alias);
            _=PrivateKeyFileSecurity.ReadPrivateFileBytes(original,"ADC test",4096,requireSingleLink:true);
            Console.WriteLine("PASS: single-link protected file accepted after alias removal");
        }
        finally{Directory.Delete(root,true);}
    }
}
