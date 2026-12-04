using System.Diagnostics;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;

return SetupEntry.Run(args);

internal static class SetupEntry
{
    [STAThread]
    internal static int Run(string[] args)
    {
        if(args.Length!=0)return Setup.Run(args);
        if(!OperatingSystem.IsWindowsVersionAtLeast(10,0,20348)||!Environment.Is64BitProcess||!Environment.UserInteractive)
        {
            Console.Error.WriteLine("Interactive Setup requires an elevated Windows desktop. Use explicit commissioning commands for automation.");
            return 78;
        }
        try
        {
            using var identity=WindowsIdentity.GetCurrent();
            if(!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                throw new UnauthorizedAccessException();
            // Top-level Main is MTA unless annotated on Main itself. Create a
            // dedicated STA for WinForms and its native file picker.
            var result=78;
            var thread=new Thread(()=>
            {
                try
                {
                    System.Windows.Forms.Application.EnableVisualStyles();
                    System.Windows.Forms.Application.SetCompatibleTextRenderingDefault(false);
                    using var wizard=new SetupWizard();
                    System.Windows.Forms.Application.Run(wizard);
                    result=wizard.Result;
                }
                catch(Exception e){Console.Error.WriteLine("Interactive Setup refused: "+e.GetType().Name);}
            });
            thread.SetApartmentState(ApartmentState.STA);thread.Start();thread.Join();
            return result;
        }
        catch(Exception e){Console.Error.WriteLine("Interactive Setup refused: "+e.GetType().Name);return 78;}
    }
}

internal static class Setup
{
    private static bool Hex(string value,int length)=>value.Length==length&&value.All(char.IsAsciiHexDigit);
    private static string Local(string path,bool directory)
    {
        if(!Path.IsPathFullyQualified(path)||path.StartsWith(@"\\",StringComparison.Ordinal)||path.Contains('"')||
            path.Length<4||path[2]!='\\'||path[2..].Contains(':')||
            !string.Equals(Path.GetFullPath(path),path,StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Canonical local input required.");
        for(string? current=path;current is not null;current=Path.GetDirectoryName(current))
            if((File.GetAttributes(current)&FileAttributes.ReparsePoint)!=0)throw new InvalidDataException("Linked input refused.");
        if(directory?!Directory.Exists(path):!File.Exists(path))throw new InvalidDataException("Missing input.");
        return path;
    }
    private static string Extract(string name,string destination,long maximum)
    {
        using var resource=Assembly.GetExecutingAssembly().GetManifestResourceStream(name)
            ??throw new InvalidDataException("Missing signed setup resource.");
        if(resource.Length<1||resource.Length>maximum)throw new InvalidDataException("Setup resource size invalid.");
        using(var output=new FileStream(destination,FileMode.CreateNew,FileAccess.Write,FileShare.None))
        {resource.CopyTo(output);output.Flush(true);}
        using var file=File.OpenRead(destination);
        return Convert.ToHexString(SHA256.HashData(file));
    }
    internal static int Run(string[] args)
    {
        string? scratch=null;
        int status=78;
        string? successMarker=null;
        try
        {
            if(!Environment.Is64BitProcess||!OperatingSystem.IsWindowsVersionAtLeast(10,0,20348))
                throw new PlatformNotSupportedException("Windows Server 2022 or later required.");
            using var identity=WindowsIdentity.GetCurrent();
            if(!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))throw new UnauthorizedAccessException();
            string[] operation=args switch
            {
                ["commission"]=>[],
                ["commission",var payload]=>["-Payload",Local(payload,true)],
                ["bind-scope",var scope] when Hex(scope,64)&&scope==scope.ToUpperInvariant()=>["-BindScope","-ExpectedScope",scope],
                ["finalize",var policy,var pin] when Hex(pin,64)&&pin==pin.ToUpperInvariant()=>["-Finalize","-Policy",Local(policy,false),"-PolicySha256",pin],
                _=>throw new ArgumentException("Usage: commission [PAYLOAD] | bind-scope SCOPE | finalize POLICY SHA256")
            };
            var programFiles=Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            _=Local(programFiles,true);
            var directory=Path.Combine(programFiles,"GatewayCoreADC-setup-"+Guid.NewGuid().ToString("N"));
            if(Path.Exists(directory)||new DirectoryInfo(directory).LinkTarget is not null)throw new InvalidDataException("Existing workspace.");
            var acl=new DirectorySecurity();
            acl.SetOwner(new SecurityIdentifier("S-1-5-32-544"));acl.SetAccessRuleProtection(true,false);
            foreach(var sid in new[]{"S-1-5-18","S-1-5-32-544"})
                acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid),FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
            new DirectoryInfo(directory).Create(acl);scratch=directory;
            var actual=new DirectoryInfo(directory).GetAccessControl(AccessControlSections.Owner|AccessControlSections.Access);
            if(!actual.AreAccessRulesProtected||actual.GetOwner(typeof(SecurityIdentifier))?.Value!="S-1-5-32-544"||
                actual.GetAccessRules(true,true,typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().Any(r=>
                    r.AccessControlType!=AccessControlType.Allow||r.IdentityReference.Value is not ("S-1-5-18" or "S-1-5-32-544")))
                throw new InvalidDataException("Setup workspace protection failed.");
            string PathFor(string name)=>Path.Combine(directory,name);
            var verifier=Extract("verifier.exe",PathFor("verifier.exe"),536870912);
            var trust=Extract("trust.json",PathFor("trust.json"),16384);
            var provision=Extract("provision.ps1",PathFor("provision.ps1"),1048576);
            var role=Extract("role.ps1",PathFor("role.ps1"),1048576);
            _=Extract("installer.ps1",PathFor("installer.ps1"),1048576);
            _=Extract("source.commit",PathFor("source.commit"),128);
            if(args is ["commission"])
            {
                var embedded=PathFor("payload");
                using var archive=Assembly.GetExecutingAssembly().GetManifestResourceStream("payload.zip")
                    ??throw new InvalidDataException("Missing signed embedded release payload.");
                EmbeddedPayload.Extract(archive,embedded);
                operation=["-Payload",embedded];
            }
            var commit=File.ReadAllText(PathFor("source.commit")).Trim();
            if(!Hex(commit,40)||commit!=commit.ToLowerInvariant())throw new InvalidDataException("Invalid signed source.");
            var powershell=Path.Combine(Environment.SystemDirectory,"WindowsPowerShell","v1.0","powershell.exe");
            var info=new ProcessStartInfo(powershell){UseShellExecute=false,WorkingDirectory=directory,
                RedirectStandardOutput=true,RedirectStandardError=true};
            info.Environment.Clear();
            foreach(var key in new[]{"SystemRoot","WINDIR","SystemDrive","USERPROFILE","LOCALAPPDATA","APPDATA","USERDOMAIN","USERNAME","ProgramFiles","ProgramData","ALLUSERSPROFILE","COMPUTERNAME"})
                if(Environment.GetEnvironmentVariable(key) is { } value)info.Environment[key]=value;
            info.Environment["PATH"]=Environment.SystemDirectory;
            info.Environment["PSModulePath"]=string.Join(Path.PathSeparator,Path.Combine(Path.GetDirectoryName(powershell)!,"Modules"),
                Path.Combine(programFiles,"WindowsPowerShell","Modules"));
            info.Environment["TEMP"]=directory;info.Environment["TMP"]=directory;
            foreach(var arg in new[]{"-NoLogo","-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-File",PathFor("installer.ps1"),
                "-SourceCommit",commit,"-ReleaseVerifier",PathFor("verifier.exe"),"-VerifierSha256",verifier,
                "-ReleaseTrust",PathFor("trust.json"),"-ReleaseTrustSha256",trust}.Concat(operation))
                info.ArgumentList.Add(arg);
            if(args[0]=="commission")
                foreach(var arg in new[]{"-ProvisionScript",PathFor("provision.ps1"),"-ProvisionSha256",provision})info.ArgumentList.Add(arg);
            if(args[0]=="bind-scope")
                foreach(var arg in new[]{"-RoleLicenseScript",PathFor("role.ps1"),"-RoleLicenseSha256",role})info.ArgumentList.Add(arg);
            using var child=Process.Start(info)??throw new InvalidOperationException("Setup worker unavailable.");
            var stdout=child.StandardOutput.ReadToEndAsync();var stderr=child.StandardError.ReadToEndAsync();
            if(!child.WaitForExit(900000))
            {child.Kill(true);child.WaitForExit();throw new TimeoutException("Interrupted setup requires reviewed recovery.");}
            var result=stdout.GetAwaiter().GetResult();_=stderr.GetAwaiter().GetResult();
            var expected=args[0] switch{
                "commission"=>"ADC_WINDOWS_SIGNED_COMMISSIONING_READY "+commit,
                "bind-scope"=>"ADC_WINDOWS_LICENSE_SCOPE_BOUND "+args[1],
                _=>"ADC_WINDOWS_SIGNED_INSTALL_FINALIZED "+commit};
            if(child.ExitCode!=0||!result.Split('\n').Any(line=>line.Trim()==expected))
                throw new InvalidOperationException("Signed setup operation refused or incomplete.");
            successMarker=expected;status=0;
        }
        catch(Exception e){Console.Error.WriteLine("Commercial Setup refused: "+e.GetType().Name);}
        finally
        {
            if(scratch is not null)
            {
                var deadline=DateTime.UtcNow.AddSeconds(30);
                while(Directory.Exists(scratch))
                {
                    try{Directory.Delete(scratch,true);}
                    catch(IOException) when(DateTime.UtcNow<deadline){Thread.Sleep(250);}
                    catch(Exception e){Console.Error.WriteLine("Setup cleanup incomplete: "+e.GetType().Name);status=78;break;}
                }
            }
        }
        if(status==0)Console.WriteLine(successMarker);
        return status;
    }
}
