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
    internal static int Run(string[] args,Action<string>? completed=null)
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
                ["upgrade-stage",var worker]=>[Local(worker,true)],
                ["upgrade",var action,var worker,var policy,var pin] when
                    (action is "prepare-upgrade" or "upgrade" or "recover-upgrade" or "verify-upgrade-reboot" or "recover-upgrade-after-reboot")&&Hex(pin,64)&&pin==pin.ToUpperInvariant()=>
                    [action,Local(worker,true),Local(policy,false),pin],
                ["verify-release"]=>[],
                ["commission"]=>[],
                ["commission",var payload]=>["-Payload",Local(payload,true)],
                ["bind-scope",var scope] when Hex(scope,64)&&scope==scope.ToUpperInvariant()=>["-BindScope","-ExpectedScope",scope],
                ["authority",var action] when action is "prepare" or "license-init" or "license-request" or "license-scope" or "verify"=>
                    ["-AuthorityAction",action],
                ["authority",var action,var digest] when (action is "license-import" or "quorum-import" or "bootstrap-import")&&Hex(digest,64)&&digest==digest.ToUpperInvariant()=>
                    ["-AuthorityAction",action,"-AuthorityPin",digest],
                ["authority","persistence-import",var roleName,var digest] when (roleName is "gateway" or "l4" or "pair" or "pair-split")&&Hex(digest,64)&&digest==digest.ToUpperInvariant()=>
                    ["-AuthorityAction","persistence-import","-AuthorityRole",roleName,"-AuthorityPin",digest],
                ["role",var roleName,var action] when (roleName is "gateway" or "l4")&&(action is "init" or "request")=>
                    ["-AuthorityAction","role-"+action,"-AuthorityRole",roleName],
                ["role",var roleName,"verify",var scope] when (roleName is "gateway" or "l4")&&Hex(scope,64)&&scope==scope.ToUpperInvariant()=>
                    ["-AuthorityAction","role-verify","-AuthorityRole",roleName,"-AuthorityScope",scope],
                ["role",var roleName,"import",var digest,var scope] when (roleName is "gateway" or "l4")&&Hex(digest,64)&&digest==digest.ToUpperInvariant()&&Hex(scope,64)&&scope==scope.ToUpperInvariant()=>
                    ["-AuthorityAction","role-import","-AuthorityRole",roleName,"-AuthorityPin",digest,"-AuthorityScope",scope],
                ["stage",var item,var source,var digest] when Hex(digest,64)&&digest==digest.ToUpperInvariant()=>
                    ["-AuthorityAction","stage","-StageItem",item,"-StageInput",Local(source,false),"-AuthorityPin",digest],
                ["migration",var action,var policy,var pin] when (action is "prepare-migration" or "migrate-state" or "recover-migration")&&Hex(pin,64)&&pin==pin.ToUpperInvariant()=>
                    ["-Finalize","-MigrationAction",action,"-Policy",Local(policy,false),"-PolicySha256",pin],
                ["verify-reboot",var policy,var pin] when Hex(pin,64)&&pin==pin.ToUpperInvariant()=>
                    ["-Finalize","-RuntimeProof","reboot","-Policy",Local(policy,false),"-PolicySha256",pin],
                ["verify-runtime",var side,var policy,var pin] when (side is "before" or "after")&&Hex(pin,64)&&pin==pin.ToUpperInvariant()=>
                    ["-Finalize","-RuntimeProof",side,"-Policy",Local(policy,false),"-PolicySha256",pin],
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
            if(args is ["commission"] or ["verify-release"])
            {
                var embedded=PathFor("payload");
                using var archive=Assembly.GetExecutingAssembly().GetManifestResourceStream("payload.zip")
                    ??throw new InvalidDataException("Missing signed embedded release payload.");
                EmbeddedPayload.Extract(archive,embedded);
                operation=args[0]=="verify-release"?[embedded]:["-Payload",embedded];
            }
            var commit=File.ReadAllText(PathFor("source.commit")).Trim();
            if(!Hex(commit,40)||commit!=commit.ToLowerInvariant())throw new InvalidDataException("Invalid signed source.");
            var powershell=Path.Combine(Environment.SystemDirectory,"WindowsPowerShell","v1.0","powershell.exe");
            var upgrading=args[0] is "upgrade-stage" or "upgrade" or "verify-release";
            var info=new ProcessStartInfo(upgrading?PathFor("verifier.exe"):powershell){UseShellExecute=false,WorkingDirectory=directory,
                RedirectStandardOutput=true,RedirectStandardError=true};
            info.Environment.Clear();
            foreach(var key in new[]{"SystemRoot","WINDIR","SystemDrive","USERPROFILE","LOCALAPPDATA","APPDATA","USERDOMAIN","USERNAME","ProgramFiles","ProgramData","ALLUSERSPROFILE","COMPUTERNAME"})
                if(Environment.GetEnvironmentVariable(key) is { } value)info.Environment[key]=value;
            info.Environment["PATH"]=Environment.SystemDirectory;
            info.Environment["PSModulePath"]=string.Join(Path.PathSeparator,Path.Combine(Path.GetDirectoryName(powershell)!,"Modules"),
                Path.Combine(programFiles,"WindowsPowerShell","Modules"));
            info.Environment["TEMP"]=directory;info.Environment["TMP"]=directory;
            if(upgrading)
            {
                // The signed Setup embeds the independent verifier and trust
                // inventory. Detached worker and pinned policy must survive
                // Setup cleanup and a reboot; never extract them into scratch.
                string[] native=args[0]=="verify-release"?
                    ["verify-private-adc",operation[0],commit,PathFor("trust.json"),trust]:
                    args[0]=="upgrade-stage"?
                    ["prepare-windows-exchange",operation[0],commit,PathFor("trust.json"),trust]:
                    ["run-upgrade-worker",operation[1],commit,PathFor("trust.json"),trust,operation[0],operation[2],operation[3]];
                foreach(var arg in native)info.ArgumentList.Add(arg);
            }
            else foreach(var arg in new[]{"-NoLogo","-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-File",PathFor("installer.ps1"),
                "-SourceCommit",commit,"-ReleaseVerifier",PathFor("verifier.exe"),"-VerifierSha256",verifier,
                "-ReleaseTrust",PathFor("trust.json"),"-ReleaseTrustSha256",trust}.Concat(operation))
                info.ArgumentList.Add(arg);
            if(args[0]=="commission")
                foreach(var arg in new[]{"-ProvisionScript",PathFor("provision.ps1"),"-ProvisionSha256",provision})info.ArgumentList.Add(arg);
            if(args[0] is "bind-scope" or "authority" or "role" or "stage")
                foreach(var arg in new[]{"-RoleLicenseScript",PathFor("role.ps1"),"-RoleLicenseSha256",role})info.ArgumentList.Add(arg);
            using var child=Process.Start(info)??throw new InvalidOperationException("Setup worker unavailable.");
            var stdout=child.StandardOutput.ReadToEndAsync();
            // Forward only fixed, non-sensitive progress markers as they arrive.
            // Buffering all stderr until worker exit hides the blocked operation
            // when an outer supervisor enforces its deadline.
            async Task<string> ReadWorkerError()
            {
                var captured=new System.Text.StringBuilder();
                while(await child.StandardError.ReadLineAsync() is { } line)
                {
                    captured.AppendLine(line);
                    var stage=line;
                    var timing=System.Text.RegularExpressions.Regex.Match(line,@"\AADC_INITIAL_TIMING ([a-z-]{1,48}) ([0-9]{1,9})\z");
                    if(timing.Success)stage="ADC_INITIAL_STAGE "+timing.Groups[1].Value;
                    if(args[0]=="upgrade"&&line is "ADC_UPGRADE_STAGE policy" or "ADC_UPGRADE_STAGE storage" or "ADC_UPGRADE_STAGE runtime" or "ADC_UPGRADE_STAGE authority" or "ADC_UPGRADE_STAGE history" or "ADC_UPGRADE_STAGE grant" or "ADC_UPGRADE_STAGE verify-pair" or "ADC_UPGRADE_STAGE observe-previous" or "ADC_UPGRADE_STAGE validate-candidate" or "ADC_UPGRADE_STAGE prepare-backup" or "ADC_UPGRADE_STAGE runtime-worker-path" or "ADC_UPGRADE_STAGE runtime-worker-acl" or "ADC_UPGRADE_STAGE runtime-authority-path" or "ADC_UPGRADE_STAGE runtime-service-pins" or "ADC_UPGRADE_STAGE runtime-ready" or "ADC_UPGRADE_STAGE grant-snapshot-mismatch" or "ADC_UPGRADE_STAGE grant-sequence-mismatch" or "ADC_UPGRADE_STAGE grant-window-refused" or "ADC_UPGRADE_STAGE grant-window-low" or "ADC_UPGRADE_STAGE grant-signature-refused" or "ADC_UPGRADE_STAGE history-upgrade-receipt" or "ADC_UPGRADE_STAGE history-deployment-receipt" or "ADC_UPGRADE_STAGE history-baseline-refused" or "ADC_UPGRADE_STAGE prepared-archive" or "ADC_UPGRADE_STAGE dispatch-grant" or "ADC_UPGRADE_STAGE dispatch-pair" or "ADC_UPGRADE_STAGE dispatch-candidate" or "ADC_UPGRADE_STAGE dispatch-fence" or "ADC_UPGRADE_STAGE dispatch-fence-held" or "ADC_UPGRADE_STAGE fenced-grant" or "ADC_UPGRADE_STAGE transaction-run" or "ADC_UPGRADE_STAGE transaction-reconcile" or "ADC_UPGRADE_STAGE transaction-fence-release" or "ADC_UPGRADE_STAGE apply-stop" or "ADC_UPGRADE_STAGE apply-exchange" or "ADC_UPGRADE_STAGE apply-configuration" or "ADC_UPGRADE_STAGE apply-start" or "ADC_UPGRADE_STAGE transaction-observe-before" or "ADC_UPGRADE_STAGE transaction-save-prepared" or "ADC_UPGRADE_STAGE transaction-observe-target" or "ADC_UPGRADE_STAGE transaction-compensate" or "ADC_UPGRADE_STAGE observe-services" or "ADC_UPGRADE_STAGE observe-inventory" or "ADC_UPGRADE_STAGE observe-config" or "ADC_UPGRADE_STAGE observe-readiness" or "ADC_UPGRADE_STAGE observe-final-inventory" or "ADC_UPGRADE_STAGE transaction-fence-released" or "ADC_UPGRADE_STAGE transaction-completion-recovery" or "ADC_UPGRADE_STAGE verifier-worker-output-refused" or "ADC_UPGRADE_STAGE verifier-worker-marker-refused" or "ADC_UPGRADE_STAGE verifier-post-tree" or "ADC_UPGRADE_STAGE verifier-post-inventory" or "ADC_UPGRADE_STAGE verifier-terminal-confirmed")
                        Console.Error.WriteLine(line);
                    if(line is "ADC_WINDOWS_PIN_REFUSED release-verifier" or "ADC_WINDOWS_PIN_REFUSED release-trust" or "ADC_WINDOWS_PIN_REFUSED staged-input" or "ADC_WINDOWS_PIN_REFUSED role-script" or "ADC_WINDOWS_PIN_REFUSED provision-script")
                        Console.Error.WriteLine(line);
                    if(args[0]=="finalize"&&BootIdentityDiagnostics.IsSafe(line))
                        Console.Error.WriteLine(line);
                    if(args[0]=="finalize"&&stage is
                        "ADC_WINDOWS_FINALIZE_STAGE verify-release" or
                        "ADC_WINDOWS_FINALIZE_STAGE activate-controller" or
                        "ADC_WINDOWS_FINALIZE_STAGE verify-final-release" or
                        "ADC_INITIAL_STAGE controller-authority" or
                        "ADC_INITIAL_STAGE controller-activation" or
                        "ADC_INITIAL_STAGE read-policy" or
                        "ADC_INITIAL_STAGE validate-host-layout" or
                        "ADC_INITIAL_STAGE inspect-service-pins" or
                        "ADC_INITIAL_STAGE inspect-active-storage" or
                        "ADC_INITIAL_STAGE verify-activation-grant" or
                        "ADC_INITIAL_STAGE definitive-management-refusal" or
                        "ADC_INITIAL_STAGE privacy-version-refused" or
                        "ADC_INITIAL_STAGE otp-required" or
                        "ADC_INITIAL_STAGE authentication-refused" or
                        "ADC_INITIAL_STAGE readiness-or-start-refused" or
                        "ADC_INITIAL_STAGE stopped-preflight" or
                        "ADC_INITIAL_STAGE fence-acquire" or
                        "ADC_INITIAL_STAGE fence-confirmed" or
                        "ADC_INITIAL_STAGE configuration-validation" or
                        "ADC_INITIAL_STAGE start-l4" or
                        "ADC_INITIAL_STAGE start-gateway" or
                        "ADC_INITIAL_STAGE authenticated-readiness" or
                        "ADC_INITIAL_STAGE readiness-process" or
                        "ADC_INITIAL_STAGE readiness-sockets" or
                        "ADC_INITIAL_STAGE readiness-management" or
                        "ADC_INITIAL_STAGE readiness-data" or
                        "ADC_INITIAL_STAGE readiness-isolation" or
                        "ADC_INITIAL_STAGE readiness-recheck" or
                        "ADC_INITIAL_STAGE verify-running" or
                        "ADC_INITIAL_STAGE rollback-gateway" or
                        "ADC_INITIAL_STAGE rollback-l4" or
                        "ADC_INITIAL_STAGE forward-budget-expired" or
                        "ADC_INITIAL_STAGE verify-stopped-baseline" or
                        "ADC_INITIAL_STAGE publish-outcome" or
                        "ADC_INITIAL_STAGE release-fence" or
                        "ADC_INITIAL_STAGE terminal-receipt" or
                        "ADC_INITIAL_STAGE controller-boot" or
                        "ADC_INITIAL_STAGE boot-license-recheck" or
                        "ADC_INITIAL_STAGE boot-policy-layout" or
                        "ADC_INITIAL_STAGE boot-service-pins" or
                        "ADC_INITIAL_STAGE boot-storage" or
                        "ADC_INITIAL_STAGE boot-history" or
                        "ADC_INITIAL_STAGE boot-receipt-context" or
                        "ADC_INITIAL_STAGE boot-transaction" or
                        "ADC_INITIAL_STAGE boot-require-committed" or
                        "ADC_INITIAL_STAGE boot-read-receipt" or
                        "ADC_INITIAL_STAGE boot-verify-manual" or
                        "ADC_INITIAL_STAGE boot-read-identity" or
                        "ADC_INITIAL_STAGE boot-save-prepared" or
                        "ADC_INITIAL_STAGE boot-enable-l4" or
                        "ADC_INITIAL_STAGE boot-enable-gateway" or
                        "ADC_INITIAL_STAGE boot-verify-running" or
                        "ADC_INITIAL_STAGE boot-recheck-identity" or
                        "ADC_INITIAL_STAGE boot-save-enabled" or
                        "ADC_INITIAL_STAGE boot-enabled" or
                        "ADC_INITIAL_STAGE boot-restore" or
                        "ADC_INITIAL_STAGE boot-restored" or
                        "ADC_INITIAL_STAGE controller-timeout")
                        Console.Error.WriteLine(line);
                }
                return captured.ToString();
            }
            var stderr=ReadWorkerError();
            if(!child.WaitForExit(upgrading?1860000:args[0]=="finalize"?810000:900000))
            {child.Kill(true);child.WaitForExit();throw new TimeoutException("Interrupted setup requires reviewed recovery.");}
            var result=stdout.GetAwaiter().GetResult();
            var workerError=stderr.GetAwaiter().GetResult();
            if(child.ExitCode!=0&&args[0]=="commission")
            {
                // The worker may emit sensitive error context. Relay only a fixed stage and reason.
                foreach(var line in workerError.Split('\n'))
                {
                    var parts=line.Trim().Split(' ');
                    if(parts is ["ADC_WINDOWS_COMMISSION_REFUSED",
                        "preflight" or "workspace" or "publish" or "verify-publication" or "provision" or "verify-commissioning",
                        "acl-readback" or "acl-protection" or "service-identity" or "package-verifier" or "operation-refused"])
                    {
                        Console.Error.WriteLine(string.Join(' ',parts));
                    }
                    if(parts is ["ADC_WINDOWS_PROVISION_LINE",var sourceLine]&&sourceLine.Length<=4&&
                        sourceLine.All(char.IsAsciiDigit)&&int.TryParse(sourceLine,out var lineNumber)&&lineNumber>0)
                    {
                        Console.Error.WriteLine($"ADC_WINDOWS_PROVISION_LINE {lineNumber}");
                    }
                }
            }
            if(child.ExitCode!=0&&args[0]=="stage")
            {
                foreach(var line in workerError.Split('\n'))
                {
                    var parts=line.Trim().Split(' ');
                    if(parts is ["ADC_WINDOWS_STAGE_REFUSED", "source-owner" or "source-acl" or
                        "destination-owner" or "destination-acl" or "input-pin" or "file-acl" or "input-exists" or "operation-refused"])
                    {
                        Console.Error.WriteLine(string.Join(' ',parts));
                        break;
                    }
                }
            }
            var expected=args[0] switch{
                "verify-release"=>"ADC_RELEASE_PACKAGES_VERIFIED "+commit,
                "upgrade-stage"=>"ADC_WINDOWS_EXCHANGE_PREPARED "+commit,
                "upgrade"=>(args[1]=="prepare-upgrade"?"ADC_TWO_VERSION_UPGRADE_PREPARED ":"ADC_TWO_VERSION_UPGRADE_COMMITTED ")+commit,
                "commission"=>"ADC_WINDOWS_SIGNED_COMMISSIONING_READY "+commit,
                "bind-scope"=>"ADC_WINDOWS_LICENSE_SCOPE_BOUND "+args[1],
                "authority"=>"ADC_WINDOWS_AUTHORITY_OPERATION_COMPLETE "+args[1]+
                    (args[1]=="persistence-import"?" "+args[2]:""),
                "stage"=>"ADC_WINDOWS_AUTHORITY_OPERATION_COMPLETE stage",
                "role"=>"ADC_WINDOWS_AUTHORITY_OPERATION_COMPLETE role-"+args[2]+" "+args[1],
                "migration"=>"ADC_WINDOWS_SIGNED_MIGRATION "+commit+" "+(args[1]=="prepare-migration"?"ADC_CUSTOMER_MIGRATION_PREPARED":"ADC_CUSTOMER_MIGRATION_COMMITTED"),
                "verify-reboot"=>"ADC_WINDOWS_SIGNED_REBOOT_VERIFIED "+commit,
                "verify-runtime"=>"ADC_WINDOWS_SIGNED_RUNTIME_VERIFIED "+commit+" "+args[1],
                _=>"ADC_WINDOWS_SIGNED_INSTALL_FINALIZED "+commit};
            if(args is ["upgrade","recover-upgrade" or "recover-upgrade-after-reboot",_,_,_])
            {
                var rollback="ADC_TWO_VERSION_UPGRADE_ROLLEDBACK "+commit;
                if(result.Split('\n').Any(line=>line.Trim()==rollback))expected=rollback;
            }
            if(args is ["migration","recover-migration",_,_])
            {
                var rollback="ADC_WINDOWS_SIGNED_MIGRATION "+commit+" ADC_CUSTOMER_MIGRATION_ROLLEDBACK";
                if(result.Split('\n').Any(line=>line.Trim()==rollback))expected=rollback;
            }
            if(args is ["upgrade","verify-upgrade-reboot",_,_,_])
            {
                var rows=result.Split('\n').Select(line=>line.Trim()).Where(line=>line.StartsWith("ADC_UPGRADE_POST_REBOOT_VERIFIED ",StringComparison.Ordinal)).ToArray();
                if(rows.Length!=1)throw new InvalidDataException("Missing signed upgrade reboot evidence.");
                var match=System.Text.RegularExpressions.Regex.Match(rows[0],@"\AADC_UPGRADE_POST_REBOOT_VERIFIED previous=([A-F0-9]{64}) current=([A-F0-9]{64}) "+commit+@"\z");
                if(!match.Success||match.Groups[1].Value==match.Groups[2].Value)throw new InvalidDataException("Distinct native boot identities required.");
                expected=rows[0];
            }
            if(args[0]=="verify-reboot")
            {
                var prefix=expected+" ADC_POST_REBOOT_VERIFIED previous=";
                var rows=result.Split('\n').Select(line=>line.Trim()).Where(line=>line.StartsWith(prefix,StringComparison.Ordinal)).ToArray();
                if(rows.Length!=1)throw new InvalidDataException("Missing signed reboot evidence.");
                var pair=rows[0][prefix.Length..].Split(" current=",StringSplitOptions.None);
                if(pair.Length!=2||pair.Any(x=>!Hex(x,64)||x!=x.ToUpperInvariant())||pair[0]==pair[1])
                    throw new InvalidDataException("Distinct operating-system boot identities required.");
                expected=rows[0];
            }
            // Preserve a verified rollback as a distinct non-success result.
            // The authenticated verifier already rechecked the signed worker.
            // All other refusal outcomes remain generic and fail closed.
            if(args is ["upgrade","upgrade",_,_,_]&&child.ExitCode==78&&
                result.Trim()=="ADC_TWO_VERSION_UPGRADE_ROLLEDBACK "+commit)
            {
                successMarker=result.Trim();
                // Do not invoke the success callback for a rolled-back upgrade.
                status=78;
            }
            else if(child.ExitCode!=0||!result.Split('\n').Any(line=>line.Trim()==expected))
                throw new InvalidOperationException("Signed setup operation refused or incomplete.");
            if(args is ["authority","license-scope"])
            {
                var rows=result.Split('\n').Select(line=>line.Trim()).Where(line=>line.StartsWith("ADC_CONTROLLER_LICENSE_SCOPE ",StringComparison.Ordinal)).ToArray();
                if(rows.Length!=1||!Hex(rows[0]["ADC_CONTROLLER_LICENSE_SCOPE ".Length..],64))
                    throw new InvalidDataException("Public scope evidence invalid.");
                expected=rows[0]+Environment.NewLine+expected;
            }
            if(successMarker is null)
            {
                successMarker=args[0]=="verify-release"?
                    "ADC_SETUP_EMBEDDED_RELEASE_VERIFIED "+commit+" "+verifier+" "+trust:expected;
                status=0;
            }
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
                    catch(Exception e){Console.Error.WriteLine("Setup cleanup incomplete: "+e.GetType().Name);status=78;successMarker=null;break;}
                }
            }
        }
        if(status==0)
        {
            Console.WriteLine(successMarker);
            completed?.Invoke(successMarker!);
        }
        else if(successMarker is not null&&args is ["upgrade","upgrade",_,_,_])
            Console.WriteLine(successMarker);
        return status;
    }
}
