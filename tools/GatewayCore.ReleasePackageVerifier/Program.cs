using System.Security.Cryptography;
using System.Diagnostics;
using GatewayCore.Gslb.Contracts;
using System.Text.Json;
using GatewayCore.Licensing;
using GatewayCore.ReleasePackageVerifier;

if (!((args.Length == 5 && args[0] is "verify-adc" or "verify-private-adc" or "verify-installed-adc" or "install-windows-adc" or "install-linux-adc" or "prepare-linux-exchange" or "prepare-windows-exchange") ||
      (args.Length == 6 && args[0] is "stage-adc" or "backup-installed-adc") ||
      (args.Length == 6 && args[0] is "select-adc" or "rollback-adc") ||
      (args.Length == 7 && args[0] is "exchange-linux-adc" or "exchange-windows-adc" or "verify-exchange-pair") ||
      (args.Length == 8 && args[0] == "run-upgrade-worker")))
{
    Console.Error.WriteLine("Usage: verify-adc <payload-directory> <source-commit> <trust-json> <trust-sha256>");
    Console.Error.WriteLine("       verify-installed-adc <fixed-Windows-install-directory> <source-commit> <trust-json> <trust-sha256>");
    Console.Error.WriteLine("       install-windows-adc <private-extracted-payload> <source-commit> <trust-json> <trust-sha256>");
    Console.Error.WriteLine("       install-linux-adc <private-extracted-payload> <source-commit> <trust-json> <trust-sha256>");
    Console.Error.WriteLine("       stage-adc <payload-directory> <source-commit> <trust-json> <trust-sha256> <private-stage-parent>");
    Console.Error.WriteLine("       backup-installed-adc <fixed-install-directory> <source-commit> <trust-json> <trust-sha256> <private-stage-parent>");
    Console.Error.WriteLine("       select-adc|rollback-adc <private-store> <target-commit> <trust-json> <trust-sha256> <expected-current-or-none>");
    Console.Error.WriteLine("       prepare-linux-exchange <private-payload> <target-commit> <trust-json> <trust-sha256>");
    Console.Error.WriteLine("       exchange-linux-adc <fixed-install-root> <target-commit> <trust-json> <trust-sha256> <expected-current-commit> <slot-commit>");
    Console.Error.WriteLine("       prepare-windows-exchange <private-payload> <target-commit> <trust-json> <trust-sha256>");
    Console.Error.WriteLine("       exchange-windows-adc <fixed-install-root> <target-commit> <trust-json> <trust-sha256> <expected-current-commit> <slot-commit>");
    Console.Error.WriteLine("       verify-exchange-pair <fixed-install-root> <target-commit> <trust-json> <trust-sha256> <previous-commit> <slot-commit>");
    Console.Error.WriteLine("       run-upgrade-worker <private-detached-payload> <target-source> <trust-json> <trust-sha256> <prepare-upgrade|upgrade|recover-upgrade> <policy> <policy-sha256>");
    return 64;
}

var installRoot = args[1];
var commit = args[2];
var trustFile = args[3];
var trustSha256 = args[4];

try
{
    if (commit.Length != 40 || commit.Any(c => c is not (>= 'a' and <= 'f' or >= '0' and <= '9')) ||
        trustSha256.Length != 64 || trustSha256.Any(c => !char.IsAsciiHexDigit(c)))
        throw new ArgumentException("Invalid source commit or release trust digest.");

    var root = Path.GetFullPath(installRoot);
    var trustPath = Path.GetFullPath(trustFile);
    var relative = Path.GetRelativePath(root, trustPath);
    if (!Path.IsPathFullyQualified(relative) &&
        !relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal))
        throw new InvalidDataException("Release trust must be outside the payload directory.");

    // The fixed Windows install name can be temporarily absent after the
    // first durable rename. The exchange implementation validates the exact
    // fixed root and all remaining paths under its protected parent.
    if ((args[0] is "exchange-windows-adc" or "verify-exchange-pair") && OperatingSystem.IsWindows() && !Path.Exists(root))
        RejectLinkedPath(Path.GetDirectoryName(root) ?? throw new InvalidDataException("Missing exchange parent."));
    else RejectLinkedPath(root);
    RejectLinkedPath(trustPath);
    var attributes = File.GetAttributes(trustPath);
    if ((attributes & FileAttributes.Directory) != 0)
        throw new InvalidDataException("Expected a release trust file.");
    using var input = new FileStream(trustPath, FileMode.Open, FileAccess.Read, FileShare.Read);
    if (input.Length is < 1 or > 16384)
        throw new InvalidDataException("Invalid release trust size.");
    var bytes = new byte[(int)input.Length];
    input.ReadExactly(bytes);
    if (input.ReadByte() != -1 ||
        !CryptographicOperations.FixedTimeEquals(SHA256.HashData(bytes), Convert.FromHexString(trustSha256)))
        throw new CryptographicException("Release trust digest mismatch.");

    using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 2 });
    var keys = new Dictionary<string, byte[]>(StringComparer.Ordinal);
    foreach (var entry in document.RootElement.EnumerateObject())
    {
        if (keys.Count == 16 || !keys.TryAdd(entry.Name, entry.Value.GetBytesFromBase64()))
            throw new InvalidDataException("Invalid or duplicate release trust key.");
    }
    var verifier = new ReleaseIntegrityVerifier(keys);
    var executable = OperatingSystem.IsWindows() ? ".exe" : "";
    if (args[0] is "stage-adc" or "backup-installed-adc")
    {
        var parent = Path.GetFullPath(args[5]);
        var backup = args[0] == "backup-installed-adc";
        PackageStage.Publish(root, parent, commit, directory => VerifyPayload(directory), installedSource: backup);
        Console.WriteLine((backup ? "ADC_INSTALLED_RELEASE_BACKED_UP " : "ADC_RELEASE_PACKAGES_STAGED ") + commit);
    }
    else if (args[0] == "install-windows-adc")
    {
        if (!OperatingSystem.IsWindows()) throw new InvalidDataException("Windows package publication required.");
        PackageStage.InstallWindows(root, directory => VerifyPayload(directory));
        Console.WriteLine("ADC_WINDOWS_RELEASE_INSTALLED " + commit);
    }
    else if (args[0] == "install-linux-adc")
    {
        if (!OperatingSystem.IsLinux()) throw new InvalidDataException("Linux package publication required.");
        PackageStage.InstallLinux(root, directory => VerifyPayload(directory));
        Console.WriteLine("ADC_LINUX_RELEASE_INSTALLED " + commit);
    }
    else if (args[0] == "run-upgrade-worker")
    {
        // This executable itself must be independently authenticated before
        // launch. Authenticate the detached worker before executing any of
        // its code; never run an apphost from the tree being exchanged.
        if(args[5] is not ("prepare-upgrade" or "upgrade" or "recover-upgrade" or "verify-upgrade-reboot" or "recover-upgrade-after-reboot")||
            args[7].Length!=64||args[7].Any(c=>!char.IsAsciiHexDigit(c)))
            throw new InvalidDataException("Explicit upgrade operation and independent policy pin required.");
        var fixedParent=OperatingSystem.IsWindows()?Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"GatewayCore"):"/opt/gatewaycore";
        var comparison=OperatingSystem.IsWindows()?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal;
        static bool Within(string parent,string child,StringComparison comparison)=>string.Equals(parent,child,comparison)||
            child.StartsWith(Path.TrimEndingDirectorySeparator(parent)+Path.DirectorySeparatorChar,comparison);
        if(Within(fixedParent,root,comparison)||Within(root,fixedParent,comparison))
            throw new InvalidDataException("Detached worker must be outside the installation tree.");
        if(OperatingSystem.IsWindows())
        {
            using var identity=System.Security.Principal.WindowsIdentity.GetCurrent();
            if(!new System.Security.Principal.WindowsPrincipal(identity).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator))
                throw new UnauthorizedAccessException("Elevated permanent controller identity required.");
        }
        else if(!OperatingSystem.IsLinux())throw new PlatformNotSupportedException();
        var policy=Path.GetFullPath(args[6]);
        if(!Path.IsPathFullyQualified(args[6])||Within(root,policy,comparison)||Within(fixedParent,policy,comparison))
            throw new InvalidDataException("External protected upgrade policy required.");
        PackageStage.RequirePrivateDirectory(root,false);
        PackageStage.VerifyProtectedTree(root);
        VerifyPayload(root);
        PackageStage.RequirePrivateDirectory(Path.GetDirectoryName(policy)!,false);
        using(var policyStream=PrivateKeyFileSecurity.OpenPrivateFileRead(policy,"ADC upgrade policy",requireSingleLink:true))
        {
            if(policyStream.Length<1||policyStream.Length>262144||
                !CryptographicOperations.FixedTimeEquals(SHA256.HashData(policyStream),Convert.FromHexString(args[7])))
                throw new InvalidDataException("Independent upgrade policy digest mismatch.");
        }
        var gateway=Path.Combine(root,"gateway");
        var info=new ProcessStartInfo(Path.Combine(gateway,"GatewayCoreYarp"+executable))
            {UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=gateway,RedirectStandardOutput=true,RedirectStandardError=true};
        info.Environment.Clear();
        if(OperatingSystem.IsWindows())
        {
            foreach(var key in new[]{"SystemRoot","WINDIR","SystemDrive","USERPROFILE","LOCALAPPDATA","APPDATA","USERDOMAIN","USERNAME","ProgramFiles","ProgramData"})
                if(Environment.GetEnvironmentVariable(key) is {} value)info.Environment[key]=value;
            info.Environment["PATH"]=Environment.SystemDirectory;
            info.Environment["YARP_CONTROL_PLANE_DIR"]=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"GatewayCoreADC","controller");
        }
        else
        {
            // The worker also independently enforces root and commissioned
            // controller ownership before opening any authority.
            info.Environment["PATH"]="/usr/sbin:/usr/bin:/sbin:/bin";
            info.Environment["HOME"]="/root";
            info.Environment["YARP_CONTROL_PLANE_DIR"]="/var/lib/gatewaycore-adc/controller";
        }
        foreach(var arg in new[]{"--adc-controller",args[5],policy,args[7].ToUpperInvariant()})info.ArgumentList.Add(arg);
        using var child=Process.Start(info)??throw new InvalidOperationException("Detached worker unavailable.");
        var output=BoundedProcessOutput.ReadAsync(child.StandardOutput,8192);
        var error=BoundedProcessOutput.ReadAsync(child.StandardError,65536);
        using var deadline=new CancellationTokenSource(TimeSpan.FromMinutes(30));
        try{child.WaitForExitAsync(deadline.Token).GetAwaiter().GetResult();Task.WhenAll(output,error).WaitAsync(deadline.Token).GetAwaiter().GetResult();}
        catch(OperationCanceledException){if(!child.HasExited){child.Kill(true);child.WaitForExit();}throw new InvalidOperationException("Upgrade interrupted; recover the original intent.");}
        var stdout=output.GetAwaiter().GetResult();
        var stderr=error.GetAwaiter().GetResult();
        // Forward only enumerated, non-sensitive stage names, never
        // unfiltered detached worker stderr or policy contents.
        foreach(var line in stderr.Text.Split('\n').Select(x=>x.Trim()))
            if(line is "ADC_UPGRADE_STAGE policy" or "ADC_UPGRADE_STAGE storage" or "ADC_UPGRADE_STAGE runtime" or "ADC_UPGRADE_STAGE authority" or "ADC_UPGRADE_STAGE history" or "ADC_UPGRADE_STAGE grant" or "ADC_UPGRADE_STAGE verify-pair" or "ADC_UPGRADE_STAGE observe-previous" or "ADC_UPGRADE_STAGE validate-candidate" or "ADC_UPGRADE_STAGE prepare-backup" or "ADC_UPGRADE_STAGE runtime-worker-path" or "ADC_UPGRADE_STAGE runtime-worker-acl" or "ADC_UPGRADE_STAGE runtime-authority-path" or "ADC_UPGRADE_STAGE runtime-service-pins" or "ADC_UPGRADE_STAGE runtime-ready" or "ADC_UPGRADE_STAGE grant-snapshot-mismatch" or "ADC_UPGRADE_STAGE grant-sequence-mismatch" or "ADC_UPGRADE_STAGE grant-window-refused" or "ADC_UPGRADE_STAGE grant-window-low" or "ADC_UPGRADE_STAGE grant-signature-refused" or "ADC_UPGRADE_STAGE history-upgrade-receipt" or "ADC_UPGRADE_STAGE history-deployment-receipt" or "ADC_UPGRADE_STAGE history-baseline-refused" or "ADC_UPGRADE_STAGE prepared-archive" or "ADC_UPGRADE_STAGE dispatch-grant" or "ADC_UPGRADE_STAGE dispatch-pair" or "ADC_UPGRADE_STAGE dispatch-candidate" or "ADC_UPGRADE_STAGE dispatch-fence" or "ADC_UPGRADE_STAGE dispatch-fence-held" or "ADC_UPGRADE_STAGE fenced-grant" or "ADC_UPGRADE_STAGE transaction-run" or "ADC_UPGRADE_STAGE transaction-reconcile" or "ADC_UPGRADE_STAGE transaction-fence-release" or "ADC_UPGRADE_STAGE apply-stop" or "ADC_UPGRADE_STAGE apply-exchange" or "ADC_UPGRADE_STAGE apply-configuration" or "ADC_UPGRADE_STAGE apply-start" or "ADC_UPGRADE_STAGE transaction-observe-before" or "ADC_UPGRADE_STAGE transaction-save-prepared" or "ADC_UPGRADE_STAGE transaction-observe-target" or "ADC_UPGRADE_STAGE transaction-compensate" or "ADC_UPGRADE_STAGE observe-services" or "ADC_UPGRADE_STAGE observe-inventory" or "ADC_UPGRADE_STAGE observe-config" or "ADC_UPGRADE_STAGE observe-readiness" or "ADC_UPGRADE_STAGE observe-final-inventory" or "ADC_UPGRADE_STAGE transaction-fence-released" or "ADC_UPGRADE_STAGE transaction-completion-recovery" or "ADC_UPGRADE_STAGE verifier-worker-output-refused" or "ADC_UPGRADE_STAGE verifier-worker-marker-refused" or "ADC_UPGRADE_STAGE verifier-post-tree" or "ADC_UPGRADE_STAGE verifier-post-inventory" or "ADC_UPGRADE_STAGE verifier-terminal-confirmed")
                Console.Error.WriteLine(line);
        if(stderr.Truncated)Console.Error.WriteLine("ADC_UPGRADE_STAGE verifier-worker-diagnostics-truncated");
        var marker=stdout.Text.Trim();
        var rolledBack=args[5]=="upgrade"&&child.ExitCode==78&&marker=="ADC_TWO_VERSION_UPGRADE_ROLLEDBACK";
        if((child.ExitCode!=0&&!rolledBack)||stdout.Truncated)
        {
            Console.Error.WriteLine("ADC_UPGRADE_STAGE verifier-worker-output-refused");
            throw new InvalidOperationException("Detached upgrade worker refused or incomplete.");
        }
        if(args[5]=="verify-upgrade-reboot")
        {
            var match=System.Text.RegularExpressions.Regex.Match(marker,
                @"\AADC_UPGRADE_POST_REBOOT_VERIFIED previous=([A-F0-9]{64}) current=([A-F0-9]{64})\z");
            if(!match.Success||match.Groups[1].Value==match.Groups[2].Value)
                throw new InvalidDataException("Distinct boot-bound signed upgrade proof required.");
        }
        else if(args[5]=="prepare-upgrade"?marker!="ADC_TWO_VERSION_UPGRADE_PREPARED":
            args[5]=="upgrade"?marker!=(rolledBack?"ADC_TWO_VERSION_UPGRADE_ROLLEDBACK":"ADC_TWO_VERSION_UPGRADE_COMMITTED"):
            marker is not ("ADC_TWO_VERSION_UPGRADE_COMMITTED" or "ADC_TWO_VERSION_UPGRADE_ROLLEDBACK"))
        {
            Console.Error.WriteLine("ADC_UPGRADE_STAGE verifier-worker-marker-refused");
            throw new InvalidDataException("Exact detached worker terminal evidence required.");
        }
        Console.Error.WriteLine("ADC_UPGRADE_STAGE verifier-post-tree");
        PackageStage.VerifyProtectedTree(root);
        Console.Error.WriteLine("ADC_UPGRADE_STAGE verifier-post-inventory");
        VerifyPayload(root);
        Console.Error.WriteLine("ADC_UPGRADE_STAGE verifier-terminal-confirmed");
        Console.WriteLine(marker+" "+commit);
        if(rolledBack)return 78;
    }
    else if (args[0] == "verify-exchange-pair")
    {
        var previous=args[5];
        var slotCommit=args[6];
        if(previous.Length!=40||previous.Any(c=>c is not (>= 'a' and <= 'f' or >= '0' and <= '9'))||
            previous==commit||slotCommit!=commit)
            throw new InvalidDataException("Exact target and previous exchange pair required.");
        var windows=OperatingSystem.IsWindows();
        var fixedRoot=windows?Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"GatewayCore","ADC"):PackageStage.LinuxInstallRoot;
        if(!windows&&!OperatingSystem.IsLinux()||!string.Equals(root,fixedRoot,windows?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal))
            throw new InvalidDataException("Fixed exchange root required.");
        var parent=Path.GetDirectoryName(root)!;
        var paths=new List<string>{root,Path.Combine(parent,".adc-exchange-"+slotCommit)};
        if(windows)paths.Add(Path.Combine(parent,".adc-exchange-holding-"+slotCommit));
        var actual=new List<string>();
        foreach(var path in paths)
        {
            if(new DirectoryInfo(path).LinkTarget is not null||File.Exists(path))throw new InvalidDataException("Linked or invalid exchange path.");
            if(!Directory.Exists(path))continue;
            RejectLinkedPath(path);
            if(OperatingSystem.IsWindows())PackageStage.VerifyInstalledWindowsTree(path);
            else if(OperatingSystem.IsLinux())PackageStage.VerifyInstalledLinuxTree(path);
            actual.Add(path);
        }
        if(actual.Count!=2)throw new InvalidDataException("Exactly two complete exchange inventories required.");
        bool Matches(string path,string source)
        {
            try{VerifyPayload(path,source);return true;}
            catch(Exception e) when(e is InvalidDataException or IOException or CryptographicException or ArgumentException or InvalidOperationException){return false;}
        }
        if(Matches(actual[0],previous))VerifyPayload(actual[1],commit);
        else {VerifyPayload(actual[0],commit);VerifyPayload(actual[1],previous);}
        Console.WriteLine("ADC_EXCHANGE_PAIR_VERIFIED "+previous+" "+commit);
    }
    else if (args[0] == "prepare-windows-exchange")
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        WindowsPackageExchange.Prepare(root, commit, directory => VerifyPayload(directory));
        Console.WriteLine("ADC_WINDOWS_EXCHANGE_PREPARED " + commit);
    }
    else if (args[0] == "exchange-windows-adc")
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        WindowsPackageExchange.Exchange(root, commit, args[5], args[6], (directory, source) => VerifyPayload(directory, source));
        Console.WriteLine("ADC_WINDOWS_BINARY_EXCHANGE_COMMITTED " + commit);
    }
    else if (args[0] == "prepare-linux-exchange")
    {
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        LinuxPackageExchange.Prepare(root, commit, directory => VerifyPayload(directory));
        Console.WriteLine("ADC_LINUX_EXCHANGE_PREPARED " + commit);
    }
    else if (args[0] == "exchange-linux-adc")
    {
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        LinuxPackageExchange.Exchange(root, commit, args[5], args[6], (directory, source) => VerifyPayload(directory, source));
        Console.WriteLine("ADC_LINUX_BINARY_EXCHANGE_COMMITTED " + commit);
    }
    else if (args[0] is "select-adc" or "rollback-adc")
    {
        PackageSelection.Apply(root, commit, trustSha256.ToUpperInvariant(), args[5], args[0] == "rollback-adc",
            (directory, source) => VerifyPayload(directory, source));
        Console.WriteLine("ADC_RELEASE_SELECTION_COMMITTED " + commit);
    }
    else
    {
        if (args[0] == "verify-installed-adc")
        {
            if (OperatingSystem.IsWindows())
            {
                var fixedRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "GatewayCore", "ADC");
                if (!string.Equals(root, fixedRoot, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("Unexpected installed package path.");
                PackageStage.VerifyInstalledWindowsTree(root);
            }
            else if (OperatingSystem.IsLinux())
            {
                if (root != PackageStage.LinuxInstallRoot) throw new InvalidDataException("Unexpected installed package path.");
                PackageStage.VerifyInstalledLinuxTree(root);
            }
            else throw new PlatformNotSupportedException();
        }
        if(args[0]=="verify-private-adc")
        {
            PackageStage.RequirePrivateDirectory(root,false);
            PackageStage.VerifyProtectedTree(root);
        }
        VerifyPayload(root);
        Console.WriteLine("ADC_RELEASE_PACKAGES_VERIFIED " + commit);
    }
    return 0;

    void VerifyPayload(string payloadRoot, string? expectedCommit = null)
    {
        var entries = Directory.EnumerateFileSystemEntries(payloadRoot)
            .Select(x => Path.GetFileName(x)).OrderBy(x => x, StringComparer.Ordinal).ToArray();
        if (!entries.SequenceEqual(new[] {"gateway", "l4"}, StringComparer.Ordinal))
            throw new InvalidDataException("Expected exactly the two signed engine directories.");
        var gatewayLegacy=VerifyRole(payloadRoot, "gateway", "GatewayCoreYarp", expectedCommit ?? commit);
        var l4Legacy=VerifyRole(payloadRoot, "l4", "L4Proxy", expectedCommit ?? commit);
        if(gatewayLegacy!=l4Legacy)
            throw new ReleaseProfileException("mixed-managed-profiles");
    }

    bool VerifyRole(string payloadRoot, string role, string entryPoint, string expectedCommit)
    {
        var package = Path.Combine(payloadRoot, role);
        verifier.Verify(package, expectedCommit, out var manifestSha256);
        var standaloneMarker=Path.Combine(package,ReleaseIntegrityVerifier.StandaloneProfileName);
        if(Path.Exists(standaloneMarker)||new FileInfo(standaloneMarker).LinkTarget is not null)
            throw new ReleaseProfileException("standalone-marker");
        if (!File.Exists(Path.Combine(package, entryPoint + executable)) ||
            !File.Exists(Path.Combine(package, entryPoint + ".dll")))
            throw new InvalidDataException("Release inventory lacks the expected engine entry points.");
        return ReleaseProfileMetadata.RequireManaged(Path.Combine(package,entryPoint+".dll"),expectedCommit,role,manifestSha256);
    }
}
catch (ReleaseProfileException error)
{
    Console.Error.WriteLine("ADC_RELEASE_PROFILE_REFUSED "+error.Reason);
    return 78;
}
catch (Exception error) when (error is InvalidDataException or IOException or UnauthorizedAccessException or CryptographicException
    or JsonException or ArgumentException or FormatException or BadImageFormatException or InvalidOperationException or PlatformNotSupportedException or System.ComponentModel.Win32Exception)
{
    Console.Error.WriteLine("ADC release package verification failed: " + error.GetType().Name);
    return 78;
}

static void RejectLinkedPath(string path)
{
    for (string? current = path; current is not null; current = Path.GetDirectoryName(current))
    {
        if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
            throw new InvalidDataException("Linked release paths are forbidden.");
    }
}
