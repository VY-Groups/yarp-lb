"""Verify signed commercial engine inventories using disposable keys."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile


def dotnet(*arguments, expected_status=0):
    result = subprocess.run(
        ["dotnet", *map(str, arguments)], capture_output=True, text=True, timeout=420
    )
    if result.returncode != expected_status:
        raise RuntimeError(
            f"dotnet returned {result.returncode}, expected {expected_status}\n"
            f"{result.stdout[-8000:]}\n{result.stderr[-3000:]}"
        )
    return result.stdout.strip()


if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
    raise SystemExit("Disposable GitHub-hosted runner required.")

source = os.environ["GITHUB_SHA"]
wrong_source = ("1" if source.startswith("0") else "0") + source[1:]
with tempfile.TemporaryDirectory(prefix="adc-release-ci-") as directory:
    root = Path(directory)
    def private_windows(path):
        # Create the same private DACL expected from an authenticated installer.
        script = """
$ErrorActionPreference='Stop'
$p=$env:GC_ADC_TEST_PRIVATE_DIRECTORY
$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
$acl=[Security.AccessControl.DirectorySecurity]::new()
$acl.SetOwner($sid)
$acl.SetAccessRuleProtection($true,$false)
foreach($id in @($sid,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'),[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))) {
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($id,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
}
Import-Module Microsoft.PowerShell.Security -ErrorAction Stop
Set-Acl -LiteralPath $p -AclObject $acl
$actual=Get-Acl -LiteralPath $p
# Windows may add the auto-inherited (AI) descriptor flag when applying
# a protected DACL. Compare actual ordered ACE bytes, owner and protection,
# rather than SDDL text; do not ignore any access rule or inheritance flag.
$expectedRaw=[Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(),0)
$observedRaw=[Security.AccessControl.RawSecurityDescriptor]::new($actual.GetSecurityDescriptorBinaryForm(),0)
$expectedDacl=$expectedRaw.DiscretionaryAcl
$observedDacl=$observedRaw.DiscretionaryAcl
if ($null -eq $expectedDacl -or $null -eq $observedDacl) { throw 'Missing staging DACL' }
$expectedBytes=New-Object byte[] $expectedDacl.BinaryLength
$observedBytes=New-Object byte[] $observedDacl.BinaryLength
$expectedDacl.GetBinaryForm($expectedBytes,0)
$observedDacl.GetBinaryForm($observedBytes,0)
# 0x0400 is SE_DACL_AUTO_INHERITED. All other control flags must match
# for the DACL itself (SACL/group/defaulted-owner flags are not DACL flags).
$daclFlags=0x110c
if (-not $actual.AreAccessRulesProtected -or
    $observedRaw.Owner.Value -ne $sid.Value -or
    ([int]$expectedRaw.ControlFlags -band $daclFlags) -ne ([int]$observedRaw.ControlFlags -band $daclFlags) -or
    [Convert]::ToBase64String($expectedBytes) -cne [Convert]::ToBase64String($observedBytes)) {
    throw 'Private staging ACL readback differs'
}
"""
        # The workflow runs under PowerShell 7. Do not let its inherited
        # PSModulePath contaminate Windows PowerShell 5.1 module loading.
        legacy = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0"
        legacy_env = dict(os.environ, GC_ADC_TEST_PRIVATE_DIRECTORY=str(path))
        legacy_env["PSModulePath"] = os.pathsep.join([
            str(legacy / "Modules"),
            str(Path(os.environ["ProgramFiles"]) / "WindowsPowerShell/Modules"),
        ])
        subprocess.run([str(legacy / "powershell.exe"),"-NoProfile","-NonInteractive","-Command",script],
                       env=legacy_env,check=True,timeout=30)
    if os.name == "nt":
        private_windows(root)
    fixture = root / "fixture" / "OfflineLicensing.dll"
    verifier = root / "verifier" / "GatewayCore.ReleasePackageVerifier.dll"
    dotnet("build", "tests/OfflineLicensing/OfflineLicensing.csproj", "-c", "Release", "-o", fixture.parent)
    dotnet("build", "tools/GatewayCore.ReleasePackageVerifier/GatewayCore.ReleasePackageVerifier.csproj",
           "-c", "Release", "-o", verifier.parent)
    release_keys = root / "release"
    entitlement_keys = root / "entitlements"
    dotnet(fixture, "--ci-release-key", release_keys)
    dotnet(fixture, "--ci-engine-key", entitlement_keys)
    trust = release_keys / "release-trust.json"
    pin = hashlib.sha256(trust.read_bytes()).hexdigest()
    payload = root / "payload"
    gateway, l4 = payload / "gateway", payload / "l4"
    properties = [
        "-p:GatewayCoreCommercial=true",
        "-p:GatewayCoreReleasePackage=true",
        f"-p:GatewayCoreTrustFile={entitlement_keys / 'trust.json'}",
        f"-p:GatewayCoreReleaseTrustFile={trust}",
        f"-p:GatewayCoreReleaseSourceCommit={source}",
        "-p:UseAppHost=true",
    ]
    for project, output in (
        ("control-center/GatewayCoreYarp.csproj", gateway),
        ("engines/L4/L4Proxy.csproj", l4),
    ):
        dotnet("publish", project, "-c", "Release", "-o", output, *properties)
        dotnet(fixture, "--ci-release-manifest", release_keys, output, source)

    def verify(commit=source, digest=pin, status=0):
        output = dotnet(verifier, "verify-adc", payload, commit, trust, digest, expected_status=status)
        expected = "ADC_RELEASE_PACKAGES_VERIFIED " + source if status == 0 else ""
        if output != expected:
            raise RuntimeError(f"Unexpected verifier output: {output!r}")

    verify()
    verify(commit=wrong_source, status=78)
    wrong_pin = ("1" if pin.startswith("0") else "0") + pin[1:]
    verify(digest=wrong_pin, status=78)

    binary = l4 / ("L4Proxy.exe" if os.name == "nt" else "L4Proxy")
    original = binary.read_bytes()
    binary.write_bytes(bytes([original[0] ^ 1]) + original[1:])
    verify(status=78)
    binary.write_bytes(original)

    manifest = gateway / "gatewaycore.integrity"
    original = manifest.read_bytes()
    manifest.write_bytes(b"invalid signature")
    verify(status=78)
    manifest.write_bytes(original)

    unexpected = gateway / "unexpected.dll"
    unexpected.write_bytes(b"unexpected payload")
    verify(status=78)
    unexpected.unlink()
    verify()
    print("PASS: both signed commercial inventories, source and trust pins, modified binary, invalid manifest and extra file.")
    # Stage real, signed packages without ever running candidate executables.
    # Extraction is private and no other identity may modify its contents.
    stage_parent = root / "stage"
    stage_parent.mkdir(mode=0o700)
    if os.name == "nt":
        private_windows(stage_parent)
    else:
        payload.chmod(0o700)
        for entry in payload.rglob("*"):
            entry.chmod(0o700 if entry.is_dir() or entry.name in ("GatewayCoreYarp","L4Proxy") else 0o600)
    candidate = stage_parent / ("candidate-" + source)
    def stage(digest=pin,status=0):
        output=dotnet(verifier,"stage-adc",payload,source,trust,digest,stage_parent,expected_status=status)
        expected="ADC_RELEASE_PACKAGES_STAGED "+source if status==0 else ""
        if output!=expected: raise RuntimeError("Unexpected staging output")
    stage(digest=wrong_pin,status=78)
    assert not list(stage_parent.iterdir())
    unexpected.write_bytes(b"unexpected payload")
    if os.name!="nt": unexpected.chmod(0o600)
    stage(status=78)
    assert not list(stage_parent.iterdir())
    unexpected.unlink()
    stage()
    assert candidate.is_dir()
    assert dotnet(verifier,"verify-adc",candidate,source,trust,pin)=="ADC_RELEASE_PACKAGES_VERIFIED "+source
    staged_manifest=(candidate/"gateway/gatewaycore.integrity").read_bytes()
    stage(status=78)
    assert (candidate/"gateway/gatewaycore.integrity").read_bytes()==staged_manifest
    assert list(stage_parent.iterdir())==[candidate]
    if os.name!="nt":
        assert candidate.stat().st_mode & 0o077 == 0
        assert all(entry.stat().st_mode & 0o077 == 0 for entry in candidate.rglob("*"))
    print("PASS: protected staging, invalid candidate refusal, exact signed readback and no overwrite.")
    # Exercise actual package transaction with two independently signed
    # complete inventories, not synthetic version markers.
    import json
    receipt=stage_parent/"release-selection.json"
    def select(action,target,expected,status=0,digest=pin):
        output=dotnet(verifier,action,stage_parent,target,trust,digest,expected,expected_status=status)
        if output!=("ADC_RELEASE_SELECTION_COMMITTED "+target if status==0 else ""):
            raise RuntimeError("Unexpected package selection result")
    select("select-adc",source,"none",78,wrong_pin)
    assert not receipt.exists()
    select("select-adc",source,"none")
    first=receipt.read_bytes()
    assert json.loads(first)["current"]==source
    select("select-adc",source,"none")
    assert receipt.read_bytes()==first
    # Re-sign both exact inventories for a second source. The payload bytes
    # are deliberately distinct from their manifest; both signatures are real.
    for package in (gateway,l4):
        (package/"gatewaycore.integrity").unlink()
        dotnet(fixture,"--ci-release-manifest",release_keys,package,wrong_source)
    dotnet(verifier,"stage-adc",payload,wrong_source,trust,pin,stage_parent)
    next_candidate=stage_parent/("candidate-"+wrong_source)
    tampered=next_candidate/"l4"/binary.name
    saved=tampered.read_bytes()
    tampered.write_bytes(b"invalid executable")
    select("select-adc",wrong_source,source,78)
    assert receipt.read_bytes()==first
    tampered.write_bytes(saved)
    select("select-adc",wrong_source,"none",78)
    assert receipt.read_bytes()==first
    select("select-adc",wrong_source,source)
    second=receipt.read_bytes()
    row=json.loads(second)
    assert row["generation"]==2 and row["current"]==wrong_source and row["previous"]==source
    select("select-adc",wrong_source,source)
    assert receipt.read_bytes()==second
    select("rollback-adc",source,wrong_source)
    restored=receipt.read_bytes()
    row=json.loads(restored)
    assert row["generation"]==3 and row["current"]==source and row["previous"] is None
    select("rollback-adc",source,wrong_source)
    assert receipt.read_bytes()==restored
    select("rollback-adc",wrong_source,source,78)
    assert receipt.read_bytes()==restored
    assert (candidate/"gateway/gatewaycore.integrity").read_bytes()==staged_manifest
    assert next_candidate.is_dir()
    print("PASS: verified package selection, stale-state refusal, tamper refusal, durable upgrade and rollback, idempotent replay.")



    if os.name=="nt":
        # Disposable Windows fixed-path exchange; never execute either payload.
        import shutil
        fixed=Path(os.environ["ProgramFiles"])/"GatewayCore"
        installed=fixed/"ADC"
        slot=fixed/(".adc-exchange-"+wrong_source)
        holding=fixed/(".adc-exchange-holding-"+wrong_source)
        names=("GatewayCoreYarp","GatewayCoreL4")
        sc=str(Path(os.environ["SystemRoot"])/"System32/sc.exe")
        if fixed.exists() or fixed.is_symlink():
            raise RuntimeError("Existing Windows installation refused")
        for name in names:
            if subprocess.run([sc,"query",name],capture_output=True).returncode!=1060:
                raise RuntimeError("Existing Windows service refused")
        created=[]
        def service(*args):
            subprocess.run([sc,*args],check=True,capture_output=True,timeout=30)
        def verify_installed(commit):
            assert dotnet(verifier,"verify-installed-adc",installed,commit,trust,pin)=="ADC_RELEASE_PACKAGES_VERIFIED "+commit
        def swap(target,current,status=0):
            result=dotnet(verifier,"exchange-windows-adc",installed,target,trust,pin,current,wrong_source,expected_status=status)
            assert result==("ADC_WINDOWS_BINARY_EXCHANGE_COMMITTED "+target if status==0 else "")
        try:
            assert dotnet(verifier,"install-windows-adc",candidate,source,trust,pin)=="ADC_WINDOWS_RELEASE_INSTALLED "+source
            for name,binary in zip(names,(installed/"gateway/GatewayCoreYarp.exe",installed/"l4/L4Proxy.exe")):
                service("create",name,"binPath=",str(binary),"start=","disabled")
                created.append(name)
            assert dotnet(verifier,"prepare-windows-exchange",next_candidate,wrong_source,trust,pin)=="ADC_WINDOWS_EXCHANGE_PREPARED "+wrong_source
            def pair():
                assert dotnet(verifier,"verify-exchange-pair",installed,wrong_source,trust,pin,source,wrong_source)=="ADC_EXCHANGE_PAIR_VERIFIED "+source+" "+wrong_source
            pair()
            service("config",names[0],"start=","demand")
            swap(wrong_source,source,78)
            verify_installed(source)
            service("config",names[0],"start=","disabled")
            swap(wrong_source,source)
            verify_installed(wrong_source)
            swap(wrong_source,source)
            swap(source,wrong_source)
            verify_installed(source)
            # Directly restore the old release from both interrupted forward
            # checkpoints without completing a candidate activation.
            installed.rename(holding)
            pair()
            swap(source,wrong_source)
            verify_installed(source)
            installed.rename(holding)
            slot.rename(installed)
            pair()
            swap(source,wrong_source)
            verify_installed(source)
            pair()
            # Simulate the two exact interrupted rename checkpoints on the
            # disposable stopped host; recovery must use the same signed pair.
            installed.rename(holding)
            swap(wrong_source,source)
            verify_installed(wrong_source)
            installed.rename(holding)
            slot.rename(installed)
            swap(source,wrong_source)
            verify_installed(source)
            swap(source,wrong_source)
            assert slot.is_dir() and not holding.exists()
            print("ADC_SIGNED_WINDOWS_BINARY_EXCHANGE_RECOVERY_ROLLBACK_PASS")
        finally:
            for name in created:service("delete",name)
            if fixed.exists():shutil.rmtree(fixed)

    if os.name!="nt":
        # Real fixed-path binary exchange on the disposable VM. Both release
        # manifests are signed; neither candidate is executed in this test.
        # No production state is created and no running service is stopped.
        import shutil
        from pathlib import Path
        sudo=["sudo","--"]
        fixed=Path("/opt/gatewaycore")
        if fixed.exists() or fixed.is_symlink():
            raise RuntimeError("Existing GatewayCore installation refused")
        units=["gatewaycore-yarp.service","gatewaycore-l4.service"]
        for unit in units:
            state=subprocess.run(["systemctl","show",unit,"--property=LoadState","--value"],capture_output=True,text=True)
            if state.stdout.strip()!="not-found":
                raise RuntimeError("Existing GatewayCore service refused")
        # Hosted Ubuntu images can give the runner ownership of /opt.
        # Establish the same protected disposable installation boundary as
        # commercial_controller.py. Never change production validation.
        opt=Path("/opt")
        if opt.is_symlink() or not opt.is_dir():
            raise RuntimeError("Unexpected hosted installation parent")
        before=opt.stat()
        private=Path(subprocess.check_output(sudo+["mktemp","-d","/root/adc-exchange-ci.XXXXXXXX"],text=True).strip())
        masked=[]
        def root_verifier(*args,status=0):
            result=subprocess.run(sudo+[shutil.which("dotnet"),str(private/"verifier"/verifier.name),*map(str,args)],capture_output=True,text=True,timeout=180)
            if result.returncode!=status:
                raise RuntimeError("Unexpected fixed binary exchange result: "+result.stderr[-2000:])
            return result.stdout.strip()
        try:
            subprocess.run(sudo+["chown","0:0","--",str(opt)],check=True)
            subprocess.run(sudo+["chmod","0755","--",str(opt)],check=True)
            after=opt.stat()
            if (after.st_uid,after.st_gid,after.st_mode&0o7777)!=(0,0,0o755):
                raise RuntimeError("Unable to establish protected hosted installation parent")
            print("ADC_FIXTURE_OPT_PROTECTED",flush=True)
            for src,name in ((candidate,"old"),(next_candidate,"new"),(trust,"trust.json"),(verifier.parent,"verifier")):
                subprocess.run(sudo+["cp","-a","--",str(src),str(private/name)],check=True)
                subprocess.run(sudo+["chown","-R","root:root",str(private/name)],check=True)
            old=private/"old";new=private/"new";root_trust=private/"trust.json";installed=fixed/"adc"
            assert root_verifier("install-linux-adc",old,source,root_trust,pin)=="ADC_LINUX_RELEASE_INSTALLED "+source
            assert root_verifier("prepare-linux-exchange",new,wrong_source,root_trust,pin)=="ADC_LINUX_EXCHANGE_PREPARED "+wrong_source
            def swap(target,current,status=0):
                output=root_verifier("exchange-linux-adc",installed,target,root_trust,pin,current,wrong_source,status=status)
                assert output==("ADC_LINUX_BINARY_EXCHANGE_COMMITTED "+target if status==0 else "")
            assert root_verifier("verify-exchange-pair",installed,wrong_source,root_trust,pin,source,wrong_source)=="ADC_EXCHANGE_PAIR_VERIFIED "+source+" "+wrong_source
            swap(wrong_source,source,78)
            for unit in units:
                subprocess.run(sudo+["systemctl","mask",unit],check=True);masked.append(unit)
            subprocess.run(sudo+["systemctl","daemon-reload"],check=True)
            assert root_verifier("verify-installed-adc",installed,source,root_trust,pin)=="ADC_RELEASE_PACKAGES_VERIFIED "+source
            swap(wrong_source,source)
            assert root_verifier("verify-installed-adc",installed,wrong_source,root_trust,pin)=="ADC_RELEASE_PACKAGES_VERIFIED "+wrong_source
            swap(wrong_source,source)
            swap(source,wrong_source)
            assert root_verifier("verify-installed-adc",installed,source,root_trust,pin)=="ADC_RELEASE_PACKAGES_VERIFIED "+source
            swap(source,wrong_source)
            print("ADC_SIGNED_LINUX_ATOMIC_BINARY_EXCHANGE_ROLLBACK_PASS")
        finally:
            for unit in masked:subprocess.run(sudo+["systemctl","unmask",unit],check=True)
            subprocess.run(sudo+["systemctl","daemon-reload"],check=True)
            try:
                subprocess.run(sudo+["rm","-rf","--",str(private),str(fixed)],check=True)
            finally:
                subprocess.run(sudo+["chown",f"{before.st_uid}:{before.st_gid}","--",str(opt)],check=True)
                subprocess.run(sudo+["chmod",format(before.st_mode&0o7777,"04o"),"--",str(opt)],check=True)
