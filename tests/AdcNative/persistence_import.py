"""Disposable hosted Linux role-specific authority provisioning contract."""
import hashlib
import json
import os
import pathlib
import stat
import subprocess
import contextlib
import tempfile
import shutil

if os.environ.get("GITHUB_ACTIONS")!="true" or os.environ.get("RUNNER_ENVIRONMENT")!="github-hosted" or os.geteuid()!=0:
    raise SystemExit("Disposable hosted Linux root required")
root=pathlib.Path("/var/lib/gatewaycore-adc")
staging=root/"controller/persistence-import"
staging.mkdir(mode=0o700)
build=pathlib.Path("control-center/tests/FleetConfigSignatureTests/bin/Release/net10.0").resolve()
# Only copy compiled test artifacts, never a commissioning workspace or secrets.
# Ensure the non-root test role can traverse the fixture regardless of CI HOME.
fixture=tempfile.TemporaryDirectory(prefix="adc-persistence-reader-")
fixture_root=pathlib.Path(fixture.name)
fixture_root.chmod(0o755)
shutil.copytree(build,fixture_root/"build")
for path in (fixture_root/"build").rglob("*"):
    path.chmod(0o755 if path.is_dir() else 0o644)
cmd=["dotnet",str(fixture_root/"build/FleetConfigSignatureTests.dll")]

def systemctl(*args):
    return subprocess.check_output(["/usr/bin/systemctl",*args],text=True,timeout=15).strip()

@contextlib.contextmanager
def registered_services():
    units=[]
    try:
        for name,account in (("gatewaycore-yarp.service","gateway-gateway"),
                             ("gatewaycore-l4.service","gateway-l4")):
            if systemctl("show",name,"--property=LoadState","--value")!="not-found":
                raise RuntimeError("Existing native service refused")
            unit=pathlib.Path("/run/systemd/system")/name
            fd=os.open(unit,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o644)
            units.append(unit)
            with os.fdopen(fd,"w") as stream:
                stream.write("[Service]\nType=exec\nUser="+account+"\nGroup="+account+
                             "\nExecStart=/usr/bin/sleep 60\nRestart=no\n")
        systemctl("daemon-reload")
        yield
    finally:
        for unit in units:
            systemctl("stop",unit.name)
            unit.unlink()
        systemctl("daemon-reload")

def invoke(args,expected,account=None):
    command=(["runuser","-u",account,"--","env","GITHUB_ACTIONS=true","RUNNER_ENVIRONMENT=github-hosted"] if account else [])+cmd+args
    r=subprocess.run(command,capture_output=True,timeout=30)
    if (r.returncode==0)!=expected:
        raise RuntimeError("Unexpected persistence import/read result: "+args[0])

with registered_services():
    for role,account,other in (("gateway","gateway-gateway","gateway-l4"),("l4","gateway-l4","gateway-gateway")):
        directory=root/account/"config"
        authority=directory/"persistence.json"
        pinfile=directory/"persistence.sha256"
        sidecar=directory/"persistence.json.redis-credential"
        invoke(["--disposable-managed-persistence-read",role,"absent"],True,account)
        data=("{\"fixtureRole\":\""+role+"\"}").encode()
        digest=hashlib.sha256(data).hexdigest().upper()
        source=staging/(role+".json")
        fd=os.open(source,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"wb") as stream:stream.write(data)
        # An unjournaled credential must not count as opt-out, including a
        # dangling link. The importer must leave it and both targets untouched.
        sidecar.symlink_to(directory/"absent-disposable-credential-target")
        try:
            invoke(["--disposable-managed-persistence-read",role,"absent"],False,account)
            invoke(["--adc-import-persistence",role,digest],False)
            assert sidecar.is_symlink() and not authority.exists() and not pinfile.exists()
        finally:
            sidecar.unlink()
        invoke(["--adc-import-persistence",role,"0"*64],False)
        assert not authority.exists() and not pinfile.exists()
        invoke(["--adc-import-persistence",role,digest],False,account)
        assert not authority.exists() and not pinfile.exists()
        # Prove the offline precondition against a real active systemd unit.
        unit="gatewaycore-yarp.service"
        systemctl("start",unit)
        try:
            invoke(["--adc-import-persistence",role,digest],False)
            assert not authority.exists() and not pinfile.exists()
        finally:
            systemctl("stop",unit)
        invoke(["--adc-import-persistence",role,digest],True)
        assert authority.read_bytes()==data and pinfile.read_text()==digest
        for path in (authority,pinfile):
            assert path.stat().st_uid==0 and stat.S_IMODE(path.stat().st_mode)==0o640
            assert subprocess.run(["runuser","-u",account,"--","test","!","-w",str(path)]).returncode==0
            assert subprocess.run(["runuser","-u",other,"--","test","!","-r",str(path)]).returncode==0
        invoke(["--disposable-managed-persistence-read",role,digest],True,account)
        # An empty controller-owned sidecar is deliberately not a credential;
        # the managed runtime refuses its presence before loading authority.
        fd=os.open(sidecar,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
        os.close(fd)
        try:
            invoke(["--disposable-managed-persistence-read",role,digest],False,account)
            assert sidecar.is_file() and authority.read_bytes()==data and pinfile.read_text()==digest
        finally:
            sidecar.unlink()
        invoke(["--disposable-managed-persistence-read",role,digest],True,account)
        invoke(["--disposable-managed-persistence-read",role,digest],False,other)
        invoke(["--adc-import-persistence",role,digest],False)
        assert authority.read_bytes()==data and pinfile.read_text()==digest
        pinfile.unlink()
        invoke(["--disposable-managed-persistence-read",role,"absent"],False,account)
        authority.unlink()
        source.unlink()
    # Independently pinned exact pair: a bad second digest must not publish
    # the first role, and a duplicate must preserve the committed bytes.
    role_data={role:json.dumps({"fixtureRole":role}).encode() for role in ("gateway","l4")}
    role_paths={role:root/account/"config" for role,account in (("gateway","gateway-gateway"),("l4","gateway-l4"))}
    for role,data in role_data.items():
        fd=os.open(staging/(role+".json"),os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"wb") as stream:stream.write(data)
    pins={role+".json":hashlib.sha256(data).hexdigest().upper() for role,data in role_data.items()}
    manifest=staging/"pair.json"
    def stage_pair(values):
        if manifest.exists():manifest.unlink()
        fd=os.open(manifest,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
        raw=json.dumps(values).encode()
        with os.fdopen(fd,"wb") as stream:stream.write(raw)
        return hashlib.sha256(raw).hexdigest().upper()
    def absent():
        return all(not (path/name).exists() for path in role_paths.values() for name in ("persistence.json","persistence.sha256"))
    bad=stage_pair({**pins,"l4.json":"0"*64})
    invoke(["--adc-import-persistence","pair",bad],False)
    assert absent()
    # Even independently pinned split settings without a sidecar must be
    # refused before either authority or the durable pair intent is created.
    split=json.dumps({"fixtureRole":"l4","redisCredentialSaltBase64":"fixture",
                      "redisCredentialVerifierBase64":None}).encode()
    l4_source=staging/"l4.json"
    l4_source.write_bytes(split)
    split_pin=stage_pair({**pins,"l4.json":hashlib.sha256(split).hexdigest().upper()})
    invoke(["--adc-import-persistence","pair",split_pin],False)
    assert absent() and not (root/"controller/persistence-pair-install.json").exists()
    assert not any((path/name).exists() for path in role_paths.values()
                   for name in ("persistence.json.pair-pending","persistence.sha256.pair-pending"))
    l4_source.write_bytes(role_data["l4"])
    good=stage_pair(pins)
    # The second role's unsupported sidecar must block the whole paired
    # import before even the first role or prepared receipt is published.
    sidecar=role_paths["l4"]/"persistence.json.redis-credential"
    fd=os.open(sidecar,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    os.close(fd)
    try:
        invoke(["--adc-import-persistence","pair",good],False)
        assert sidecar.is_file() and absent()
        assert not (root/"controller/persistence-pair-install.json").exists()
        assert not any((path/name).exists() for path in role_paths.values()
                       for name in ("persistence.json.pair-pending","persistence.sha256.pair-pending"))
    finally:
        sidecar.unlink()
    invoke(["--adc-import-persistence","pair","0"*64],False)
    assert absent()
    # Kill the actual importer process after its first durable publication;
    # the test-only callback pauses without exposing a shipping fault switch.
    import select
    with subprocess.Popen(cmd+["--disposable-interrupt-paired-import","pair",good],
                          stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) as child:
        try:
            readable,_,_=select.select([child.stdout],[],[],30)
            assert readable and child.stdout.readline().strip()=="ADC_PAIR_PUBLICATION_INTERRUPT_READY"
            receipt=root/"controller/persistence-pair-install.json"
            prepared=json.loads(receipt.read_bytes())
            assert prepared["state"]=="prepared" and prepared["manifestPin"]==good
            assert (role_paths["gateway"]/"persistence.json").read_bytes()==role_data["gateway"]
            assert not (role_paths["gateway"]/"persistence.sha256").exists()
            assert not (role_paths["l4"]/"persistence.json").exists()
        finally:
            child.kill()
            child.communicate(timeout=10)
        assert child.returncode==-9
    invoke(["--adc-import-persistence","pair",good],True)
    print("ADC_MANAGED_PERSISTENCE_ACTUAL_IMPORT_PROCESS_KILL_RECOVERED")
    receipt=root/"controller/persistence-pair-install.json"
    ready=json.loads(receipt.read_bytes())
    assert ready["state"]=="ready" and ready["manifestPin"]==good
    invoke(["--adc-import-persistence","pair",good],False)
    # Model interruption after a durable intent and one missing publication.
    # This is a synthetic journal recovery fixture, not a power-loss test.
    (role_paths["l4"]/"persistence.sha256").unlink()
    receipt.write_text(json.dumps({**ready,"state":"prepared"}))
    partial=role_paths["l4"]/"persistence.sha256.pair-pending"
    fd=os.open(partial,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as stream:stream.write(b"partial")
    invoke(["--adc-import-persistence","pair","0"*64],False)
    assert partial.read_bytes()==b"partial"
    invoke(["--adc-import-persistence","pair",good],True)
    assert not partial.exists() and json.loads(receipt.read_bytes())==ready
    invoke(["--adc-import-persistence","pair",good],False)
    print("ADC_MANAGED_PERSISTENCE_PAIR_INTERRUPTION_RECOVERY_PASS")
    for role,path in role_paths.items():
        assert (path/"persistence.json").read_bytes()==role_data[role]
        assert (path/"persistence.sha256").read_text()==pins[role+".json"]
        account="gateway-gateway" if role=="gateway" else "gateway-l4"
        invoke(["--disposable-managed-persistence-read",role,pins[role+".json"]],True,account)
        for name in ("persistence.json","persistence.sha256"):(path/name).unlink()
        (staging/(role+".json")).unlink()
    manifest.unlink()
    receipt.unlink()
    (root/"controller/persistence-pair-install.lock").unlink()
    print("ADC_MANAGED_PERSISTENCE_PAIR_IMPORT_PASS")
staging.rmdir()
fixture.cleanup()
print("ADC_MANAGED_PERSISTENCE_ROLE_IMPORT_ISOLATION_PASS")
