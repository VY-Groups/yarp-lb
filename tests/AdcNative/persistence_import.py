"""Disposable hosted Linux role-specific authority provisioning contract."""
import hashlib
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
        invoke(["--disposable-managed-persistence-read",role,"absent"],True,account)
        data=("{\"fixtureRole\":\""+role+"\"}").encode()
        digest=hashlib.sha256(data).hexdigest().upper()
        source=staging/(role+".json")
        fd=os.open(source,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"wb") as stream:stream.write(data)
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
        invoke(["--disposable-managed-persistence-read",role,digest],False,other)
        invoke(["--adc-import-persistence",role,digest],False)
        assert authority.read_bytes()==data and pinfile.read_text()==digest
        pinfile.unlink()
        invoke(["--disposable-managed-persistence-read",role,"absent"],False,account)
        authority.unlink()
        source.unlink()
staging.rmdir()
fixture.cleanup()
print("ADC_MANAGED_PERSISTENCE_ROLE_IMPORT_ISOLATION_PASS")
