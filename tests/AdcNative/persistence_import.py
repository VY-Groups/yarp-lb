"""Disposable hosted Linux role-specific authority provisioning contract."""
import hashlib
import os
import pathlib
import stat
import subprocess

if os.environ.get("GITHUB_ACTIONS")!="true" or os.environ.get("RUNNER_ENVIRONMENT")!="github-hosted" or os.geteuid()!=0:
    raise SystemExit("Disposable hosted Linux root required")
root=pathlib.Path("/var/lib/gatewaycore-adc")
staging=root/"controller/persistence-import"
staging.mkdir(mode=0o700)
dll=pathlib.Path("control-center/tests/FleetConfigSignatureTests/bin/Release/net10.0/FleetConfigSignatureTests.dll").resolve()
cmd=["dotnet",str(dll)]

def invoke(args,expected,account=None):
    command=(["runuser","-u",account,"--","env","GITHUB_ACTIONS=true","RUNNER_ENVIRONMENT=github-hosted"] if account else [])+cmd+args
    r=subprocess.run(command,capture_output=True,timeout=30)
    if (r.returncode==0)!=expected:
        raise RuntimeError("Unexpected persistence import/read result: "+args[0])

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
print("ADC_MANAGED_PERSISTENCE_ROLE_IMPORT_ISOLATION_PASS")
