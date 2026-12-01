"""Hosted CI: exercise shipping one-shot bootstrap import with synthetic inputs."""
import hashlib,json,os,pathlib,subprocess,sys
if os.environ.get("GITHUB_ACTIONS")!="true" or os.environ.get("RUNNER_ENVIRONMENT")!="github-hosted":
    raise SystemExit("Hosted runner only")
windows=os.name=="nt"
root=pathlib.Path(os.environ["ProgramData"])/"GatewayCoreADC" if windows else pathlib.Path("/var/lib/gatewaycore-adc")
source=root/"controller/import"
names=["manifest.json","appsettings.json","listeners.json","l4.json","traffic.pfx","traffic.password","management.pfx","management.password","ca.crt"]
if not windows:names+=["dp.pfx","dp.password"]
hashes={}
for name in names:
    path=source/name
    data=("disposable:"+name).encode()
    path.write_bytes(data)
    if not windows:path.chmod(0o600)
    hashes[name]=hashlib.sha256(data).hexdigest().upper()
manifest=source/"import.json"
manifest.write_text(json.dumps(hashes),encoding="utf-8")
if not windows:manifest.chmod(0o600)
pin=hashlib.sha256(manifest.read_bytes()).hexdigest().upper()
cmd=["dotnet","control-center/tests/FleetConfigSignatureTests/bin/Release/net10.0/FleetConfigSignatureTests.dll","--adc-import-bootstrap"]
def invoke(digest,ok):
    r=subprocess.run(cmd+[digest],capture_output=True,text=True,timeout=30)
    if (r.returncode==0)!=ok:raise RuntimeError("unexpected bootstrap result: "+r.stdout+r.stderr)
invoke("0"*64,False)
assert not (root/"shared/manifest.json").exists()
tamper=source/"traffic.password"
old=tamper.read_bytes();tamper.write_bytes(b"tampered")
invoke(pin,False)
assert not (root/"shared/manifest.json").exists()
tamper.write_bytes(old)
invoke(pin,True)
invoke(pin,False)
gw="gateway" if windows else "gateway-gateway"
l4="l4" if windows else "gateway-l4"
assert (root/"shared/manifest.json").read_bytes()==(source/"manifest.json").read_bytes()
assert (root/gw/"secrets/traffic.password").read_bytes()==old
assert (root/l4/"config/l4.json").read_bytes()==(source/"l4.json").read_bytes()
print("PASS: fixed hash-pinned bootstrap import, wrong digest/tamper/no-overwrite refusal")
