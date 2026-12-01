"""Hosted Linux commissioning against the real pinned mTLS Raft fixture."""
import hashlib,json,os,pathlib,shutil,subprocess
if os.environ.get("GITHUB_ACTIONS")!="true" or os.environ.get("RUNNER_ENVIRONMENT")!="github-hosted" or os.geteuid()!=0:
    raise SystemExit("Disposable privileged Linux hosted runner only")
os.umask(0o077)
repo=pathlib.Path(__file__).resolve().parents[2]
build=pathlib.Path(os.environ["GC_ADC_COMMERCIAL_ROOT"])
gateway=build/"gateway/GatewayCoreYarp.dll"
issuer=build/"fixture/OfflineLicensing.dll"
root=pathlib.Path("/var/lib/gatewaycore-adc")
ctl=root/"controller"
staging=ctl/"authority-import"
quorum=ctl/"quorum"
def run(args,ok=True,marker=None):
    r=subprocess.run([str(x) for x in args],capture_output=True,text=True,timeout=35)
    if (r.returncode==0)!=ok or marker and marker not in r.stdout:
        raise RuntimeError("Unexpected commissioning exit: "+r.stdout+r.stderr)
def command(*args,ok=True,marker=None):
    run(["dotnet",gateway,"--adc-controller",*args],ok,marker)
def digest(path):return hashlib.sha256(path.read_bytes()).hexdigest().upper()
if os.environ.get("GC_ADC_CONTROLLER_VERIFY_ONLY")=="true":
    command("verify",ok=False)
    print("PASS: commissioned controller refuses lost Raft majority")
    raise SystemExit(0)
if root.exists() or root.is_symlink():raise RuntimeError("Existing commissioned root")
run(["bash",repo/"ops/adc/provision-identities.sh"])
command("prepare",marker="ADC_CONTROLLER_AUTHORITY_STAGING_READY")
command("license-init",marker="ADC_CONTROLLER_LICENSE_IDENTITY_READY")
command("license-init",ok=False)
command("license-request",marker="ADC_CONTROLLER_LICENSE_REQUEST_READY")
command("license-request",ok=False)
envelope=staging/"controller.lic"
run(["dotnet",issuer,"--ci-adc-fleet-license",build/"keys",staging/"controller.gcr",envelope,"dc"])
envelope.chmod(0o600)
command("license-import","0"*64,ok=False)
command("license-import",digest(envelope),marker="ADC_CONTROLLER_LICENSE_ACTIVE")
cfg=json.loads(pathlib.Path(os.environ["GC_ADC_QUORUM_CONFIG"]).read_text())
for field,name in (("caFile","ca.pem"),("certFile","client.pem"),("keyFile","client.key")):
    shutil.copyfile(cfg[field],staging/name)
    (staging/name).chmod(0o600)
    cfg[field]=str(quorum/name)
config=staging/"quorum.json"
manifest=staging/"quorum-import.json"
def stage(settings):
    config.write_text(json.dumps(settings))
    manifest.write_text(json.dumps({name:digest(staging/name) for name in ("quorum.json","ca.pem","client.pem","client.key")}))
    return digest(manifest)
pin=stage(dict(cfg,scope="F"*64))
command("quorum-import",pin,ok=False)
assert not quorum.exists()
pin=stage(cfg)
command("quorum-import","0"*64,ok=False)
assert not quorum.exists()
key=staging/"client.key"
original=key.read_bytes();key.write_bytes(b"changed")
command("quorum-import",pin,ok=False)
assert not quorum.exists()
key.write_bytes(original)
command("quorum-import",pin,marker="ADC_CONTROLLER_QUORUM_IMPORTED")
command("quorum-import",pin,ok=False)
for user in ("gateway-gateway","gateway-l4"):
    run(["runuser","-u",user,"--","test","!","-r",quorum/"client.key"])
    run(["runuser","-u",user,"--","test","!","-r",ctl/"commercial-license/installation.key"])
command("verify",marker="ADC_CONTROLLER_AUTHORITY_VERIFIED")
print("PASS: separate controller identity, signed allocation, protected quorum import and actual majority")

# Role commands run as the actual permanent users with the verified commercial
# binaries, not as the installer. Only public requests/envelopes cross roles.
app_root=pathlib.Path("/opt/gatewaycore-adc-commercial-ci")
if app_root.exists():raise RuntimeError("Existing commercial payload root")
app_root.mkdir(mode=0o755);app_root.chmod(0o755)
for role,user,exe in (("gateway","gateway-gateway","GatewayCoreYarp.dll"),("l4","gateway-l4","L4Proxy.dll")):
    dest=app_root/role
    shutil.copytree(build/role,dest)
    for child in [dest,*dest.rglob("*")]:
        if child.is_symlink():raise RuntimeError("Linked commercial payload")
        child.chmod(0o755 if child.is_dir() or child.stat().st_mode&0o111 else 0o644)
    state=root/user/"state"
    exchange=state/"license-exchange"
    def role_command(*args,ok=True,marker=None):
        run(["runuser","-u",user,"--","dotnet",dest/exe,"--adc-role-license",*args],ok,marker)
    run(["dotnet",dest/exe,"--adc-role-license","init"],ok=False)
    role_command("init",marker="ADC_ROLE_LICENSE_IDENTITY_READY")
    role_command("init",ok=False)
    role_command("request",marker="ADC_ROLE_LICENSE_REQUEST_READY")
    role_command("request",ok=False)
    request=exchange/"activation.gcr"
    signed=exchange/"activation.lic"
    run(["dotnet",issuer,"--ci-adc-fleet-license",build/"keys",request,signed,"dc"])
    shutil.chown(signed,user=user,group=user);signed.chmod(0o600)
    pin=digest(signed)
    role_command("import",pin,"F"*64,ok=False)
    role_command("verify",cfg["scope"],ok=False)
    role_command("import","0"*64,cfg["scope"],ok=False)
    role_command("import",pin,cfg["scope"],marker="ADC_ROLE_LICENSE_ACTIVE")
    role_command("verify",cfg["scope"],marker="ADC_ROLE_LICENSE_VERIFIED")
    other="gateway-l4" if role=="gateway" else "gateway-gateway"
    run(["runuser","-u",other,"--","test","!","-r",state/"commercial-license/installation.key"])
    # A controller-bound license cannot activate the traffic engine.
    signed.write_bytes(envelope.read_bytes())
    role_command("import",digest(signed),cfg["scope"],ok=False)
    role_command("verify",cfg["scope"],marker="ADC_ROLE_LICENSE_VERIFIED")
print("ADC_LINUX_INDEPENDENT_ROLE_LICENSES_PASS")
