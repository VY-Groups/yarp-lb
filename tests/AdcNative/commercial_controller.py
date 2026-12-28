"""Hosted Linux commissioning against the real pinned mTLS Raft fixture."""
import hashlib,json,os,pathlib,shutil,subprocess
if os.environ.get("GITHUB_ACTIONS")!="true" or os.environ.get("RUNNER_ENVIRONMENT")!="github-hosted" or os.geteuid()!=0:
    raise SystemExit("Disposable privileged Linux hosted runner only")
os.umask(0o077)
repo=pathlib.Path(__file__).resolve().parents[2]
build=pathlib.Path(os.environ["GC_ADC_COMMERCIAL_ROOT"])
app_root=pathlib.Path("/opt/gatewaycore/adc")
gateway=app_root/"gateway/GatewayCoreYarp.dll"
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
# The hosted runner image can grant its runner user write access to /opt.
# The production verifier deliberately refuses that ancestry. Establish the
# actual root-owned installation boundary on this disposable VM only;
# never normalize an unsafe customer installation parent in the installer.
opt=pathlib.Path("/opt")
if opt.is_symlink() or not opt.is_dir():
    raise RuntimeError("Unexpected hosted installation parent")
if app_root.exists() or app_root.is_symlink() or app_root.parent.exists() or app_root.parent.is_symlink():
    raise RuntimeError("Existing hosted installation tree")
before=opt.stat()
print(f"ADC_FIXTURE_OPT_BEFORE uid={before.st_uid} gid={before.st_gid} mode={before.st_mode&0o7777:04o}",flush=True)
os.chown(opt,0,0)
opt.chmod(0o755)
after=opt.stat()
if after.st_uid!=0 or after.st_gid!=0 or after.st_mode&0o7777!=0o755:
    raise RuntimeError("Unable to establish protected hosted installation parent")
print("ADC_FIXTURE_OPT_PROTECTED",flush=True)
# Independent CI release authority: copy the separately built verifier
# and both signed packages into a root-only extraction before execution.
# These disposable pins are fixture inputs; production pins must be
# authenticated independently of the delivered engine packages.
import tempfile
with tempfile.TemporaryDirectory(prefix="adc-linux-install-",dir="/root") as work:
    private=pathlib.Path(work)
    payload=private/"payload"
    payload.mkdir(mode=0o700)
    for role in ("gateway","l4"):
        shutil.copytree(build/role,payload/role)
    for child in payload.rglob("*"):
        if child.is_symlink():raise RuntimeError("Linked CI package input")
        child.chmod(0o700 if child.is_dir() or child.name in ("GatewayCoreYarp","L4Proxy") else 0o600)
    verifier=private/"verifier"
    shutil.copyfile(build/"verifier/GatewayCore.ReleasePackageVerifier",verifier)
    verifier.chmod(0o700)
    trust=private/"release-trust.json"
    shutil.copyfile(build/"release/release-trust.json",trust)
    trust.chmod(0o600)
    source=(build/"source.commit").read_text().strip()
    trust_pin=(build/"release.sha256").read_text().strip().upper()
    if digest(verifier)!=(build/"verifier.sha256").read_text().strip().upper() or digest(trust)!=trust_pin:
        raise RuntimeError("Independent release pins differ")
    extraction=private/"bundle";extraction.mkdir(mode=0o700)
    def publish(pin,status,operation="install-linux-adc",path=payload):
        result=subprocess.run([str(verifier),operation,str(path),source,str(trust),pin],
            env={"PATH":"/usr/bin:/bin","HOME":str(private),"TMPDIR":str(private),
                 "DOTNET_BUNDLE_EXTRACT_BASE_DIR":str(extraction)},
            capture_output=True,text=True,timeout=120)
        if result.returncode!=status:raise RuntimeError("Unexpected signed publication exit: "+result.stdout+result.stderr)
        if status==0 and source not in result.stdout:raise RuntimeError("Missing source-bound verification evidence")
    publish("0"*64,78)
    assert not app_root.exists() and not root.exists()
    manifest=payload/"l4/gatewaycore.integrity"
    saved=manifest.read_bytes()
    try:
        manifest.write_bytes(b"invalid")
        publish(trust_pin,78)
        assert not app_root.exists() and not root.exists()
    finally:manifest.write_bytes(saved)
    provision=private/"provision-identities.sh"
    shutil.copyfile(repo/"ops/adc/provision-identities.sh",provision)
    provision.chmod(0o600)
    provision_pin=digest(provision)
    def commission(verifier_digest,trust_digest,status,provision_digest=provision_pin):
        result=subprocess.run(["/bin/bash","-p",str(repo/"ops/adc/install-commercial-linux.sh"),
            str(payload),source,str(verifier),verifier_digest,str(trust),trust_digest,str(provision),provision_digest],
            env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin"},capture_output=True,text=True,timeout=150)
        if result.returncode!=status:
            raise RuntimeError("Unexpected installer exit: "+result.stdout+result.stderr)
        if status==0 and "ADC_LINUX_SIGNED_COMMISSIONING_READY "+source not in result.stdout:
            raise RuntimeError("Missing signed commissioning evidence")
    def must_uncommissioned():
        assert not app_root.exists() and not root.exists()
        for database,name in (("passwd","gateway-gateway"),("passwd","gateway-l4"),
                              ("group","gateway-gateway"),("group","gateway-l4"),("group","gateway-adc-read")):
            if subprocess.run(["getent",database,name],capture_output=True).returncode!=2:
                raise RuntimeError("Refused installer changed or could not inspect identities")
    commission("0"*64,trust_pin,78)
    must_uncommissioned()
    commission(digest(verifier),"0"*64,78)
    must_uncommissioned()
    commission(digest(verifier),trust_pin,78,"0"*64)
    must_uncommissioned()
    original_provision=provision.read_bytes()
    marker=private/"untrusted-provision-executed"
    try:
        provision.write_text("#!/bin/bash\ntouch '"+str(marker)+"'\n")
        commission(digest(verifier),trust_pin,78)
        must_uncommissioned()
        assert not marker.exists()
    finally:provision.write_bytes(original_provision)
    manifest.write_bytes(b"invalid")
    try:
        commission(digest(verifier),trust_pin,78)
        must_uncommissioned()
    finally:manifest.write_bytes(saved)
    # Also interrupt real provisioning after the first identity is created,
    # before the state tree exists. This must not leave partial accounts/groups.
    first_account=b'    passwd --lock "$account" >/dev/null'
    if original_provision.count(first_account)!=1:raise RuntimeError("Provisioning fault anchor changed")
    try:
        provision.write_bytes(original_provision.replace(first_account,first_account+b"\n    exit 74",1))
        commission(digest(verifier),trust_pin,74,digest(provision))
        must_uncommissioned()
        assert not pathlib.Path("/var/lib/gatewaycore-adc-fresh.transaction").exists()
    finally:provision.write_bytes(original_provision)
    print("ADC_LINUX_PARTIAL_IDENTITY_ROLLBACK_PASS",flush=True)
    # Force a failure after actual signed publication and real provisioning.
    try:
        provision.write_bytes(original_provision+b"\nexit 73\n")
        commission(digest(verifier),trust_pin,73,digest(provision))
        must_uncommissioned()
        assert not pathlib.Path("/var/lib/gatewaycore-adc-fresh.transaction").exists()
    finally:provision.write_bytes(original_provision)
    root.mkdir(mode=0o700)
    sentinel=root/"preexisting-fixture"
    sentinel.write_bytes(b"preserve-existing")
    try:
        commission(digest(verifier),trust_pin,78)
        assert sentinel.read_bytes()==b"preserve-existing" and not app_root.exists()
    finally:sentinel.unlink();root.rmdir()
    commission(digest(verifier),trust_pin,0)
    print("ADC_LINUX_FRESH_PROVISION_FAILURE_RETRY_PASS",flush=True)
    publish(trust_pin,0,"verify-installed-adc",app_root)
    commission(digest(verifier),trust_pin,78)
    assert root.is_dir() and app_root.is_dir()
    print("ADC_LINUX_SIGNED_FRESH_PUBLICATION_PASS",flush=True)
    print("ADC_LINUX_SIGNED_INSTALLER_COMMISSIONING_PASS",flush=True)
    backup_parent=private/"rollback-releases"
    backup_parent.mkdir(mode=0o700)
    candidate=backup_parent/("candidate-"+source)
    def backup(digest,status):
        result=subprocess.run([str(verifier),"backup-installed-adc",str(app_root),source,str(trust),digest,str(backup_parent)],
            env={"PATH":"/usr/bin:/bin","HOME":str(private),"TMPDIR":str(private),
                 "DOTNET_BUNDLE_EXTRACT_BASE_DIR":str(extraction)},capture_output=True,text=True,timeout=150)
        if result.returncode!=status or (status==0 and result.stdout.strip()!="ADC_INSTALLED_RELEASE_BACKED_UP "+source):
            raise RuntimeError("Unexpected installed backup result")
    backup("0"*64,78)
    assert not list(backup_parent.iterdir())
    backup(trust_pin,0)
    publish(trust_pin,0,"verify-adc",candidate)
    for file in candidate.rglob("*"):
        assert file.stat().st_mode&0o077==0
        if file.is_file():assert file.read_bytes()==(app_root/file.relative_to(candidate)).read_bytes()
    before=(candidate/"l4/gatewaycore.integrity").read_bytes()
    backup(trust_pin,78)
    assert (candidate/"l4/gatewaycore.integrity").read_bytes()==before
    publish(trust_pin,0,"verify-installed-adc",app_root)
    print("ADC_LINUX_SIGNED_INSTALLED_RELEASE_BACKUP_PASS",flush=True)
# Exercise the authenticated Linux staging command with independently pinned
# disposable verifier/trust inputs in a separate private root-owned directory.
staging_fixture=tempfile.TemporaryDirectory(prefix="adc-external-",dir="/root")
external=pathlib.Path(staging_fixture.name)
verifier=external/"verifier"
shutil.copyfile(build/"verifier/GatewayCore.ReleasePackageVerifier",verifier)
verifier.chmod(0o700)
trust=external/"release-trust.json"
shutil.copyfile(build/"release/release-trust.json",trust)
trust.chmod(0o600)
assert digest(verifier)==(build/"verifier.sha256").read_text().strip().upper()
assert digest(trust)==trust_pin
def stage_external(item,path,pin=None,ok=True,release_pin=None):
    result=subprocess.run(["/usr/bin/python3","-I",str(repo/"ops/adc/stage-commercial-linux.py"),
        source,str(verifier),digest(verifier),str(trust),release_pin or trust_pin,
        item,str(path),pin or digest(path)],env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin"},
        capture_output=True,text=True,timeout=150)
    assert result.returncode==(0 if ok else 78), "Unexpected protected staging result: "+result.stdout+result.stderr
    if ok:assert result.stdout.strip()=="ADC_LINUX_PROTECTED_EXTERNAL_STAGING_PASS "+item

command("prepare",marker="ADC_CONTROLLER_AUTHORITY_STAGING_READY")
command("license-init",marker="ADC_CONTROLLER_LICENSE_IDENTITY_READY")
command("license-init",ok=False)
command("license-request",marker="ADC_CONTROLLER_LICENSE_REQUEST_READY")
command("license-request",ok=False)
envelope=staging/"controller.lic"
allocation=external/"controller.lic"
run(["dotnet",issuer,"--ci-adc-fleet-license",build/"keys",staging/"controller.gcr",allocation,"dc"])
allocation.chmod(0o600)
stage_external("controller.lic",allocation,pin="0"*64,ok=False)
stage_external("controller.lic",allocation,release_pin="0"*64,ok=False)
stage_external("unknown.lic",allocation,ok=False)
allocation.chmod(0o644)
stage_external("controller.lic",allocation,ok=False)
allocation.chmod(0o600)
linked=external/"linked.lic";linked.symlink_to(allocation)
stage_external("controller.lic",linked,ok=False)
linked.unlink()
hard=external/"hard.lic";os.link(allocation,hard)
stage_external("controller.lic",allocation,ok=False)
hard.unlink()
assert not envelope.exists()
stage_external("controller.lic",allocation)
assert digest(envelope)==digest(allocation) and envelope.stat().st_mode&0o777==0o600
stage_external("controller.lic",allocation,ok=False)
assert digest(envelope)==digest(allocation)
for user in ("gateway-gateway","gateway-l4"):
    run(["runuser","-u",user,"--","test","!","-r",envelope])
command("license-import","0"*64,ok=False)
command("license-import",digest(envelope),marker="ADC_CONTROLLER_LICENSE_ACTIVE")
state_file=ctl/"commercial-license/license.state"
previous_state=state_file.read_bytes()
accepted_license=envelope.read_bytes()
underfeatured=staging/"underfeatured-controller.lic"
run(["dotnet",issuer,"--ci-adc-controller-underfeatured-license",build/"keys",
     staging/"controller.gcr",underfeatured,"dc"])
underfeatured.chmod(0o600)
envelope.write_bytes(underfeatured.read_bytes())
command("license-import",digest(envelope),ok=False)
if state_file.read_bytes()!=previous_state:
    raise RuntimeError("Rejected under-featured controller allocation changed committed state")
envelope.write_bytes(accepted_license)
cfg=json.loads(pathlib.Path(os.environ["GC_ADC_QUORUM_CONFIG"]).read_text())
for field,name in (("caFile","ca.pem"),("certFile","client.pem"),("keyFile","client.key")):
    private_input=external/name
    shutil.copyfile(cfg[field],private_input)
    private_input.chmod(0o600)
    stage_external(name,private_input)
    assert digest(staging/name)==digest(private_input)
    cfg[field]=str(quorum/name)
config=staging/"quorum.json"
manifest=staging/"quorum-import.json"
def stage(settings):
    # First publication goes through the protected installer. Later changes
    # deliberately simulate corrupt input for the existing refusal tests.
    for target,content in ((config,json.dumps(settings)),):
        if target.exists():target.write_text(content)
        else:
            private_input=external/target.name
            private_input.write_text(content)
            stage_external(target.name,private_input)
    content=json.dumps({name:digest(staging/name) for name in ("quorum.json","ca.pem","client.pem","client.key")})
    if manifest.exists():manifest.write_text(content)
    else:
        private_input=external/manifest.name
        private_input.write_text(content)
        stage_external(manifest.name,private_input)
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
for role,user,exe in (("gateway","gateway-gateway","GatewayCoreYarp.dll"),("l4","gateway-l4","L4Proxy.dll")):
    dest=app_root/role
    run(["runuser","-u",user,"--","test","!","-w",dest/exe])
    run(["runuser","-u",user,"--","test","!","-w",dest])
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
    allocation=external/(role+".lic")
    run(["dotnet",issuer,"--ci-adc-fleet-license",build/"keys",request,allocation,"dc"])
    allocation.chmod(0o600)
    pin=digest(allocation)
    stage_external(role+".lic",allocation,pin="0"*64,ok=False)
    assert not signed.exists()
    stage_external(role+".lic",allocation)
    stage_external(role+".lic",allocation,ok=False)
    assert digest(signed)==pin and signed.stat().st_mode&0o777==0o600
    run(["runuser","-u",user,"--","test","-r",signed])
    other="gateway-l4" if role=="gateway" else "gateway-gateway"
    run(["runuser","-u",other,"--","test","!","-r",signed])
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
print("ADC_LINUX_SIGNED_PROTECTED_EXTERNAL_STAGING_PASS")
staging_fixture.cleanup()

# Exercise real commercial L4 traffic, not only license command dispatch.
import socket,threading,time,signal
user="gateway-l4"
state=root/user/"state"
license_dir=state/"commercial-license"
def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0));return sock.getsockname()[1]
ports=set()
while len(ports)<5:ports.add(free_port())
http,https,admin,metrics,front=sorted(ports)
backend=socket.socket()
backend.bind(("127.0.0.1",0));backend.listen()
backend.settimeout(.5)
stop=threading.Event()
def echo():
    while not stop.is_set():
        try: conn,_=backend.accept()
        except socket.timeout:continue
        with conn:
            conn.settimeout(2)
            try:
                data=conn.recv(1024)
                if data:conn.sendall(data)
            except OSError:pass
thread=threading.Thread(target=echo,daemon=True);thread.start()
def config_file(path,doc,group):
    path.write_text(json.dumps(doc));shutil.chown(path,user="root",group=group);path.chmod(0o640)
l4config=root/user/"config/l4.json"
plan=root/"shared/manifest.json"
config_file(l4config,{"Tcp":[{"Name":"tcp","ListenHost":"127.0.0.1","ListenPort":front,
    "Backends":[{"Host":"127.0.0.1","Port":backend.getsockname()[1],"Weight":1}]}],"Udp":[]},user)
config_file(plan,{"version":1,"listeners":[{"id":name,"ip":ip,"port":port,"protocol":proto}
    for name,ip,port,proto in (("http","127.0.0.1",http,"HTTP"),("https","127.0.0.1",https,"HTTPS"),
    ("admin","127.0.0.2",admin,"ADMIN"),("metrics","127.0.0.2",metrics,"METRICS"),("tcp","127.0.0.1",front,"TCP"))]},"gateway-adc-read")
env=dict(os.environ,GATEWAYCORE_ADC_MANAGED_RUNTIME="1",GATEWAYCORE_ADC_LISTENER_PLAN_FILE=str(plan),
         GATEWAYCORE_ENGINE_LICENSE_DIR=str(license_dir),GATEWAYCORE_ADC_LICENSE_SCOPE=cfg["scope"])
cmd=["runuser","-u",user,"--","dotnet",str(app_root/"l4/L4Proxy.dll"),str(l4config)]
def refused(overrides=None):
    r=subprocess.run(cmd,env=dict(env,**(overrides or {})),capture_output=True,text=True,timeout=15)
    if r.returncode==0 or "L4_ENGINE_READY" in r.stdout:raise RuntimeError("Unexpected managed L4 startup")
    with socket.socket() as probe:
        probe.settimeout(.5)
        assert probe.connect_ex(("127.0.0.1",front))!=0
try:
    refused({"GATEWAYCORE_ADC_LICENSE_SCOPE":"F"*64})
    refused({"GATEWAYCORE_ENGINE_LICENSE_DIR":str(root/"gateway-gateway/state/commercial-license")})
    # Temporarily isolate the actual L4 store; do not synthesize a license.
    saved=state/"commercial-license-fixture-backup"
    license_dir.rename(saved)
    try:refused()
    finally:saved.rename(license_dir)
    proc=subprocess.Popen(cmd,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,start_new_session=True)
    try:
        deadline=time.monotonic()+15
        while True:
            if proc.poll() is not None:raise RuntimeError(proc.stdout.read())
            try:
                with socket.create_connection(("127.0.0.1",front),timeout=1) as sock:
                    sock.sendall(b"managed-l4")
                    if sock.recv(1024)==b"managed-l4":break
            except OSError:pass
            if time.monotonic()>=deadline:raise RuntimeError("Managed L4 readiness failed")
            time.sleep(.2)
        print("ADC_MANAGED_COMMERCIAL_L4_TRAFFIC_PASS",flush=True)
    finally:
        if proc.poll() is None:os.killpg(proc.pid,signal.SIGTERM)
        proc.communicate(timeout=15)
finally:
    stop.set();thread.join(timeout=2);backend.close()
    l4config.unlink();plan.unlink()
