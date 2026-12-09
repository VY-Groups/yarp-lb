"""Real Windows-only three-member Raft acceptance for signed ADC controller.

Runs inside the separately protected disposable Windows commissioning workspace.
No fabricated member IDs, private production keys, or public network listeners.
"""
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.request
import zipfile

VERSION = "v3.6.16"
ARCHIVE = f"etcd-{VERSION}-windows-amd64.zip"
# Official etcd-io/etcd release asset digest, pinned independently of download.
DIGEST = "f90836fe7b544ae10ab8ac7fc52475f5388db56bcab78cf2f640cc67a74fc7ea"
SIZE = 25795167
dedicated = (os.environ.get("RUNNER_ENVIRONMENT") == "self-hosted" and
             os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch" and
             os.environ.get("GC_ADC_DEDICATED_VM_APPROVED") == "true")
if (os.name != "nt" or os.environ.get("GITHUB_ACTIONS") != "true" or
    (os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted" and not dedicated) or len(sys.argv) != 3):
    raise SystemExit("Disposable Windows acceptance fixture required")
scope = sys.argv[2]
if scope != hashlib.sha256(b"engine-ci\nci\nci").hexdigest().upper():
    raise RuntimeError("Unexpected disposable license allocation")
workspace = Path(sys.argv[1]).resolve(strict=True)
root = workspace / "real-windows-raft"
root.mkdir()
controller = Path(os.environ["ProgramData"]) / "GatewayCoreADC/controller"
staging = controller / "authority-import"
quorum = controller / "quorum"
gateway = Path(os.environ["ProgramFiles"]) / "GatewayCore/ADC/gateway/GatewayCoreYarp.exe"
if not staging.is_dir() or quorum.exists():
    raise RuntimeError("Expected fresh licensed controller quorum staging")
openssl = shutil.which("openssl")
if not openssl:
    openssl = str(Path(os.environ["ProgramFiles"]) / "Git/usr/bin/openssl.exe")
if not Path(openssl).is_file():
    raise RuntimeError("OpenSSL unavailable")

def checked(args):
    r = subprocess.run([str(a) for a in args], capture_output=True, timeout=30)
    if r.returncode != 0:
        raise RuntimeError("Disposable certificate command failed")
    return r.stdout

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()

def ctl(*args, code=0, marker=None):
    env = dict(os.environ)
    env["YARP_CONTROL_PLANE_DIR"] = str(controller)
    # No fixture override or bypass of controller release/entitlement checks.
    p = subprocess.run([str(gateway), "--adc-controller", *args], env=env,
                       capture_output=True, text=True, timeout=45)
    if p.returncode != code or marker is not None and p.stdout.strip() != marker:
        raise RuntimeError("Unexpected shipping Windows controller outcome: "+str(p.returncode))

archive = root / ARCHIVE
url = f"https://github.com/etcd-io/etcd/releases/download/{VERSION}/{ARCHIVE}"
with urllib.request.urlopen(url, timeout=60) as response, archive.open("xb") as output:
    h = hashlib.sha256()
    remaining = SIZE
    while remaining:
        chunk = response.read(min(65536, remaining))
        if not chunk:
            raise RuntimeError("Short pinned etcd download")
        output.write(chunk)
        h.update(chunk)
        remaining -= len(chunk)
    if response.read(1) or h.hexdigest() != DIGEST:
        raise RuntimeError("Pinned etcd release integrity mismatch")
exe = root / "etcd.exe"
with zipfile.ZipFile(archive) as bundle:
    names = [n for n in bundle.infolist() if n.filename == f"etcd-{VERSION}-windows-amd64/etcd.exe"]
    if len(names) != 1 or names[0].file_size not in range(1, 128*1024*1024):
        raise RuntimeError("Unexpected etcd executable inventory")
    with bundle.open(names[0]) as source, exe.open("xb") as target:
        shutil.copyfileobj(source, target)

certdir = root / "certs"
certdir.mkdir()
ca, ca_key = certdir / "ca.pem", certdir / "ca.key"
checked([openssl,"req","-x509","-nodes","-newkey","rsa:2048","-sha256","-days","1",
         "-subj","/CN=Disposable Windows ADC Raft CA","-addext","basicConstraints=critical,CA:TRUE",
         "-addext","keyUsage=critical,keyCertSign,cRLSign","-keyout",ca_key,"-out",ca])
ids = {}
for name in ("ci1","ci2","ci3","writer"):
    key, csr, cert, ext = [certdir / (name+s) for s in (".key",".csr",".pem",".ext")]
    server = name.startswith("ci")
    ext.write_text("extendedKeyUsage="+("serverAuth,clientAuth" if server else "clientAuth")+
                   "\nkeyUsage=digitalSignature,keyEncipherment\n"+
                   ("subjectAltName=IP:127.0.0.1,DNS:"+name+"\n" if server else ""), encoding="ascii")
    checked([openssl,"req","-new","-nodes","-newkey","rsa:2048","-subj","/CN="+name,"-keyout",key,"-out",csr])
    checked([openssl,"x509","-req","-in",csr,"-CA",ca,"-CAkey",ca_key,"-CAcreateserial",
             "-out",cert,"-days","1","-sha256","-extfile",ext])
    ids[name] = (cert,key,hashlib.sha256(checked([openssl,"x509","-in",cert,"-outform","DER"])).hexdigest().upper())
    # checked returns bytes; DER is never stripped or decoded.
writer_cert, writer_key, _ = ids["writer"]
reservations = []
try:
    for _ in range(6):
        for attempt in range(128):
            port = 20000+secrets.randbelow(10000)
            sock = socket.socket()
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            try:
                sock.bind(("127.0.0.1",port))
                reservations.append(sock)
                break
            except OSError:
                sock.close()
        else:
            raise RuntimeError("Unable to allocate distinct Windows Raft ports")
    ports = [s.getsockname()[1] for s in reservations]
finally:
    for s in reservations:s.close()
clients, peers = ports[:3], ports[3:]
names = ["ci1","ci2","ci3"]
initial = ",".join(f"{name}=http://127.0.0.1:{peers[i]}" for i,name in enumerate(names))
token = secrets.token_hex(16)
processes = {}
def start(i, existing=False):
    name = names[i]
    cert,key,_ = ids[name]
    args = [exe, "--name="+name, "--data-dir="+str(root/name),
            f"--listen-client-urls=https://127.0.0.1:{clients[i]}",
            f"--advertise-client-urls=https://127.0.0.1:{clients[i]}",
            f"--listen-peer-urls=http://127.0.0.1:{peers[i]}",
            f"--initial-advertise-peer-urls=http://127.0.0.1:{peers[i]}",
            "--initial-cluster="+initial, "--initial-cluster-token="+token,
            "--initial-cluster-state="+("existing" if existing else "new"),
            "--cert-file="+str(cert),"--key-file="+str(key),"--trusted-ca-file="+str(ca),
            "--client-cert-auth=true"]
    processes[i] = subprocess.Popen([str(a) for a in args], stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
def stop(i):
    p = processes.pop(i)
    if p.poll() is None:
        p.terminate()
        try:p.wait(timeout=10)
        except subprocess.TimeoutExpired:p.kill();p.wait(timeout=10)
ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca))
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
ctx.load_cert_chain(str(writer_cert),str(writer_key))
fence_key = base64.b64encode(("/gatewaycore/commercial-fleet/v1/"+scope).encode("ascii")).decode("ascii")
def read(i):
    conn = http.client.HTTPSConnection("127.0.0.1",clients[i],context=ctx,timeout=3)
    try:
        conn.request("POST","/v3/kv/range",json.dumps({"key":fence_key,"serializable":False}),
                     {"Content-Type":"application/json"})
        response=conn.getresponse()
        data=response.read(16385)
        if response.status!=200 or len(data)>16384:raise RuntimeError("Raft read unavailable")
        return json.loads(data)
    finally:conn.close()
def await_read(i):
    deadline=time.monotonic()+45
    while time.monotonic()<deadline:
        if processes[i].poll() is not None:raise RuntimeError("Native Windows etcd exited")
        try:return read(i)
        except (OSError,RuntimeError,http.client.HTTPException,ValueError):time.sleep(.5)
    raise RuntimeError("Native Windows Raft member readiness deadline")
try:
    for i in range(3):start(i)
    endpoints=[]; cluster=None
    for i in range(3):
        result=await_read(i)
        header=result["header"]
        cluster=cluster or str(header["cluster_id"])
        if str(header["cluster_id"])!=cluster or result.get("kvs",[]):
            raise RuntimeError("Unexpected disposable Raft cluster or fence")
        endpoints.append({"url":f"https://127.0.0.1:{clients[i]}/",
                          "leafSha256":ids[names[i]][2],"memberId":str(header["member_id"])})
    if len({x["memberId"] for x in endpoints})!=3:
        raise RuntimeError("Native Windows Raft member identity collision")
    setup=Path(os.environ["GC_ADC_SIGNED_SETUP"])
    if digest(setup)!=os.environ["GC_ADC_SIGNED_SETUP_SHA256"]:
        raise RuntimeError("Signed setup digest differs")
    external=root/"approved-input"
    external.mkdir()
    def protected_stage(name,path):
        pin=digest(path)
        def stage_with(digest_pin,code):
            result=subprocess.run([str(setup),"stage",name,str(path),digest_pin],
                                  capture_output=True,text=True,timeout=300)
            if result.returncode!=code or code==0 and result.stdout.strip()!="ADC_WINDOWS_AUTHORITY_OPERATION_COMPLETE stage":
                raise RuntimeError("Unexpected signed Setup staging result")
        stage_with("0"*64,78)
        if (staging/name).exists():raise RuntimeError("Wrong digest published quorum input")
        stage_with(pin,0)
        stage_with(pin,78)
        if digest(staging/name)!=pin:raise RuntimeError("Staged quorum input changed")
    for source,name in ((ca,"ca.pem"),(writer_cert,"client.pem"),(writer_key,"client.key")):
        path=external/name
        with path.open("xb") as output:output.write(source.read_bytes())
        protected_stage(name,path)
    config=staging/"quorum.json"; manifest=staging/"quorum-import.json"
    settings={"scope":scope,"clusterId":cluster,"caFile":str(quorum/"ca.pem"),
              "certFile":str(quorum/"client.pem"),"keyFile":str(quorum/"client.key"),"endpoints":endpoints}
    def stage(doc):
        content=json.dumps(doc)
        if config.exists():
            # Existing negative cases deliberately simulate staged corruption.
            config.write_text(content,encoding="utf-8")
        else:
            path=external/config.name
            path.write_text(content,encoding="utf-8")
            protected_stage(config.name,path)
        content=json.dumps({n:digest(staging/n) for n in ("quorum.json","ca.pem","client.pem","client.key")})
        if manifest.exists():manifest.write_text(content,encoding="utf-8")
        else:
            path=external/manifest.name
            path.write_text(content,encoding="utf-8")
            protected_stage(manifest.name,path)
        return digest(manifest)
    wrong=stage(dict(settings,scope="F"*64))
    ctl("quorum-import",wrong,code=78)
    if quorum.exists():raise RuntimeError("Wrong scope published quorum")
    pin=stage(settings)
    ctl("quorum-import","0"*64,code=78)
    if quorum.exists():raise RuntimeError("Wrong digest published quorum")
    print("ADC_WINDOWS_SIGNED_PROTECTED_QUORUM_STAGING_PASS",flush=True)
    def setup_authority(*args,code=0):
        result=subprocess.run([str(setup),"authority",*args],capture_output=True,text=True,timeout=300)
        if result.returncode!=code or code==0 and result.stdout.strip()!="ADC_WINDOWS_AUTHORITY_OPERATION_COMPLETE "+args[0]:
            raise RuntimeError("Unexpected signed Setup authority result: "+str(result.returncode))
    setup_authority("quorum-import","0"*64,code=78)
    if quorum.exists():raise RuntimeError("Setup wrong pin published quorum")
    setup_authority("quorum-import",pin)
    ctl("verify",marker="ADC_CONTROLLER_AUTHORITY_VERIFIED")
    ctl("quorum-import",pin,code=78)
    before={n:digest(quorum/n) for n in ("quorum.json","ca.pem","client.pem","client.key")}
    stop(2);stop(1)
    ctl("verify",code=78)
    if {n:digest(quorum/n) for n in before}!=before:
        raise RuntimeError("Lost majority changed commissioned quorum")
    start(1,existing=True);start(2,existing=True)
    for i in range(3):
        data=await_read(i)
        if str(data["header"]["member_id"])!=endpoints[i]["memberId"] or data.get("kvs",[]):
            raise RuntimeError("Raft recovery changed member or fence")
    ctl("verify",marker="ADC_CONTROLLER_AUTHORITY_VERIFIED")
    print("ADC_WINDOWS_SIGNED_CONTROLLER_REAL_RAFT_RECOVERY_PASS",flush=True)
    # Keep all three actual members alive for the signed native activation
    # and rollback tests. Reuse the previously commissioned identities.
    env=dict(os.environ,GC_ADC_WINDOWS_SIGNED_ACTIVATION="true",GC_ADC_WINDOWS_SCOPE=scope,
             GC_ADC_COMMERCIAL_ROOT=str(workspace),GC_ADC_SEPARATE_IDENTITIES="true",
             GC_ADC_QUORUM_CONFIG=str(quorum/"quorum.json"))
    child=subprocess.run([sys.executable,str(Path(__file__).with_name("dual_engine.py"))],
                         env=env,timeout=6600 if env.get("GC_ADC_WINDOWS_TWO_VERSION")=="true" else 3000)
    if child.returncode:raise RuntimeError("Signed Windows native activation acceptance failed")
finally:
    for i in list(processes):stop(i)
