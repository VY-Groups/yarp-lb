"""Hosted, disposable native Gateway + L4 transaction acceptance.
Both real engines, signed four-file coordinator, authenticated management,
and exact HTTP/3/TCP/UDP. Commercial Linux acceptance also runs with distinct
provisioned service identities and a controller-only Raft credential.
"""
import contextlib
import base64
import faulthandler
import errno
import hashlib
import http.server
import http.cookiejar
import json
import os
import pathlib
import platform
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import re
import tempfile
import threading
import time
import urllib.error
import urllib.request

if os.environ.get("GITHUB_ACTIONS")!="true" or os.environ.get("RUNNER_ENVIRONMENT")!="github-hosted":
    raise SystemExit("REFUSED: disposable hosted runners only")
windows=platform.system()=="Windows"
if not windows and (platform.system()!="Linux" or os.geteuid()!=0):
    raise SystemExit("REFUSED: disposable Linux fixture requires root")
os.umask(0o077)
repo=pathlib.Path(__file__).resolve().parents[2]
dotnet=shutil.which("dotnet")
openssl=shutil.which("openssl") or (r"C:\Program Files\Git\usr\bin\openssl.exe" if windows else None)
if not dotnet or not openssl: raise RuntimeError("fixture tool missing")
controller=repo/"control-center/tests/FleetConfigSignatureTests/bin/Release/net10.0/FleetConfigSignatureTests.dll"
commercial=os.environ.get("GC_ADC_COMMERCIAL_ROOT")
separate=os.environ.get("GC_ADC_SEPARATE_IDENTITIES")=="true"
upgrade_target=os.environ.get("GC_ADC_UPGRADE_TARGET_ROOT")
rotation=os.environ.get("GC_ADC_PERSISTENCE_ROTATION")=="true"
if os.environ.get("GC_ADC_SPLIT_CREDENTIALS") not in (None,"true","false"):
    raise RuntimeError("Invalid split credential scenario")
paired_refusal=os.environ.get("GC_ADC_PAIRED_REFUSAL")=="true"
if paired_refusal and not rotation:raise RuntimeError("Paired refusal requires dedicated licensed persistence fixture")
paired_upgrade=bool(rotation and upgrade_target)
approved_previous=os.environ.get("GC_ADC_PAIRED_UPGRADE_PREVIOUS_SOURCE")
if rotation and (not commercial or not separate):
    raise RuntimeError("Dedicated hosted licensed native persistence rotation fixture required")
if paired_upgrade:
    # Separately exercise the binary-upgrade regression on hosted Linux
    # pull requests from the fixed previously CI-tested split baseline.
    # Manual independently reviewed release acceptance remains separate.
    event=os.environ.get("GITHUB_EVENT_NAME")
    split_regression=(not windows and event=="pull_request" and
        os.environ.get("GC_ADC_SPLIT_CREDENTIALS")=="true" and
        approved_previous=="dd57db74a17338b6f08963fb83be46a8db0a0545")
    if (paired_refusal or os.environ.get("GC_ADC_WINDOWS_BASELINE_ONLY")=="true" or
        (event!="workflow_dispatch" and not split_regression) or
        not re.fullmatch(r"[0-9a-f]{40}",approved_previous or "")):
        raise RuntimeError("Explicit reviewed previous source and paired upgrade scenario required")
    actual_previous=(pathlib.Path(commercial)/"source.commit").read_text(encoding="ascii").strip()
    actual_target=(pathlib.Path(upgrade_target)/"source.commit").read_text(encoding="ascii").strip()
    if actual_previous!=approved_previous or not re.fullmatch(r"[0-9a-f]{40}",actual_target) or actual_previous==actual_target:
        raise RuntimeError("Exact independently selected distinct source revisions required")
elif approved_previous:
    raise RuntimeError("Approved paired baseline supplied outside paired upgrade scenario")
if upgrade_target and (not commercial or not separate or (windows and os.environ.get("GC_ADC_WINDOWS_TWO_VERSION")!="true")):raise RuntimeError("Explicit licensed two-source fixture required")
licensed_windows=bool(windows and commercial and separate and os.environ.get("GC_ADC_WINDOWS_SIGNED_ACTIVATION")=="true")
if windows and rotation and (not licensed_windows or os.environ.get("GITHUB_EVENT_NAME")!="workflow_dispatch"):
    raise RuntimeError("Explicit hosted signed Windows persistence scenario required")
baseline_only=os.environ.get("GC_ADC_WINDOWS_BASELINE_ONLY")=="true"
if baseline_only and not (licensed_windows and upgrade_target):
    raise RuntimeError("Baseline-only diagnosis requires the two-source Windows fixture")
scenario=os.environ.get("GC_ADC_WINDOWS_ACTIVATION_SCENARIO","integrated")
if scenario not in ("integrated","rollback","positive") or (scenario!="integrated" and (not licensed_windows or upgrade_target)):
    raise RuntimeError("Invalid isolated Windows acceptance scenario")
if commercial and windows and not licensed_windows:raise RuntimeError("Explicit commissioned Windows activation fixture required")
installed=(pathlib.Path(os.environ["ProgramFiles"])/"GatewayCore/ADC") if windows else pathlib.Path("/opt/gatewaycore/adc")
gateway=(installed if separate else pathlib.Path(commercial))/"gateway" if commercial else repo/"artifacts/adc-native/gateway"
l4=(installed if separate else pathlib.Path(commercial))/"l4" if commercial else repo/"artifacts/adc-native/l4"
for binary in (controller,gateway/("GatewayCoreYarp.exe" if windows else "GatewayCoreYarp.dll"),l4/("L4Proxy.exe" if windows else "L4Proxy.dll")):
    if not binary.is_file():raise RuntimeError("Required shipping build artifact missing: "+str(binary))
names=["GatewayCoreYarp","GatewayCoreL4"] if windows else ["gatewaycore-yarp.service","gatewaycore-l4.service"]
def run(args,check=True,timeout=60,env=None):
    r=subprocess.run([str(x) for x in args],capture_output=True,text=True,timeout=timeout,env=env)
    if check and r.returncode:
        # Preserve every bounded sanitized upgrade-stage marker independently
        # of the general output tail. Do not dump arbitrary credential output.
        for line in r.stderr.splitlines():
            if re.fullmatch(r"ADC_UPGRADE_STAGE [a-z-]{1,48}|ADC_UPGRADE_COMMAND_EXIT -?[0-9]{1,10}",line):
                print(line,flush=True)
        raise RuntimeError(f"{args[0]} failed ({r.returncode}): {r.stdout[-4000:]} {r.stderr[-4000:]}")
    return r
def absent(name):
    if windows:
        return run(["sc.exe","query",name],False).returncode==1060
    return run(["systemctl","show",name,"--property=LoadState","--value"],False).stdout.strip()=="not-found"
if licensed_windows:
    if any(absent(n) or "STOPPED" not in run(["sc.exe","query",n],False).stdout for n in names):
        raise RuntimeError("Expected commissioned stopped Windows services")
else:
    if not all(absent(n) for n in names): raise SystemExit("REFUSED: existing native service")
def native(operation,name):
    return run(["sc.exe",operation,name] if windows else ["systemctl",operation,name],False)
def stopped(name):
    if windows:
        return "STOPPED" in run(["sc.exe","query",name],False).stdout
    return run(["systemctl","show",name,"--property=ActiveState","--value"],False).stdout.strip() in ("inactive","failed")
def wait(predicate,label,seconds=40):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        try:
            if predicate(): return
        except (OSError,TimeoutError): pass
        time.sleep(.25)
    raise RuntimeError(label+" timed out")
def bound(kind=socket.SOCK_STREAM,ip="127.0.0.1",port=0,exclusive=True):
    s=socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET,kind)
    try:
        if windows and exclusive:s.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
        s.bind((ip,port))
        return s
    except BaseException:
        s.close()
        raise
def reserve(kind=socket.SOCK_STREAM,ip="127.0.0.1",dual=False):
    # Avoid the normal ephemeral ranges used by client connections, and
    # verify both native transports for the mandatory HTTP/3 listener.
    for _ in range(128):
        port=20000+secrets.randbelow(10000)
        try:
            with bound(kind,ip,port):
                if dual:
                    with bound(socket.SOCK_DGRAM,ip,port):pass
                return port
        except OSError:continue
    raise RuntimeError("Unable to reserve requested native listener transports")
def write(path,value):
    path.write_bytes(json.dumps(value,separators=(",",":")).encode())
    if not windows:path.chmod(0o600)
PHASE3_POLICY_PAYLOAD=b"\xA7"
def policy_echo(data,tag):
    # One byte is indivisible on TCP; normal readiness echo is unchanged.
    return tag+data if tag and data==PHASE3_POLICY_PAYLOAD else data
def echo_tcp(s,tag=b""):
    s.listen()
    while True:
        try: client,_=s.accept()
        except OSError:return
        with client:
            client.settimeout(2)
            try:
                data=client.recv(1024)
                if data:client.sendall(policy_echo(data,tag))
            except OSError:pass
def echo_udp(s,tag=b""):
    while True:
        try:data,peer=s.recvfrom(1024);s.sendto(policy_echo(data,tag),peer)
        except OSError:return
class Backend(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body=b"native-adc-ok"
        self.send_response(200);self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body)
    def log_message(self,*args):pass

@contextlib.contextmanager
def paired_origin(open_tcp):
    # Letting the OS pick a TCP-only ephemeral port can land in a UDP
    # exclusion range on Windows. Bind both transports to an explicit port
    # outside the usual client range and keep both reservations open.
    last_error=None
    for _ in range(128):
        port=20000+secrets.randbelow(10000)
        with contextlib.ExitStack() as sockets:
            try:
                tcp=sockets.enter_context(open_tcp(port))
                udp=sockets.enter_context(bound(socket.SOCK_DGRAM,port=port))
            except OSError as exc:
                winerror=getattr(exc,"winerror",None)
                if exc.errno!=errno.EADDRINUSE and not (windows and winerror in (10013,10048)):
                    raise
                last_error=exc
                continue
            yield tcp,udp
            return
    raise RuntimeError("Unable to reserve a shared TCP/UDP loopback origin") from last_error

def shared_http_udp_origin():
    return paired_origin(lambda port:http.server.ThreadingHTTPServer(("127.0.0.1",port),Backend))

# The Windows TEMP environment can contain an 8.3 short-name alias.
# The independently pinned installer deliberately rejects noncanonical
# paths. Use the already accepted protected commissioning workspace.
fixture_parent=str(pathlib.Path(commercial).resolve(strict=True)) if licensed_windows else None
with tempfile.TemporaryDirectory(prefix="adc-native-dual-",dir=fixture_parent) as temp, bound() as tcp_backend, shared_http_udp_origin() as (backend,udp_backend), contextlib.ExitStack() as resources:
    root=pathlib.Path(temp)
    state=(root/"operator"/"ControlPlane" if separate else pathlib.Path(os.environ["ProgramData"])/"GatewayCoreYarp"/"ControlPlane") if windows else root/"state"
    if state.exists() or (windows and state.parent.exists()):raise SystemExit("REFUSED: existing state")
    created=[];initialized=False
    try:
        run([dotnet,controller,"--disposable-dual-engine","init",state,"0"])
        initialized=True
        cfg=state/"config";candidate=state/"candidate";sec=state/"secrets"
        if commercial and separate:
            # Reuse the independently tested authenticated STARTTLS relay.
            # Install only this disposable CA on the hosted VM, before either
            # managed process starts. No TLS/revocation validation bypass.
            sys.path.insert(0,str(repo/"tests/E2E"))
            from real_smtp_otp import local_smtp, MAIL_USER, MAIL_PASSWORD, plaintext_mail
            mailport=reserve()
            mailbox,mail_ca=resources.enter_context(local_smtp(root,mailport))
            if windows:
                # Only the disposable CA goes in machine trust, which is
                # available to the independently registered SCM account.
                der=ssl.PEM_cert_to_DER_cert(mail_ca.read_text())
                cer=root/"smtp-ca.cer";cer.write_bytes(der)
                certutil=pathlib.Path(os.environ["SystemRoot"])/"System32/certutil.exe"
                powershell=pathlib.Path(os.environ["SystemRoot"])/"System32/WindowsPowerShell/v1.0/powershell.exe"
                cleanup_env=dict(os.environ)
                cleanup_env["GC_ADC_TEST_CA_CERT"]=str(cer)
                def remove_mail_trust():
                    # Remove only the exact disposable certificate bytes. Do
                    # not derive a weak SHA-1 identity for certutil cleanup.
                    script=(
                        "$ErrorActionPreference='Stop';"
                        "$expected=[Convert]::ToBase64String([IO.File]::ReadAllBytes($env:GC_ADC_TEST_CA_CERT));"
                        "$store=[Security.Cryptography.X509Certificates.X509Store]::new("
                        "[Security.Cryptography.X509Certificates.StoreName]::Root,"
                        "[Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine);"
                        "$store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite);"
                        "try{$matches=@();foreach($cert in $store.Certificates){"
                        "if([Convert]::ToBase64String($cert.RawData) -ceq $expected){$matches+=$cert}};"
                        "foreach($cert in $matches){$store.Remove($cert);$cert.Dispose()}}"
                        "finally{$store.Close()}"
                    )
                    run([powershell,"-NoProfile","-NonInteractive","-Command",script],env=cleanup_env)
                resources.callback(remove_mail_trust)
                run([certutil,"-f","-addstore","Root",cer])
            else:
                trust_anchor=pathlib.Path("/usr/local/share/ca-certificates/gatewaycore-adc-"+secrets.token_hex(8)+".crt")
                if trust_anchor.exists() or trust_anchor.is_symlink():
                    raise RuntimeError("Unexpected existing fixture CA")
                def remove_mail_trust():
                    trust_anchor.unlink(missing_ok=True)
                    run(["/usr/sbin/update-ca-certificates"],timeout=90)
                resources.callback(remove_mail_trust)
                with trust_anchor.open("xb") as out:out.write(mail_ca.read_bytes())
                trust_anchor.chmod(0o644)
                run(["/usr/sbin/update-ca-certificates"],timeout=90)
        threading.Thread(target=echo_tcp,args=(tcp_backend,),daemon=True).start()
        threading.Thread(target=echo_udp,args=(udp_backend,),daemon=True).start()
        backend_thread=threading.Thread(target=backend.serve_forever,name="adc-shared-http-origin",daemon=True)
        backend_thread.start()
        # ExitStack closes before the shared-origin context, so stop and join
        # serve_forever before its socket is closed and the interpreter exits.
        def stop_backend():
            print('ADC_FIXTURE_CLEANUP http BEGIN',flush=True)
            backend.shutdown()
            backend.server_close()
            backend_thread.join(timeout=5)
            if backend_thread.is_alive():raise RuntimeError("Shared HTTP origin did not stop")
            print('ADC_FIXTURE_CLEANUP http PASS',flush=True)
        resources.callback(stop_backend)
        def crypto(*args):run([openssl,*args])
        crypto("req","-new","-x509","-nodes","-newkey","rsa:3072","-days","7","-subj","/CN=ADC Disposable CA",
               "-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=keyCertSign,cRLSign",
               "-keyout",sec/"ca.key","-out",sec/"ca.crt")
        def issue(name,san,eku):
            key=sec/(name+".key");csr=sec/(name+".csr");crt=sec/(name+".crt");ext=sec/(name+".ext")
            crypto("req","-new","-newkey","rsa:2048","-nodes","-subj","/CN="+name,"-keyout",key,"-out",csr)
            ext.write_text("subjectAltName="+san+"\nextendedKeyUsage="+eku+"\n")
            crypto("x509","-req","-in",csr,"-CA",sec/"ca.crt","-CAkey",sec/"ca.key","-CAcreateserial",
                   "-days","5","-sha256","-extfile",ext,"-out",crt)
            (sec/(name+".password")).write_text(secrets.token_hex(24))
            crypto("pkcs12","-export","-in",crt,"-inkey",key,"-certfile",sec/"ca.crt","-out",sec/(name+".pfx"),
                   "-passout","file:"+str(sec/(name+".password")))
        issue("traffic","IP:127.0.0.1","serverAuth")
        issue("management","IP:::1","serverAuth")
        issue("client","DNS:adc-ci","clientAuth")
        if not windows:
            crypto("req","-x509","-newkey","rsa:3072","-nodes","-days","7","-subj","/CN=ADC DP",
                   "-addext","basicConstraints=critical,CA:FALSE","-addext","keyUsage=critical,keyEncipherment",
                   "-keyout",sec/"dp.key","-out",sec/"dp.crt")
            (sec/"dp.password").write_text(secrets.token_hex(24))
            crypto("pkcs12","-export","-in",sec/"dp.crt","-inkey",sec/"dp.key","-out",sec/"dp.pfx",
                   "-passout","file:"+str(sec/"dp.password"))
            for f in sec.iterdir():f.chmod(0o600)
        thumb=hashlib.sha256(ssl.PEM_cert_to_DER_cert((sec/"client.crt").read_text())).hexdigest().upper()
        ports=[]
        def unique(kind=socket.SOCK_STREAM,ip="127.0.0.1",dual=False):
            for _ in range(128):
                port=reserve(kind,ip,dual)
                if port not in ports:ports.append(port);return port
            raise RuntimeError("Unable to reserve a distinct listener")
        http_port,https_port,admin,metrics=unique(),unique(dual=True),unique(ip="::1"),unique(ip="::1")
        tcp,udp,vip=unique(),unique(socket.SOCK_DGRAM),unique()
        print(f"Native listener ports: HTTP={http_port} HTTPS3={https_port} ADMIN={admin} METRICS={metrics} TCP={tcp} UDP={udp} VIP={vip}",flush=True)
        if rotation:
            # Separate hosted VM, real authenticated TLS Redis and distinct
            # old/new credentials for each independently licensed role.
            issue("redis","DNS:localhost,IP:127.0.0.1","serverAuth")
            if windows:
                from windows_redis_fixture import stage_redis, trust_disposable_ca, start_redis, run_redis_cli
                redis_server,redis_client=stage_redis(root/"redis-runtime")
                trust_disposable_ca(sec/"ca.crt",root,resources,run)
            else:
                redis_server,redis_client="redis-server","redis-cli"
                anchor=pathlib.Path("/usr/local/share/ca-certificates/gatewaycore-persistence-"+secrets.token_hex(8)+".crt")
                if anchor.exists() or anchor.is_symlink():raise RuntimeError("Existing fixture trust anchor")
                with anchor.open("xb") as out:out.write((sec/"ca.crt").read_bytes())
                anchor.chmod(0o644)
                def remove_redis_trust():
                    anchor.unlink(missing_ok=True)
                    run(["/usr/sbin/update-ca-certificates"],timeout=90)
                resources.callback(remove_redis_trust)
                run(["/usr/sbin/update-ca-certificates"],timeout=90)
            redis_port=unique()
            passwords={role:{side:secrets.token_hex(32) for side in ("old","new","invalid")} for role in ("gateway","l4")}
            observer_secret=secrets.token_hex(24)
            persistence_hmac_keys={role:base64.b64encode(secrets.token_bytes(32)).decode() for role in passwords}
            redis_work=root/"redis"
            if windows:redis_work.mkdir()
            else:redis_work.mkdir(mode=0o700)
            redis_config=redis_work/"redis.conf"
            def private_create(path,data):
                # All Windows destinations are inside fixed, private fixture
                # directories. Exclusive publication cannot replace a link.
                flags=os.O_CREAT|os.O_EXCL|os.O_WRONLY
                flags|=os.O_BINARY if windows else os.O_NOFOLLOW
                fd=os.open(path,flags,0o600)
                with os.fdopen(fd,"wb") as out:
                    out.write(data);out.flush();os.fsync(out.fileno())
            def redis_path(path):
                value=path.as_posix()
                if any(c in value for c in ('"', '\n', '\r')):raise RuntimeError("Invalid disposable Redis path")
                return '"'+value+'"'
            # The MSYS Redis process resolves POSIX paths, not native drive
            # paths. Copy only the fixture TLS files into the protected work
            # directory, then use relative configuration and CLI paths.
            if windows:
                for name in ("redis.crt","redis.key","ca.crt"):
                    private_create(redis_work/name,(sec/name).read_bytes())
                cert,key,ca,directory,logfile="redis.crt","redis.key","ca.crt",".","redis.log"
            else:
                cert,key,ca,directory,logfile=map(redis_path,(sec/"redis.crt",sec/"redis.key",sec/"ca.crt",redis_work,redis_work/"redis.log"))
            lines=["bind 127.0.0.1","protected-mode yes","port 0",f"tls-port {redis_port}",
                f"tls-cert-file {cert}",f"tls-key-file {key}",
                f"tls-ca-cert-file {ca}","tls-auth-clients no",
                "appendonly yes","appendfsync always","maxmemory-policy noeviction",
                f"dir {directory}",'save ""',f"logfile {logfile}",
                "user default on >"+observer_secret+" ~* &* +@all"]
            for role,values in passwords.items():
                lines.append("user "+role+" on >"+values["old"]+" >"+values["new"]+" ~* &* +@all")
            private_create(redis_config,("\n".join(lines)+"\n").encode())
            redis_proc=start_redis(redis_server,redis_work) if windows else subprocess.Popen([str(redis_server),str(redis_config)],cwd=redis_work,
                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            def stop_redis():
                if redis_proc.poll() is None:
                    redis_proc.terminate()
                    try:redis_proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:redis_proc.kill();redis_proc.wait(timeout=5)
            resources.callback(stop_redis)
            def redis_cli(*args):
                try:
                    r=run_redis_cli(redis_client,redis_work,redis_port,observer_secret,*args) if windows else subprocess.run([str(redis_client),"--tls","--cacert",str(sec/"ca.crt"),"-h","127.0.0.1",
                        "-p",str(redis_port),"--raw",*args],env=dict(os.environ,REDISCLI_AUTH=observer_secret),
                        capture_output=True,text=True,timeout=5)
                except subprocess.TimeoutExpired:
                    raise TimeoutError("Disposable Redis observer timed out") from None
                if r.returncode:raise OSError("Disposable Redis observer refused")
                return r.stdout.strip()
            wait(lambda:redis_cli("PING")=="PONG","authenticated TLS Redis startup")
            split_credentials=os.environ.get("GC_ADC_SPLIT_CREDENTIALS")=="true"
            def protected_import_pin(value):
                # The approved manifest binds a salted, expensive verifier for
                # credential-bearing files. Never publish a fast password hash.
                salt=secrets.token_bytes(16)
                derived=hashlib.pbkdf2_hmac("sha256",value,salt,600000,32)
                return "pbkdf2-sha256$600000$"+salt.hex().upper()+"$"+derived.hex().upper()
            def persistence_credential(role,side):
                return passwords[role][side].encode("ascii")
            def persistence_authority(role,side,digest):
                password=passwords[role][side]
                value={"fleetScope":"licensed-rotation-ci","redis":f"localhost:{redis_port},ssl=true,sslHost=localhost,user={role}"+("" if split_credentials else f",password={password}"),
                    "hmacKeyBase64":persistence_hmac_keys[role],"capacity":32}
                if split_credentials:
                    salt=hashlib.sha256(("disposable-"+role+"-"+side).encode()).digest()[:16]
                    value.update(redisCredentialSaltBase64=base64.b64encode(salt).decode(),
                        redisCredentialVerifierBase64=base64.b64encode(hashlib.pbkdf2_hmac("sha256",persistence_credential(role,side),salt,600000,32)).decode())
                if role=="gateway":
                    value.update(clusterId="shared",clusterSha256=digest,lifetimeMinutes=60)
                else:
                    value.update(configurationSha256=digest,listenerNames=["tcp","udp"],lifetimeSeconds=3600)
                return json.dumps(value,separators=(",",":")).encode()
            def binding_snapshot():
                from redis_binding_inventory import binding_snapshot as atomic_binding_snapshot
                https_scope=hashlib.sha256(("licensed-rotation-ci\nshared\n"+fingerprint+"\n32\n60").encode()).hexdigest().upper().encode("ascii")
                def endpoint_id(listener):
                    return hashlib.sha256(("127.0.0.1:"+str(listener.getsockname()[1])).encode()).hexdigest().upper().encode("ascii")
                expected={
                    "HTTPS":(b"a",base64.b64decode(persistence_hmac_keys["gateway"]),https_scope),
                    "TCP":(endpoint_id(tcp_backend),base64.b64decode(persistence_hmac_keys["l4"]),None),
                    "UDP":(endpoint_id(udp_backend),base64.b64decode(persistence_hmac_keys["l4"]),None),
                }
                return atomic_binding_snapshot(redis_port,sec/"ca.crt",observer_secret,expected)
        def files(directory,t,v,marker):
            manifest=[{"id":i,"ip":ip,"port":port,"protocol":proto} for i,ip,port,proto in [
                ("gateway-http","127.0.0.1",http_port,"HTTP"),("gateway-https","127.0.0.1",https_port,"HTTPS3"),
                ("gateway-admin","::1",admin,"ADMIN"),("gateway-metrics","::1",metrics,"METRICS"),
                ("vip-http","127.0.0.1",v,"HTTP"),("tcp","127.0.0.1",t,"TCP"),("udp","127.0.0.1",udp,"UDP")]]
            write(directory/"manifest.json",{"version":1,"listeners":manifest})
            settings={"trafficIp":"127.0.0.1","trafficHttpPort":http_port,"trafficHttpsPort":https_port,
                      "managementIp":"::1","adminPort":admin,"metricsPort":metrics,
                      "trafficPfxPath":str(sec/"traffic.pfx"),"trafficPfxPasswordFile":str(sec/"traffic.password"),
                      "managementPfxPath":str(sec/"management.pfx"),"managementPfxPasswordFile":str(sec/"management.password"),
                      "clientCaPemPath":str(sec/"ca.crt"),"clientThumbprints":[thumb],"allowedAdminCidrs":["::1/128"],
                      "maxConcurrentConnections":128,"httpVersion":"3",
                      "virtualServices":[{"id":"vip-http","ip":"127.0.0.1","port":v,"protocol":"HTTP"}]}
            write(directory/"listeners.json",settings)
            proxy={"Routes":{"base":{"ClusterId":"backend","Match":{"Path":"/api/{**catch-all}"}},
                             "virtual":{"ClusterId":"backend","Match":{"Path":"/api/{**catch-all}"},
                                        "Metadata":{"ADC.VirtualServer.Id":"vip-http"}}},
                   "Clusters":{"backend":{"Destinations":{"a":{"Address":f"http://127.0.0.1:{backend.server_port}/"}},
                     "HealthCheck":{"Active":{"Enabled":True,"Interval":"00:00:01","Timeout":"00:00:01",
                                "Policy":"ConsecutiveFailures","Path":"/api/identity"}}}}}
            if rotation:
                proxy["Routes"]["shared"]={"ClusterId":"shared","Match":{"Path":"/persist"}}
                proxy["Clusters"]["shared"]={"LoadBalancingPolicy":"RoundRobin",
                    "Metadata":{"ADC.Persistence.Profile":"SourceIp","ADC.Persistence.SharedRequired":"true"},
                    "SessionAffinity":{"Enabled":True,"Policy":"GatewayCoreKeyHash",
                        "AffinityKeyName":"GatewayCorePeerIp","FailurePolicy":"Return503Error"},
                    "Destinations":{"a":{"Address":f"http://127.0.0.1:{backend.server_port}/"}}}
            # Explicit empty catalogs make both forward and reverse
            # transitions reviewable; omission must never erase objects.
            for key in ("AdminRealServers","AdminMonitorProfiles","AdminServiceGroups","AdminCrossEngineBindings"):
                proxy[key]={}
            write(directory/"appsettings.json",{"Logging":{"LogLevel":{"Default":"Warning"}},"FixtureMarker":marker,"ReverseProxy":proxy})
            write(directory/"l4.json",{"Tcp":[{"Name":"tcp","ListenHost":"127.0.0.1","ListenPort":t,
                  "Backends":[{"Host":"127.0.0.1","Port":tcp_backend.getsockname()[1]}]}],
                  "Udp":[{"Name":"udp","ListenHost":"127.0.0.1","ListenPort":udp,
                  "Backends":[{"Host":"127.0.0.1","Port":udp_backend.getsockname()[1]}]}]})
            if rotation:
                config=json.loads((directory/"l4.json").read_bytes())
                for protocol in ("Tcp","Udp"):
                    config[protocol][0].update(BalancingPolicy="SourceIpHash",RequireSharedPersistence=True)
                config["Udp"][0].update(UdpProbePayload="probe",UdpProbeExpectedResponse="probe",UdpProbeIntervalSeconds=1)
                write(directory/"l4.json",config)
        files(cfg,tcp,vip,"before")
        active={name:cfg/name for name in ("manifest.json","appsettings.json","l4.json","listeners.json")}
        engine_state=state
        engine_secrets=sec
        if separate:
            commissioned=pathlib.Path(os.environ["ProgramData"])/"GatewayCoreADC" if windows else pathlib.Path("/var/lib/gatewaycore-adc")
            if windows and not licensed_windows:
                app_root=pathlib.Path(os.environ["ProgramFiles"])/"GatewayCore"/"ADC"
                if app_root.exists():raise RuntimeError("Existing engine payload root")
                app_root.mkdir(parents=True)
                shutil.copytree(gateway,app_root/"gateway")
                shutil.copytree(l4,app_root/"l4")
                gateway=app_root/"gateway";l4=app_root/"l4"
                # The workflow parent is PowerShell 7, whose PSModulePath
                # can prevent Windows PowerShell 5.1 loading its own modules.
                legacy_env=dict(os.environ)
                legacy_env["PSModulePath"]=os.pathsep.join([
                    str(pathlib.Path(os.environ["SystemRoot"])/"System32/WindowsPowerShell/v1.0/Modules"),
                    str(pathlib.Path(os.environ["ProgramFiles"])/"WindowsPowerShell/Modules")])
                run([pathlib.Path(os.environ["SystemRoot"])/"System32/WindowsPowerShell/v1.0/powershell.exe",
                     "-NoProfile","-NonInteractive","-File",repo/"ops/adc/Provision-Identities.ps1"],env=legacy_env)
                created.extend(names)
            elif not windows:
                # The licensed quorum harness commissions the controller and
                # both role identities before dispatching this native fixture.
                # Ordinary independent-identity acceptance commissions here.
                if not commercial:
                    run(["bash",repo/"ops/adc/provision-identities.sh"])
            role=commissioned/("gateway" if windows else "gateway-gateway")
            engine_state=role/"state"/"ControlPlane" if windows else role/"state"
            engine_secrets=role/"secrets"
            # Exact same valid TLS and DP credentials used by the baseline,
            # with the private controller client key never imported to engines.
            def rewrite(directory):
                listener=directory/"listeners.json"
                obj=json.loads(listener.read_text())
                for field in ("trafficPfxPath","trafficPfxPasswordFile","managementPfxPath","managementPfxPasswordFile","clientCaPemPath"):
                    obj[field]=str(engine_secrets/pathlib.Path(obj[field]).name)
                write(listener,obj)
            rewrite(cfg)
            source=commissioned/"controller/import"
            import_names=("manifest.json","appsettings.json","listeners.json","l4.json","traffic.pfx","traffic.password","management.pfx","management.password","ca.crt")
            if not windows:import_names+=("dp.pfx","dp.password")
            if commercial:
                # Commercial acceptance must stage the complete bootstrap inventory
                # via the same authenticated installer operation as a customer.
                # Keep the source outside commissioned state, with private ancestry.
                if licensed_windows:
                    # The PowerShell fixture already created a private parent
                    # for SYSTEM and Administrators. Inherit its ACL instead of
                    # adding the OWNER RIGHTS ACE from Python's Windows 0700 mode.
                    external=pathlib.Path(fixture_parent)/("adc-bootstrap-"+secrets.token_hex(16))
                    external.mkdir()
                    resources.callback(shutil.rmtree,external)
                else:
                    external=pathlib.Path(resources.enter_context(tempfile.TemporaryDirectory(
                        prefix="adc-bootstrap-",dir="/root")))
                    external.chmod(0o700)
                for name in import_names:
                    shutil.copyfile((cfg if name.endswith(".json") else sec)/name,external/name)
                    if not windows:(external/name).chmod(0o600)
                def digest(path):return hashlib.sha256(path.read_bytes()).hexdigest().upper()
                write(external/"import.json",{name:digest(external/name) for name in import_names})
                if licensed_windows:
                    setup=pathlib.Path(os.environ["GC_ADC_SIGNED_SETUP"])
                    if digest(setup)!=os.environ["GC_ADC_SIGNED_SETUP_SHA256"]:
                        raise RuntimeError("Signed setup digest changed")
                    stage_prefix=[setup,"stage"]
                    stage_marker="ADC_WINDOWS_AUTHORITY_OPERATION_COMPLETE stage"
                else:
                    release_fixture=pathlib.Path(commercial)
                    verifier=external/"verifier"
                    trust=external/"release-trust.json"
                    shutil.copyfile(release_fixture/"verifier/GatewayCore.ReleasePackageVerifier",verifier)
                    verifier.chmod(0o700)
                    shutil.copyfile(release_fixture/"release/release-trust.json",trust)
                    trust.chmod(0o600)
                    source_pin=(release_fixture/"source.commit").read_text().strip()
                    verifier_pin=(release_fixture/"verifier.sha256").read_text().strip().upper()
                    trust_pin=(release_fixture/"release.sha256").read_text().strip().upper()
                    if digest(verifier)!=verifier_pin or digest(trust)!=trust_pin:
                        raise RuntimeError("Independent bootstrap release pins differ")
                    stage_prefix=["/usr/bin/python3","-I",repo/"ops/adc/stage-commercial-linux.py",
                                  source_pin,verifier,verifier_pin,trust,trust_pin]
                    stage_marker="ADC_LINUX_PROTECTED_EXTERNAL_STAGING_PASS "
                def stage_bootstrap(name,pin,ok):
                    result=run([*stage_prefix,name,external/name,pin],False,timeout=300)
                    expected_exit=0 if ok else 78
                    if result.returncode!=expected_exit:
                        reason=next((line for line in result.stderr.splitlines()
                                     if re.fullmatch(r"ADC_WINDOWS_STAGE_REFUSED [a-z-]{1,24}",line)),"")
                        raise RuntimeError(
                            f"Bootstrap staging for {name} exited {result.returncode}, expected {expected_exit}. {reason}".rstrip())
                    expected=stage_marker if windows else stage_marker+name
                    if ok and result.stdout.strip()!=expected:
                        raise RuntimeError("Protected bootstrap staging evidence absent")
                for name in (*import_names,"import.json"):
                    pin=digest(external/name)
                    stage_bootstrap(name,"0"*64,False)
                    if (source/name).exists():raise RuntimeError("Wrong digest published bootstrap input")
                    stage_bootstrap(name,pin,True)
                    if digest(source/name)!=pin:raise RuntimeError("Staged bootstrap digest differs")
                stage_bootstrap("import.json",digest(external/"import.json"),False)
                if digest(source/"import.json")!=digest(external/"import.json"):
                    raise RuntimeError("Repeated bootstrap staging changed inventory")
                print("ADC_SIGNED_PROTECTED_BOOTSTRAP_STAGING_PASS",flush=True)
            else:
                for name in import_names:
                    shutil.copyfile((cfg if name.endswith(".json") else sec)/name,source/name)
                    if not windows:(source/name).chmod(0o600)
                write(source/"import.json",{name:hashlib.sha256((source/name).read_bytes()).hexdigest().upper() for name in import_names})
            import_pin=hashlib.sha256((source/"import.json").read_bytes()).hexdigest().upper()
            if licensed_windows:
                setup=pathlib.Path(os.environ["GC_ADC_SIGNED_SETUP"])
                if hashlib.sha256(setup.read_bytes()).hexdigest().upper()!=os.environ["GC_ADC_SIGNED_SETUP_SHA256"]:
                    raise RuntimeError("Signed setup digest changed")
                rejected=run([setup,"authority","bootstrap-import","0"*64],False,timeout=300)
                if rejected.returncode!=78 or (commissioned/"shared/manifest.json").exists():
                    raise RuntimeError("Wrong bootstrap pin changed active configuration")
                result=run([setup,"authority","bootstrap-import",import_pin],timeout=300)
                if "ADC_WINDOWS_AUTHORITY_OPERATION_COMPLETE bootstrap-import" not in result.stdout:
                    raise RuntimeError("Signed setup bootstrap import evidence absent")
            else:
                run([dotnet,controller,"--adc-import-bootstrap",import_pin])
            active={"manifest.json":commissioned/"shared/manifest.json",
                    "appsettings.json":role/"config/appsettings.json","listeners.json":role/"config/listeners.json",
                    "l4.json":commissioned/("l4" if windows else "gateway-l4")/"config/l4.json"}
            if not windows and not commercial:
                # Serve only root-owned, non-writable engine payloads.
                app_root=pathlib.Path("/opt/gatewaycore-adc-ci")
                if app_root.exists():raise RuntimeError("Existing engine payload root")
                app_root.mkdir(mode=0o755)
                app_root.chmod(0o755)
                for source_dir,dest in ((gateway,app_root/"gateway"),(l4,app_root/"l4")):
                    shutil.copytree(source_dir,dest)
                    for child in [dest,*dest.rglob("*")]:
                        if child.is_symlink():raise RuntimeError("Linked engine payload")
                        child.chmod(0o755 if child.is_dir() or child.stat().st_mode&0o111 else 0o644)
                gateway=app_root/"gateway";l4=app_root/"l4"
        common={"GATEWAYCORE_ADC_LISTENER_PLAN_FILE":str(active["manifest.json"]),"DOTNET_ROOT":str(pathlib.Path(dotnet).resolve().parent)}
        gw_env={**common,"ASPNETCORE_ENVIRONMENT":"Production","YARP_CONTROL_PLANE_DIR":str(engine_state),
                "YARP_RUNTIME_CONFIG_PATH":str(active["appsettings.json"]),"YARP_LISTENERS_CONFIG_FILE":str(active["listeners.json"])}
        if not windows:gw_env.update({"YARP_LINUX_DP_CERT_PFX_PATH":str(engine_secrets/"dp.pfx"),"YARP_LINUX_DP_CERT_PASSWORD_FILE":str(engine_secrets/"dp.password")})
        if separate:gw_env["GATEWAYCORE_ADC_MANAGED_RUNTIME"]="1"
        l4_env=dict(common)
        managed_scope=None
        if licensed_windows:
            managed_scope=json.loads((commissioned/"controller/quorum/quorum.json").read_text())["scope"]
            if managed_scope!=os.environ["GC_ADC_WINDOWS_SCOPE"]:raise RuntimeError("Commissioned Windows scope differs")
            l4_store=commissioned/"l4/state/commercial-license"
            gw_env["GATEWAYCORE_ADC_LICENSE_SCOPE"]=managed_scope
            l4_env.update({"GATEWAYCORE_ADC_MANAGED_RUNTIME":"1","GATEWAYCORE_ADC_LICENSE_SCOPE":managed_scope,
                           "GATEWAYCORE_ENGINE_LICENSE_DIR":str(l4_store)})
        elif commercial:
            # Copy only the pinned client inventory and credentials into
            # the root-owned fixture directory; keep runner-owned originals
            # and private production credential validation unchanged.
            q=json.loads(pathlib.Path(os.environ["GC_ADC_QUORUM_CONFIG"]).read_text())
            for field in ("caFile","certFile","keyFile"):
                dest=sec/("quorum-"+field+".pem")
                shutil.copyfile(q[field],dest);dest.chmod(0o600);q[field]=str(dest)
            # Keep controller quorum metadata separate from private key material.
            quorum=state/"quorum-client-config.json"
            write(quorum,q)
            if quorum.stat().st_mode & 0o077:
                raise RuntimeError("Quorum client configuration is not private")
            os.environ["GC_ADC_QUORUM_CONFIG"]=str(quorum)
            commercial_root=pathlib.Path(commercial)
            agent=commercial_root/"agent/GatewayCoreGatewayAgent.dll"
            fixture=commercial_root/"fixture/OfflineLicensing.dll"
            license_fixture_keys=commercial_root/"keys"
            # Existing offline license implementation, real installation
            # identity and signed site-bound allocation. No gate bypass.
            def license_engine(binary,store,name,kind,feature):
                env=dict(os.environ,GATEWAYCORE_ENGINE_LICENSE_DIR=str(store))
                request=sec/(name+".gcr");envelope=sec/(name+".lic")
                run([dotnet,binary,"--license-init"],env=env)
                run([dotnet,binary,"--license-request",request],env=env)
                run([dotnet,fixture,kind,license_fixture_keys,request,envelope,feature])
                run([dotnet,binary,"--license-import",envelope],env=env)
            if separate:
                # The integrated shipping runtime requires both role services
                # to bind to the commissioned controller allocation. Read only
                # the public scope digest from the protected controller config.
                managed_scope=json.loads((commissioned/"controller/quorum/quorum.json").read_text())["scope"]
                if (not isinstance(managed_scope,str) or len(managed_scope)!=64 or
                    any(ch not in "0123456789ABCDEF" for ch in managed_scope) or managed_scope!=q["scope"]):
                    raise RuntimeError("Commissioned license scope mismatch")
                gw_env["GATEWAYCORE_ADC_LICENSE_SCOPE"]=managed_scope
                l4_env.update({"GATEWAYCORE_ADC_MANAGED_RUNTIME":"1","GATEWAYCORE_ADC_LICENSE_SCOPE":managed_scope})
                # commercial_controller.py has already issued and verified
                # each license under its permanent, distinct service identity.
                l4_store=commissioned/"gateway-l4/state/commercial-license"
                for account,store in (("gateway-gateway",engine_state/"commercial-license"),
                                      ("gateway-l4",l4_store)):
                    run(["runuser","-u",account,"--","test","-r",store/"license.state"])
            else:
                license_engine(agent,state/"commercial-license","gateway","--ci-adc-fleet-license","dc")
                l4_store=state/"l4-license"
                license_engine(l4/"L4Proxy.dll",l4_store,"l4","--ci-engine-license","l4")
            l4_env["GATEWAYCORE_ENGINE_LICENSE_DIR"]=str(l4_store)
        def install(name,app,exe,env,args=()):
            if windows:
                import winreg
                binary=" ".join('"'+str(x)+'"' for x in (app/(exe+".exe"),*args))
                if separate:
                    # The commissioning tool registered the fixed executable,
                    # identity and environment; only the disposable fixture
                    # transitions startup to demand after verified import.
                    run(["sc.exe","config",name,"start=","disabled" if rotation else "demand"])
                else:
                    run(["sc.exe","create",name,"binPath=",binary,"start=","demand"])
                    created.append(name)
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,r"SYSTEM\CurrentControlSet\Services"+"\\"+name,0,winreg.KEY_SET_VALUE) as key:
                        winreg.SetValueEx(key,"Environment",0,winreg.REG_MULTI_SZ,[k+"="+v for k,v in env.items()])
            else:
                def quote(x):
                    x=str(x)
                    if any(c in x for c in '\n\r"%\\'):raise RuntimeError("unsupported systemd fixture path")
                    return '"'+x+'"'
                account=("gateway-gateway" if name==names[0] else "gateway-l4") if separate else "root"
                unit="[Service]\nType=exec\nUser="+account+"\nUMask=0077\nRestart=on-failure\nRestartSec=20s\nTimeoutStopSec=30s\n"
                # WorkingDirectory is a path directive, not ExecStart argv.
                # Reject unsupported fixture paths instead of emitting quotes.
                if not app.is_absolute() or any(c.isspace() or c in '%"\\' for c in str(app)):
                    raise RuntimeError("unsupported systemd working directory")
                executable=(app/exe,*args) if upgrade_target else (dotnet,app/(exe+".dll"),*args)
                unit+="WorkingDirectory="+str(app)+"\nExecStart="+" ".join(quote(x) for x in executable)+"\n"
                def public_path(value):
                    value=pathlib.Path(value)
                    if not value.is_absolute():
                        raise RuntimeError("Expected absolute native fixture path")
                    return quote(value)[1:-1]
                settings=(
                    'Environment="GATEWAYCORE_ADC_LISTENER_PLAN_FILE={}"\n'
                    'Environment="DOTNET_ROOT={}"\n'
                ).format(public_path(active["manifest.json"]),
                         public_path(pathlib.Path(dotnet).resolve().parent))
                if name==names[0]:
                    # Derive the public credential directory from the fixed
                    # runtime layout, not from password or token values.
                    directory=(engine_state.parent if separate else engine_state)/"secrets"
                    settings+=(
                        'Environment="ASPNETCORE_ENVIRONMENT=Production"\n'
                        'Environment="YARP_CONTROL_PLANE_DIR={}"\n'
                        'Environment="YARP_RUNTIME_CONFIG_PATH={}"\n'
                        'Environment="YARP_LISTENERS_CONFIG_FILE={}"\n'
                        'Environment="YARP_LINUX_DP_CERT_PFX_PATH={}/dp.pfx"\n'
                        'Environment="YARP_LINUX_DP_CERT_PASSWORD_FILE={}/dp.password"\n'
                    ).format(public_path(engine_state),public_path(active["appsettings.json"]),
                             public_path(active["listeners.json"]),public_path(directory),
                             public_path(directory))
                    if separate:
                        settings+='Environment="GATEWAYCORE_ADC_MANAGED_RUNTIME=1"\n'
                    if managed_scope is not None:
                        settings+='Environment="GATEWAYCORE_ADC_LICENSE_SCOPE={}"\n'.format(managed_scope)
                elif name==names[1]:
                    if commercial:
                        settings+='Environment="GATEWAYCORE_ENGINE_LICENSE_DIR={}"\n'.format(public_path(l4_store))
                    if managed_scope is not None:
                        settings+='Environment="GATEWAYCORE_ADC_MANAGED_RUNTIME=1"\n'
                        settings+='Environment="GATEWAYCORE_ADC_LICENSE_SCOPE={}"\n'.format(managed_scope)
                else:
                    raise RuntimeError("Unexpected native service")
                # Check exact parity without allowing env to influence the
                # published bytes. All values in settings are public paths.
                projected=dict(line[len('Environment="'):-1].split("=",1)
                               for line in settings.splitlines())
                if projected!=env:
                    raise RuntimeError("Unexpected service environment; refusing unit publication")
                unit+=settings
                # Boot-policy acceptance requires persistent, installable units.
                # Only the independently commissioned disposable fixture uses them.
                if separate:unit+="[Install]\nWantedBy=multi-user.target\n"
                path=pathlib.Path("/usr/lib/systemd/system" if upgrade_target else "/etc/systemd/system" if separate else "/run/systemd/system")/name
                # Exclusive creation under umask 077; never publish a peer-readable unit.
                with path.open("x",encoding="utf-8") as stream:stream.write(unit)
                path.chmod(0o600);created.append(name)
                run(["systemd-analyze","verify",str(path)])
                run(["systemctl","daemon-reload"])
        install(names[0],gateway,"GatewayCoreYarp",gw_env)
        install(names[1],l4,"L4Proxy",l4_env,[active["l4.json"]])
        if separate and not windows:
            import grp
            # Both engine identities belong to the shared read group. That
            # membership must not let Gateway consume an L4/shared-group
            # reassignment of its role-specific configuration.
            config_path=active["appsettings.json"]
            original=os.stat(config_path)
            try:
                os.chown(config_path,0,grp.getgrnam("gateway-adc-read").gr_gid)
                probe_env=dict(os.environ);probe_env.update(gw_env)
                try:
                    probe=run(["runuser","-u","gateway-gateway","--",dotnet,gateway/"GatewayCoreYarp.dll"],
                              False,timeout=15,env=probe_env)
                except subprocess.TimeoutExpired as ex:
                    raise RuntimeError("Managed Gateway accepted a shared-group configuration and stayed running") from ex
                if probe.returncode==0 or "root:approved-group mode 0640" not in (probe.stdout+probe.stderr):
                    raise RuntimeError("Managed Gateway did not reject a shared-group role configuration")
            finally:
                os.chown(config_path,original.st_uid,original.st_gid)
        licensed_initial=bool(commercial and separate)
        approved_input=None
        if licensed_initial:
            # C# source is UTF-8, including the non-ASCII em dash. Windows'
            # default ANSI code page must never participate in approval.
            # A two-version Windows fixture initially runs the independently
            # pinned PREVIOUS binary, so derive its notice from that revision.
            policy_path="control-center/ManagementPrivacyPolicy.cs"
            if (licensed_windows or paired_upgrade) and upgrade_target:
                installed_source=(pathlib.Path(commercial)/"source.commit").read_text(encoding="ascii").strip()
                if not re.fullmatch(r"[0-9a-f]{40}",installed_source):
                    raise RuntimeError("Invalid pinned previous source")
                git=["git"]
                if paired_upgrade and not windows:
                    # This disposable fixture is root; trust only this exact
                    # hosted checkout for the read-only Git object lookup.
                    git+=["-c","safe.directory="+str(repo)]
                policy_source=subprocess.check_output([*git,"-C",str(repo),"show",installed_source+":"+policy_path],
                                                       timeout=30).decode("utf-8")
            else:
                policy_source=(repo/policy_path).read_text(encoding="utf-8")
            # Match ManagementPrivacyPolicy.Text.ReplaceLineEndings("\\n").
            policy_source=policy_source.replace("\r\n","\n").replace("\r","\n")
            raw=policy_source.split('private const string RawText = """\n',1)[1].split('\n        """;',1)[0]
            if any(line and not line.startswith("        ") for line in raw.splitlines()):
                raise RuntimeError("Unexpected policy literal indentation")
            notice="\n".join(line[8:] if line else "" for line in raw.split("\n"))
            approved_version=hashlib.sha256(notice.encode("utf-8")).hexdigest().upper()
            print("ADC_APPROVED_PRIVACY_VERSION "+approved_version,flush=True)
            approved_input={"username":"native_ci_admin","password":secrets.token_hex(24),
                            "email":"native-ci@example.invalid","privacyVersion":approved_version}
            wrong_version=("1" if approved_input["privacyVersion"][0]=="0" else "0")+approved_input["privacyVersion"][1:]
            files(candidate,tcp,vip,"signed-initial-activation")
            rewrite(candidate)
            # CI-only copy of independently built release authority. Keep
            # these files in the existing private controller directory, not
            # the service-role directories or the signed engine package.
            release_fixture=pathlib.Path(commercial)
            if licensed_windows:
                finalizer_env=dict(os.environ)
            else:
                authority=commissioned/"controller/installer-authority"
                authority.mkdir(mode=0o700)
                for src,dest,mode in ((release_fixture/"verifier/GatewayCore.ReleasePackageVerifier",authority/"verifier",0o700),
                                      (release_fixture/"release/release-trust.json",authority/"trust.json",0o600)):
                    shutil.copyfile(src,dest)
                    dest.chmod(mode)
                source_pin=(release_fixture/"source.commit").read_text().strip()
                verifier_pin=(release_fixture/"verifier.sha256").read_text().strip().upper()
                trust_pin=(release_fixture/"release.sha256").read_text().strip().upper()
                for file,pin in ((authority/"verifier",verifier_pin),(authority/"trust.json",trust_pin)):
                    if hashlib.sha256(file.read_bytes()).hexdigest().upper()!=pin:
                        raise RuntimeError("Independent finalizer release pin mismatch")
                finalizer_env=dict(os.environ,GC_ADC_FINALIZER=str(repo/"ops/adc/complete-commercial-linux.sh"),
                    GC_ADC_FINALIZER_SOURCE=source_pin,GC_ADC_FINALIZER_VERIFIER=str(authority/"verifier"),
                    GC_ADC_FINALIZER_VERIFIER_PIN=verifier_pin,GC_ADC_FINALIZER_TRUST=str(authority/"trust.json"),
                    GC_ADC_FINALIZER_TRUST_PIN=trust_pin)
            def activate(op,seq,approved):
                r=subprocess.run([str(dotnet),str(controller),"--disposable-dual-engine",op,str(state),str(seq)],
                                 input=json.dumps(approved),capture_output=True,text=True,timeout=900 if licensed_windows else 420,env=finalizer_env)
                if approved["password"] in r.stdout or approved["password"] in r.stderr:
                    raise RuntimeError("Activation leaked approved input")
                print(r.stdout,flush=True)
                for line in r.stderr.splitlines():
                    if re.fullmatch(r"ADC_INITIAL_STAGE [a-z-]{1,48}|ADC_INITIAL_TIMING [a-z-]{1,48} [0-9]{1,9}|ADC_BOOT_IDENTITY_QUERY_REFUSED attempt=[1-3] provider=(?:local-wmi|cim) reason=(?:invalid-output|command-refused|command-launch-refused|executable-unavailable|command-timeout|output-limit|permission-denied|query-unavailable|query-timeout|query-provider-failed|query-invalid-result|process-exit)",line):
                        print(line,flush=True)
                if r.returncode or "ADC_NATIVE_"+op.upper().replace("-","_")+"_PASS" not in r.stdout:
                    raise RuntimeError("Signed activation acceptance failed: "+r.stderr[-4000:])
            if rotation:
                # Dedicated pristine paired-authority scenario: no previous
                # activation or administrator bootstrap. The ordinary licensed
                # native fixture still exercises legacy OTP/SSO refusals.
                if (engine_state/"admin-users.json").exists() or not all(stopped(name) for name in names):
                    raise RuntimeError("Pristine paired activation requires absent administrator inventory and stopped engines")
                l4_digest=hashlib.sha256(active["l4.json"].read_bytes()).hexdigest().upper()
                gateway_digest=hashlib.sha256(active["appsettings.json"].read_bytes()).hexdigest().upper()
                fingerprint_command=[dotnet,gateway/"GatewayCoreYarp.dll","--adc-offline-persistence-fingerprint","shared"]
                rejected=run([*fingerprint_command,"0"*64],False,timeout=30)
                if rejected.returncode!=78:raise RuntimeError("Unapproved offline fingerprint accepted")
                result=run([*fingerprint_command,gateway_digest],timeout=30)
                match=re.fullmatch(r"ADC_OFFLINE_PERSISTENCE_FINGERPRINT ([0-9A-F]{64})",result.stdout.strip())
                if not match:raise RuntimeError("Offline typed fingerprint absent")
                fingerprint=match.group(1)
                pair_raw={"gateway":persistence_authority("gateway","old",fingerprint),
                          "l4":persistence_authority("l4","old",l4_digest)}
                pair_stage=commissioned/"controller/persistence-import"
                if windows:run([dotnet,controller,"--disposable-create-windows-persistence-stage"])
                else:pair_stage.mkdir(mode=0o700,exist_ok=True)
                for role,raw in pair_raw.items():private_create(pair_stage/(role+".json"),raw)
                # The independently pinned previous release predates salted
                # import pins. Its signed importer requires exact SHA256
                # inventory digests for the two-version compatibility test.
                pins={role+".json":digest(pair_stage/(role+".json")) if paired_upgrade
                      else protected_import_pin(raw) for role,raw in pair_raw.items()}
                if split_credentials:
                    for role in pair_raw:
                        credential=persistence_credential(role,"old")
                        private_create(pair_stage/(role+".credential"),credential)
                        pins[role+".credential"]=(digest(pair_stage/(role+".credential")) if paired_upgrade
                            else protected_import_pin(credential))
                pair_manifest=json.dumps(pins).encode()
                private_create(pair_stage/"pair.json",pair_manifest)
                pair_pin=hashlib.sha256(pair_manifest).hexdigest().upper()
                if windows:
                    setup=pathlib.Path(finalizer_env["GC_ADC_SIGNED_SETUP"])
                    if digest(setup)!=finalizer_env["GC_ADC_SIGNED_SETUP_SHA256"]:raise RuntimeError("Signed Setup pin differs")
                    def pair_import(pin):return run([setup,"authority","persistence-import","pair-split" if split_credentials else "pair",pin],False,timeout=180)
                    expected_pair="ADC_WINDOWS_AUTHORITY_OPERATION_COMPLETE persistence-import "+("pair-split" if split_credentials else "pair")
                else:
                    base=["/bin/bash","-p",finalizer_env["GC_ADC_FINALIZER"],finalizer_env["GC_ADC_FINALIZER_SOURCE"],
                          finalizer_env["GC_ADC_FINALIZER_VERIFIER"],finalizer_env["GC_ADC_FINALIZER_VERIFIER_PIN"],
                          finalizer_env["GC_ADC_FINALIZER_TRUST"],finalizer_env["GC_ADC_FINALIZER_TRUST_PIN"],pair_stage/"pair.json"]
                    def pair_import(pin):return run([*base,pin,"persistence-import-pair-split" if split_credentials else "persistence-import-pair"],False,timeout=180)
                    expected_pair="ADC_LINUX_SIGNED_PERSISTENCE_IMPORTED "+finalizer_env["GC_ADC_FINALIZER_SOURCE"]+(" pair-split" if split_credentials else " pair")
                try:
                    role_accounts=("gateway","l4") if windows else ("gateway-gateway","gateway-l4")
                    def authority_absent():
                        return not (commissioned/"controller/persistence-pair-install.json").exists() and not any(
                            (commissioned/account/"config"/name).exists()
                            for account in role_accounts for name in
                            ("persistence.json","persistence.sha256","persistence.json.pair-pending","persistence.sha256.pair-pending"))
                    if pair_import("0"*64).returncode!=78 or not authority_absent():
                        raise RuntimeError("Wrong signed paired pin changed authority")
                    # A different, valid Redis credential alone must invalidate
                    # the original exact-byte manifest, even though it would
                    # authenticate to the same disposable Redis instance.
                    staged_l4=pair_stage/"l4.json"
                    changed_l4=persistence_authority("l4","new",l4_digest)
                    if changed_l4==pair_raw["l4"]:
                        raise RuntimeError("Disposable credential substitution fixture not distinct")
                    staged_l4.unlink()
                    try:
                        private_create(staged_l4,changed_l4)
                        refused=pair_import(pair_pin)
                        if refused.returncode!=78 or not authority_absent():
                            raise RuntimeError("Signed pair accepted credential-only substitution or changed authority")
                    finally:
                        staged_l4.unlink(missing_ok=True)
                        private_create(staged_l4,pair_raw["l4"])
                    print("ADC_SIGNED_PAIR_CREDENTIAL_SUBSTITUTION_REFUSED",flush=True)
                    result=pair_import(pair_pin)
                    if result.returncode or expected_pair not in result.stdout.splitlines():
                        raise RuntimeError(f"Signed paired import evidence absent (exit {result.returncode})")
                    if windows:
                        for name in names:run(["sc.exe","config",name,"start=","demand"])
                finally:
                    for name in ("gateway.json","l4.json","pair.json","gateway.credential","l4.credential"):(pair_stage/name).unlink(missing_ok=True)
                for name,path in active.items():(candidate/name).write_bytes(path.read_bytes())
                changed=json.loads((candidate/"appsettings.json").read_bytes())
                changed["FixtureMarker"]="paired-signed-activation"
                write(candidate/"appsettings.json",changed)
                for role,raw in pair_raw.items():
                    private_create(candidate/(role+"-authority.json"),raw)
                    if split_credentials:private_create(candidate/(role+"-credential"),persistence_credential(role,"old"))
                if (engine_state/"admin-users.json").exists() or not all(stopped(name) for name in names):
                    raise RuntimeError("Offline authority provisioning changed runtime state")
                if paired_refusal:
                    activate("paired-activation-rollback",105,dict(approved_input,privacyVersion=wrong_version))
                    if not all(stopped(name) for name in names) or (engine_state/"admin-users.json").exists():
                        raise RuntimeError("Pristine paired refusal did not restore stopped uninitialized baseline")
                    if any((commissioned/account/"config"/name).exists()
                           for account in role_accounts
                           for name in ("persistence.json","persistence.sha256")):
                        raise RuntimeError("Combined rollback left provisioned authority files")
                    from redis_binding_inventory import assert_empty_inventory
                    assert_empty_inventory(redis_port,sec/"ca.crt",observer_secret)
                    print("ADC_LICENSED_PRISTINE_REDIS_EMPTY_INVENTORY_PASS",flush=True)
                    print("ADC_LICENSED_PRISTINE_PAIRED_ACTIVATION_ROLLBACK_PASS",flush=True)
                    raise SystemExit(0)
                activate("paired-activation-commit",105,approved_input)
                print("ADC_LICENSED_PRISTINE_PAIRED_ACTIVATION_PASS",flush=True)
            elif scenario!="positive":
                activate("activation-rollback",101,dict(approved_input,privacyVersion=wrong_version))
                if not all(stopped(name) for name in names):
                    raise RuntimeError("Signed refusal did not restore stopped services")
            if scenario=="rollback":
                print("ADC_WINDOWS_ISOLATED_SIGNED_ROLLBACK_PASS",flush=True)
                raise SystemExit(0) # finally still restores/disables disposable services
            if not rotation:activate("activation-commit",102,approved_input)
            if baseline_only:
                print("ADC_WINDOWS_PINNED_PREVIOUS_BASELINE_PASS",flush=True)
                raise SystemExit(0)
        else:
            for name in reversed(names):
                r=native("start",name)
                if r.returncode:
                    if not windows:print(run(["systemctl","status","--no-pager",name],False).stdout,flush=True)
                    raise RuntimeError(r.stdout+r.stderr)
        base=f"http://127.0.0.1:{http_port}"
        context=ssl.create_default_context(cafile=str(sec/"ca.crt"))
        context.load_cert_chain(str(sec/"client.crt"),str(sec/"client.key"))
        jar=http.cookiejar.CookieJar()
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=context),
                                          urllib.request.HTTPCookieProcessor(jar))
        def http_ready():
            with opener.open(base+"/gateway/health/ready",timeout=2) as r:return r.status==200
        try:
            wait(http_ready,"actual gateway health")
        except RuntimeError:
            # Report native state only, not credentials or unit environment.
            for name in names:
                args=["sc.exe","queryex",name] if windows else ["systemctl","show",name,"--property=ActiveState,SubState,Result,ExecMainCode,ExecMainStatus,MainPID,NRestarts"]
                print(name+" startup state: "+run(args,False).stdout,flush=True)
            raise
        if licensed_initial:
            evidence=commissioned/("l4" if windows else "gateway-l4")/"state/l4-health.json"
            def probe_evidence():
                report=json.loads(evidence.read_bytes())
                if report["configSha256"]!=hashlib.sha256(active["l4.json"].read_bytes()).hexdigest().upper():
                    return False
                if report["schema"]!=1 or report["running"] is not True or report["processId"]<=0:
                    return False
                members={(x["protocol"],x["listener"]):x for x in report["members"]}
                tcp_member=members[("TCP","tcp")]
                udp_member=members[("UDP","udp")]
                if tcp_member["status"]!="healthy" or not tcp_member["observedUtc"]:
                    return False
                if rotation:
                    if udp_member["status"]!="healthy" or not udp_member["observedUtc"] or report.get("authorityReady") is not True:
                        return False
                elif udp_member["status"]!="not-configured" or udp_member["observedUtc"] is not None:
                    raise RuntimeError("Unprobed UDP member falsely reported as healthy")
                if not windows:
                    if evidence.stat().st_mode&0o777!=0o600:
                        raise RuntimeError("L4 diagnostic evidence is not private")
                    if run(["runuser","-u","gateway-gateway","--","test","-r",evidence],False).returncode!=1:
                        raise RuntimeError("Gateway principal can read L4 private evidence or access check failed")
                return True
            wait(probe_evidence,"actual L4 probe evidence")
            print("ADC_LICENSED_L4_PROBE_EVIDENCE_PASS",flush=True)
        admin_base=f"https://[::1]:{admin}"
        def admin_call(method,path,data=None,csrf=None):
            headers={"Accept":"application/json"}
            if data is not None:headers["Content-Type"]="application/json"
            if csrf:headers["X-CSRF-Token"]=csrf
            req=urllib.request.Request(admin_base+path,data=None if data is None else json.dumps(data).encode(),headers=headers,method=method)
            with opener.open(req,timeout=10) as r:return json.loads(r.read())
        # The public health route can answer before the separate IPv6
        # management listener has completed binding. Do not race the
        # one-shot bootstrap POST: wait for the actual management socket.
        def admin_listener_ready():
            with socket.create_connection(("::1",admin),timeout=2):return True
        wait(admin_listener_ready,"actual IPv6 management listener")
        # Exercise the shipping initial-session class on the live pinned
        # management listener, not a simulated login or a pre-minted cookie.
        initial_session=admin_call("GET","/admin/api/session")
        if licensed_initial:
            if not initial_session["initialized"] or initial_session["privacyVersion"]!=approved_input["privacyVersion"]:
                raise RuntimeError("Signed stopped-baseline activation did not establish approved administrator")
        else:
            if initial_session["initialized"]:
                raise RuntimeError("Expected fresh management state")
            approved_input={"username":"native_ci_admin","password":secrets.token_hex(24),
                            "email":"native-ci@example.invalid","privacyVersion":initial_session["privacyVersion"]}
        def initial_management(scenario,approved):
            result=subprocess.run([str(dotnet),str(controller),"--disposable-dual-engine","initial-management",
                                   str(state),str(scenario)],input=json.dumps(approved),capture_output=True,
                                  text=True,timeout=30)
            # Captured child-process output must never contain the supplied
            # disposable credential, even in a refusal or an exception.
            if approved["password"] in result.stdout or approved["password"] in result.stderr:
                raise RuntimeError("Initial management command leaked approved input")
            if result.returncode or "ADC_INITIAL_MANAGEMENT_NATIVE_"+str(scenario)+"_PASS" not in result.stdout:
                raise RuntimeError("Native initial management scenario failed: "+str(scenario)+
                                   " (exit "+str(result.returncode)+")")
        wrong_version=("1" if approved_input["privacyVersion"][0]=="0" else "0")+approved_input["privacyVersion"][1:]
        initial_management(0,dict(approved_input,privacyVersion=wrong_version))
        initial_management(3,approved_input)
        if admin_call("GET","/admin/api/session")["initialized"]!=licensed_initial:
            raise RuntimeError("Unapproved management input mutated account state")
        initial_management(1,approved_input)
        if not admin_call("GET","/admin/api/session")["initialized"]:
            raise RuntimeError("Shipping bootstrap did not initialize account state")
        initial_management(2,approved_input)
        initial_management(4,dict(approved_input,password=secrets.token_hex(24)))
        # Obtain the baseline fixture session through the real existing-user
        # login so the original deployment/rollback acceptance still runs.
        result=admin_call("POST","/admin/api/login",{"username":approved_input["username"],
                          "password":approved_input["password"],"provider":"local"})
        if not result.get("authenticated"):
            raise RuntimeError("Baseline management login refused")
        print("ADC_NATIVE_INITIAL_MANAGEMENT_BOOTSTRAP_LOGIN_REFUSALS_PASS",flush=True)
        session=admin_call("GET","/admin/api/session")
        # A new login must not inherit another session's acknowledgement.
        if session["privacyAccepted"] or not session["authenticated"] or session["username"]!="native_ci_admin":
            raise RuntimeError("Unexpected baseline login or privacy state")
        def privacy_refusal(version,csrf,status):
            try:
                admin_call("POST","/admin/api/privacy/accept",{"version":version},csrf)
            except urllib.error.HTTPError as exc:
                if exc.code!=status:raise RuntimeError("Unexpected privacy refusal status") from None
                exc.close()
            else:
                raise RuntimeError("Unapproved privacy acknowledgement accepted")
            if admin_call("GET","/admin/api/session")["privacyAccepted"]:
                raise RuntimeError("Rejected privacy request mutated acknowledgement")
            if any(cookie.name=="GatewayCorePrivacy" for cookie in jar):
                raise RuntimeError("Rejected privacy request issued acknowledgement cookie")
        privacy_refusal(session["privacyVersion"],None,403)
        privacy_refusal(session["privacyVersion"],"wrong-csrf",403)
        privacy_refusal(wrong_version,session["csrf"],409)
        admin_call("POST","/admin/api/privacy/accept",{"version":session["privacyVersion"]},session["csrf"])
        accepted=admin_call("GET","/admin/api/session")
        if not accepted["privacyAccepted"] or accepted["privacyVersion"]!=session["privacyVersion"]:
            raise RuntimeError("Approved privacy acknowledgement not confirmed")
        accounts=admin_call("GET","/admin/api/users")
        if len(accounts)!=1 or accounts[0]["username"]!="native_ci_admin" or accounts[0]["role"]!="Administrator":
            raise RuntimeError("Initial bootstrap/login changed administrator inventory")
        print("ADC_NATIVE_CSRF_PRIVACY_SINGLE_ADMIN_PASS",flush=True)
        if licensed_initial and not rotation:
            # Enable a verified real mail relay through the authenticated
            # product API, not by replacing private state or faking a challenge.
            mail={"enabled":False,"host":"127.0.0.1","port":mailport,
                  "from":"noreply@example.invalid","username":MAIL_USER,
                  "password":MAIL_PASSWORD,"startTls":True}
            admin_call("POST","/admin/api/mail",mail,accepted["csrf"])
            if not admin_call("POST","/admin/api/mail/test",{},accepted["csrf"]).get("tested"):
                raise RuntimeError("Actual SMTP delivery test did not pass")
            if len(mailbox.messages)!=1 or mailbox.auth_calls<1:
                raise RuntimeError("Actual authenticated relay evidence missing")
            # The delivery proof binds the already encrypted saved password.
            # Resending plaintext encrypts it again and invalidates that proof.
            mail["password"]=""
            mail["enabled"]=True
            admin_call("POST","/admin/api/mail",mail,accepted["csrf"])
            if not admin_call("GET","/admin/api/mail")["enabled"]:
                raise RuntimeError("Interactive OTP was not enabled")
            # The initial-install fixture explicitly restored manual startup
            # after proving the committed boot receipt. Stop both processes
            # to establish a genuine signed stopped-baseline retry.
            before_otp={name:f.read_bytes() for name,f in active.items()}
            users_file=engine_state/"admin-users.json"
            original_users=users_file.read_bytes()
            for name in names:
                if native("stop",name).returncode:
                    raise RuntimeError("Unable to establish OTP stopped baseline")
            for name in names:wait(lambda:stopped(name),"OTP stopped baseline")
            delivered=len(mailbox.messages)
            activate("activation-rollback",103,approved_input)
            if len(mailbox.messages)<=delivered:
                raise RuntimeError("Installer refused without actual delivered OTP challenge")
            if not all(stopped(name) for name in names):
                raise RuntimeError("Interactive OTP refusal left a service running")
            if any(active[name].read_bytes()!=data for name,data in before_otp.items()) or users_file.read_bytes()!=original_users:
                raise RuntimeError("OTP refusal altered approved configuration or administrator inventory")
            # Resume only the disposable fixture for remaining native
            # deployment tests. Authenticate with the real delivered OTP,
            # then restore its original disabled-OTP test configuration.
            jar.clear()
            for name in reversed(names):
                if native("start",name).returncode:
                    raise RuntimeError("Disposable fixture restart failed")
            wait(http_ready,"Gateway after OTP refusal")
            wait(admin_listener_ready,"management after OTP refusal")
            if admin_call("GET","/admin/api/session")["authenticated"]:
                raise RuntimeError("Unauthenticated client has installer session")
            delivered=len(mailbox.messages)
            challenge=admin_call("POST","/admin/api/login",{"username":approved_input["username"],
                "password":approved_input["password"],"provider":"local"})
            if not challenge.get("otpRequired") or challenge.get("authenticated") or len(mailbox.messages)!=delivered+1:
                raise RuntimeError("Actual interactive challenge missing")
            if any(c.name in ("GatewayCoreYarpAdmin","GatewayCorePrivacy") for c in jar):
                raise RuntimeError("Challenge issued authentication cookies before OTP")
            codes=re.findall(r"\b[0-9]{6}\b",plaintext_mail(mailbox.messages[-1]))
            if len(codes)!=1:raise RuntimeError("Unexpected disposable OTP message format")
            if not admin_call("POST","/admin/api/login/verify",{"challengeId":challenge["challengeId"],"code":codes[0]}).get("authenticated"):
                raise RuntimeError("Actual OTP verification refused")
            session=admin_call("GET","/admin/api/session")
            admin_call("POST","/admin/api/privacy/accept",{"version":session["privacyVersion"]},session["csrf"])
            session=admin_call("GET","/admin/api/session")
            mail["enabled"]=False
            admin_call("POST","/admin/api/mail",mail,session["csrf"])
            if admin_call("GET","/admin/api/mail")["enabled"]:
                raise RuntimeError("Disposable relay state not restored")
            print("ADC_LICENSED_SIGNED_INSTALL_INTERACTIVE_OTP_ROLLBACK_PASS",flush=True)
        if licensed_windows and not upgrade_target and not rotation:
            # A real enterprise policy requiring interactive federation
            # must reject this existing non-recovery administrator before
            # issuing any session. No token is minted or IdP contacted for
            # the local-login refusal; shared revocation Redis is optional
            # for this test and is not replaced by a fake authority.
            import winreg
            oidc=engine_secrets/"disposable-oidc.json"
            client_secret=engine_secrets/"disposable-oidc-client.secret"
            if oidc.exists() or client_secret.exists():
                raise RuntimeError("Unexpected existing SSO fixture inputs")
            audit_file=engine_state/"admin-audit.jsonl"
            def denied_count():
                return sum(1 for line in audit_file.read_text(encoding="utf-8").splitlines()
                           if json.loads(line).get("action")=="ENTERPRISE_LOCAL_LOGIN_DENIED")
            before_denied=denied_count()
            approved_bytes={name:f.read_bytes() for name,f in active.items()}
            before_users=users_file.read_bytes()
            for name in names:
                if native("stop",name).returncode:raise RuntimeError("SSO stopped baseline unavailable")
            for name in names:wait(lambda n=name:stopped(n),"SSO stopped baseline "+name)
            service_key=r"SYSTEM\CurrentControlSet\Services\GatewayCoreYarp"
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,service_key,0,winreg.KEY_QUERY_VALUE|winreg.KEY_SET_VALUE) as key:
                previous,kind=winreg.QueryValueEx(key,"Environment")
                if kind!=winreg.REG_MULTI_SZ or any(v.startswith("GATEWAY_OIDC_") for v in previous):
                    raise RuntimeError("Unexpected existing SSO service configuration")
                try:
                    with client_secret.open("x",encoding="utf-8") as output:output.write(secrets.token_hex(32))
                    with oidc.open("x",encoding="utf-8") as output:
                        json.dump({"Issuer":"https://idp.example.invalid","ClientId":"adc-disposable",
                                   "ClientSecretFile":str(client_secret),"ManagementOrigin":admin_base,
                                   "RequiredAcr":"urn:fixture:mfa","RequiredAmr":"fido2",
                                   "BreakGlassUsername":"recovery_admin",
                                   "Accounts":[{"Subject":"native-ci-subject","Username":approved_input["username"],
                                                "Group":"adc-admins","Role":"Administrator"}]},output)
                    for path in (oidc,client_secret):
                        run([pathlib.Path(os.environ["SystemRoot"])/"System32/icacls.exe",path,"/setowner","*S-1-5-32-544"])
                    desired=previous+["GATEWAY_OIDC_CONFIG_FILE="+str(oidc)]
                    winreg.SetValueEx(key,"Environment",0,winreg.REG_MULTI_SZ,desired)
                    if winreg.QueryValueEx(key,"Environment")[0]!=desired:
                        raise RuntimeError("SSO service definition readback differs")
                    # The signed transaction pins the new exact native
                    # definition and must reach actual authenticated readiness,
                    # then record rollback when the local login is refused.
                    activate("activation-rollback",104,approved_input)
                    if denied_count()<=before_denied:
                        raise RuntimeError("Installer refusal did not reach actual enterprise local-login denial")
                    if not all(stopped(name) for name in names):
                        raise RuntimeError("SSO refusal left a service running")
                    if any(active[n].read_bytes()!=v for n,v in approved_bytes.items()) or users_file.read_bytes()!=before_users:
                        raise RuntimeError("SSO refusal changed approved files or administrator inventory")
                    print("ADC_WINDOWS_SIGNED_INSTALL_ENTERPRISE_SSO_ROLLBACK_PASS",flush=True)
                finally:
                    if not all(stopped(name) for name in names):
                        raise RuntimeError("SSO fixture stopped state unconfirmed; preserve protected inputs")
                    winreg.SetValueEx(key,"Environment",0,winreg.REG_MULTI_SZ,previous)
                    if winreg.QueryValueEx(key,"Environment")[0]!=previous:
                        raise RuntimeError("SSO fixture definition restoration failed")
                    oidc.unlink(missing_ok=True);client_secret.unlink(missing_ok=True)
            print("ADC_WINDOWS_SIGNED_NATIVE_RAFT_ACTIVATION_PASS",flush=True)
            raise SystemExit(0)
        del approved_input
        cookies={c.name:c.value for c in jar}
        write(sec/"session.json",{"session":cookies["GatewayCoreYarpAdmin"],"privacy":cookies["GatewayCorePrivacy"]})
        def readiness():
            result=admin_call("GET","/admin/api/adc-deployment-readiness")
            return result["ready"] and result["gatewayConfigSha256"]==hashlib.sha256(active["appsettings.json"].read_bytes()).hexdigest().upper()
        wait(readiness,"actual authenticated startup proof")
        def invoke(op,seq):
            r=run([dotnet,controller,"--disposable-dual-engine",op,state,str(seq)],False,timeout=420)
            print(r.stdout,flush=True)
            marker="ADC_NATIVE_DUAL_"+op.removeprefix("persistence-").upper()+"_PASS"
            if r.returncode or marker not in r.stdout:
                raise RuntimeError("native transaction failed: "+r.stderr[-10000:])
        def run_persistence():
            # The first licensed activation already provisioned both roles.
            # Confirm the live authenticated model matches the offline typed
            # fingerprint, not merely the expected staged bytes.
            observed_fingerprint=admin_call("GET","/admin/api/virtual-servers/persistence-fingerprint/shared")["clusterSha256"]
            if observed_fingerprint!=fingerprint:raise RuntimeError("Live typed fingerprint differs from independently pinned offline observation")
            print("ADC_OFFLINE_LIVE_PERSISTENCE_FINGERPRINT_MATCH_PASS",flush=True)
            def shared_http(expected):
                try:
                    with opener.open(f"https://127.0.0.1:{https_port}/persist",timeout=5) as response:
                        return expected==200 and response.status==200 and response.read()==b"native-adc-ok"
                except urllib.error.HTTPError as exc:
                    status=exc.code;exc.close();return expected==status
            def all_traffic():
                if not shared_http(200):return False
                payload=b"native-adc-echo"
                with socket.create_connection(("127.0.0.1",tcp),timeout=3) as client:
                    client.sendall(payload);reply=b""
                    while len(reply)<len(payload):
                        chunk=client.recv(len(payload)-len(reply))
                        if not chunk:break
                        reply+=chunk
                    if reply!=payload:return False
                with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as client:
                    client.settimeout(3);client.connect(("127.0.0.1",udp));client.send(payload)
                    return client.recv(1024)==payload
            wait(all_traffic,"real commissioned shared HTTPS TCP UDP")
            baseline=binding_snapshot()
            if len(baseline)!=3 or any(not value for value in baseline.values()):
                raise RuntimeError("Expected actual Redis bindings for all three protocols")
            print("ADC_LICENSED_REDIS_ATOMIC_INVENTORY_PASS protocols=3",flush=True)
            if windows:
                from redis_binding_inventory import legacy_raw_diagnostic
                legacy_raw_diagnostic(redis_cli,baseline)
                # Recover the actual licensed bindings from the durable AOF,
                # not just a disposable key from the separate runtime smoke.
                # The existing live routes must reconnect to the same Redis.
                global redis_proc
                redis_proc.kill()
                redis_proc.wait(timeout=10)
                redis_proc=start_redis(redis_server,redis_work)
                wait(lambda:redis_cli("PING")=="PONG","Windows Redis AOF restart",seconds=60)
                if binding_snapshot()!=baseline:
                    raise RuntimeError("Windows Redis AOF lost actual licensed bindings")
                wait(all_traffic,"licensed traffic after Windows Redis AOF restart",seconds=60)
                if binding_snapshot()!=baseline:
                    raise RuntimeError("Windows Redis reconnect changed licensed bindings")
                print("ADC_WINDOWS_LICENSED_REDIS_AOF_BINDING_RECOVERY_PASS",flush=True)
            role_dirs={role:commissioned/account/"config" for role,account in zip(("gateway","l4"),role_accounts)}
            def exact_authorities():
                return {role:tuple((directory/name).read_bytes() for name in (("persistence.json","persistence.sha256","persistence.json.redis-credential") if split_credentials else ("persistence.json","persistence.sha256")))
                    for role,directory in role_dirs.items()}
            if paired_upgrade:
                run_two_version_upgrade(all_traffic, binding_snapshot, exact_authorities, baseline)
                return
            def prepare_rotation(gateway_side,l4_side):
                for name,path in active.items():(candidate/name).write_bytes(path.read_bytes())
                for role,side,digest in (("gateway",gateway_side,fingerprint),("l4",l4_side,l4_digest)):
                    target=candidate/(role+"-authority.json")
                    target.unlink(missing_ok=True)
                    private_create(target,persistence_authority(role,side,digest))
                    if split_credentials:
                        target=candidate/(role+"-credential")
                        target.unlink(missing_ok=True)
                        private_create(target,persistence_credential(role,side))
            prepare_rotation("new","new")
            invoke("persistence-commit",106)
            wait(all_traffic,"signed rotated shared HTTPS TCP UDP")
            committed=exact_authorities()
            for role in role_dirs:
                raw=(candidate/(role+"-authority.json")).read_bytes()
                expected=(raw,hashlib.sha256(raw).hexdigest().upper().encode())
                if split_credentials:expected+=((candidate/(role+"-credential")).read_bytes(),)
                if committed[role]!=expected:
                    raise RuntimeError("Rotated authority differs from signed candidate")
            if binding_snapshot()!=baseline:raise RuntimeError("Rotation changed existing Redis bindings")
            print("ADC_LICENSED_REDIS_SIGNED_ROTATION_ASSIGNMENT_PASS",flush=True)
            # L4 candidate is valid but Gateway authentication is invalid:
            # actual partial startup must restore both role settings and pins.
            prepare_rotation("invalid","old")
            invoke("persistence-rollback",107)
            wait(all_traffic,"restored shared HTTPS TCP UDP")
            if exact_authorities()!=committed or binding_snapshot()!=baseline:
                raise RuntimeError("Signed rollback changed prior authority or Redis bindings")
            print("ADC_LICENSED_REDIS_SIGNED_ROTATION_ROLLBACK_PASS",flush=True)
            if split_credentials:
                prepare_rotation("old","old")
                invoke("persistence-interrupt",108)
                wait(all_traffic,"recovered interrupted shared HTTPS TCP UDP")
                if exact_authorities()!=committed or binding_snapshot()!=baseline:
                    raise RuntimeError("Interrupted rotation changed original authority or bindings")
                print("ADC_LICENSED_REDIS_SPLIT_INTERRUPTION_RECOVERY_PASS",flush=True)
            if windows:print("ADC_WINDOWS_LICENSED_PAIRED_ACTIVATION_REDIS_ROTATION_PASS",flush=True)
            print("ADC_LICENSED_NATIVE_RAFT_ACCEPTANCE_PASS",flush=True)
            raise SystemExit(0)
        def run_two_version_upgrade(traffic=None, bindings=None, authorities=None, binding_baseline=None):
            # A second separately compiled source, signed by the disposable
            # release authority. Never relabel one installed binary as another.
            target=pathlib.Path(upgrade_target)
            previous=(pathlib.Path(commercial)/"source.commit").read_text().strip()
            selected=(target/"source.commit").read_text().strip()
            if previous==selected:raise RuntimeError("Distinct built source revisions required")
            def engine_hashes(directory):
                return {role:hashlib.sha256((directory/role/(exe+".dll")).read_bytes()).digest()
                        for role,exe in (("gateway","GatewayCoreYarp"),("l4","L4Proxy"))}
            previous_hashes=engine_hashes(installed)
            target_hashes=engine_hashes(target/"payload" if windows else target)
            if any(previous_hashes[role]==target_hashes[role] for role in previous_hashes):
                raise RuntimeError("Distinct compiled engine assemblies required")
            worker=target/"payload" if windows else root/"upgrade-worker"
            if not windows:
                worker.mkdir(mode=0o700)
                for role in ("gateway","l4"):shutil.copytree(target/role,worker/role)
            for child in worker.rglob("*"):
                if child.is_symlink():raise RuntimeError("Linked detached worker")
                if not windows:child.chmod(0o700 if child.is_dir() or child.name in ("GatewayCoreYarp","L4Proxy") else 0o600)
            authority=commissioned/"controller/installer-authority"
            verifier=pathlib.Path(os.environ["GC_ADC_FINALIZER_VERIFIER"]) if windows else authority/"verifier"
            trust=pathlib.Path(os.environ["GC_ADC_FINALIZER_TRUST"]) if windows else authority/"trust.json"
            trust_pin=hashlib.sha256(trust.read_bytes()).hexdigest().upper()
            if trust_pin!=(pathlib.Path(commercial)/"release.sha256").read_text().strip().upper() or hashlib.sha256(verifier.read_bytes()).hexdigest().upper()!=(pathlib.Path(commercial)/"verifier.sha256").read_text().strip().upper():
                raise RuntimeError("Independent upgrade authority digest mismatch")
            verify_env={"PATH":"/usr/bin:/bin","HOME":"/root","DOTNET_BUNDLE_EXTRACT_BASE_DIR":str(authority/"bundle")}
            if windows:
                setup=pathlib.Path(os.environ["GC_ADC_UPGRADE_SETUP"])
                if hashlib.sha256(setup.read_bytes()).hexdigest().upper()!=os.environ["GC_ADC_UPGRADE_SETUP_SHA256"]:raise RuntimeError("Target signed Setup pin differs")
                result=run([setup,"upgrade-stage",worker],timeout=300)
                marker="ADC_WINDOWS_EXCHANGE_PREPARED "+selected
            else:
                result=run([verifier,"prepare-linux-exchange",worker,selected,trust,trust_pin],timeout=180,env=verify_env)
                marker="ADC_LINUX_EXCHANGE_PREPARED "+selected
            if result.stdout.strip()!=marker:raise RuntimeError("Missing signed target staging evidence")
            upgrade_env=dict(os.environ,GC_ADC_UPGRADE_WORKER=str(worker),GC_ADC_UPGRADE_TARGET_SOURCE=selected)
            def native_upgrade(operation,sequence):
                if paired_upgrade:
                    # Avoid dumping arbitrary worker output from authority-bearing tests.
                    result=run([dotnet,controller,"--disposable-dual-engine","paired-"+operation,state,str(sequence)],
                               False,timeout=2100,env=upgrade_env)
                    from windows_redis_upgrade_evidence import require_paired_terminal
                    require_paired_terminal(result,operation,split_credentials)
                else:
                    result=run([dotnet,controller,"--disposable-dual-engine",operation,state,str(sequence)],timeout=2100,env=upgrade_env)
                    print(result.stdout,flush=True)
                    if "ADC_NATIVE_TWO_VERSION_"+("ROLLBACK" if operation=="upgrade-rollback" else "COMMIT")+"_PASS" not in result.stdout:
                        raise RuntimeError("Native two-source terminal acceptance missing")
            original={name:f.read_bytes() for name,f in active.items()}
            if paired_upgrade:
                if not all(callable(fn) for fn in (traffic,bindings,authorities)) or not binding_baseline:
                    raise RuntimeError("Missing real paired traffic/authority baseline")
                stable_authorities=authorities()
                for authority in stable_authorities.values():
                    raw,pin=authority[:2]
                    if hashlib.sha256(raw).hexdigest().upper().encode()!=pin:
                        raise RuntimeError("Commissioned authority digest mismatch")
                def prepare_paired(vip_port,marker):
                    for name,data in original.items():(candidate/name).write_bytes(data)
                    manifest=json.loads(original["manifest.json"])
                    next(x for x in manifest["listeners"] if x["id"]=="vip-http")["port"]=vip_port
                    write(candidate/"manifest.json",manifest)
                    settings=json.loads(original["listeners.json"])
                    next(x for x in settings["virtualServices"] if x["id"]=="vip-http")["port"]=vip_port
                    write(candidate/"listeners.json",settings)
                    gateway_config=json.loads(original["appsettings.json"])
                    gateway_config["FixtureMarker"]=marker
                    write(candidate/"appsettings.json",gateway_config)
                    # The exact L4 configuration digest and typed shared HTTP
                    # cluster must not change during a binary-only authority upgrade.
                    if (candidate/"l4.json").read_bytes()!=original["l4.json"]:
                        raise RuntimeError("Paired upgrade changed L4 authority configuration")
                    for role,authority in stable_authorities.items():
                        raw=authority[0]
                        path=candidate/(role+"-authority.json")
                        path.unlink(missing_ok=True)
                        private_create(path,raw)
                        if split_credentials:
                            path=candidate/(role+"-credential")
                            path.unlink(missing_ok=True)
                            private_create(path,authority[2])
                def verify_paired(expected_files,expected_hashes,label):
                    wait(readiness,"authenticated "+label)
                    wait(traffic,"real shared HTTPS TCP UDP "+label)
                    if (authorities()!=stable_authorities or bindings()!=binding_baseline or
                        engine_hashes(installed)!=expected_hashes or
                        any(active[name].read_bytes()!=data for name,data in expected_files.items())):
                        raise RuntimeError("Paired upgrade changed authority, Redis bindings, release or approved bytes")
                    if admin_call("GET","/admin/api/virtual-servers/persistence-fingerprint/shared")["clusterSha256"]!=fingerprint:
                        raise RuntimeError("Typed shared HTTP cluster changed during binary upgrade")
                # Fail on a newly allocated Gateway VIP port rather than
                # changing the L4 configuration whose digest the authority pins.
                with bound() as blocker:
                    blocker.listen()
                    prepare_paired(blocker.getsockname()[1],"paired-upgrade-failure")
                    native_upgrade("upgrade-rollback",106)
                verify_paired(original,previous_hashes,"after paired rollback")
                print("ADC_LICENSED_PAIRED_UPGRADE_ROLLBACK_HTTPS_TCP_UDP_BINDINGS_PASS",flush=True)
                prepare_paired(unique(),"paired-upgrade-success")
                expected={name:(candidate/name).read_bytes() for name in original}
                native_upgrade("upgrade-commit",107)
                verify_paired(expected,target_hashes,"after paired upgrade")
                print("ADC_LICENSED_PAIRED_UPGRADE_COMMIT_HTTPS_TCP_UDP_BINDINGS_PASS",flush=True)
                print("ADC_LICENSED_PAIRED_TWO_DISTINCT_SOURCE_UPGRADE_ACCEPTANCE_PASS",flush=True)
                if split_credentials:print("ADC_LICENSED_SPLIT_TWO_DISTINCT_SOURCE_UPGRADE_ACCEPTANCE_PASS",flush=True)
                print("ADC_LICENSED_NATIVE_RAFT_ACCEPTANCE_PASS",flush=True)
                return
            with bound() as blocker:
                blocker.listen()
                files(candidate,blocker.getsockname()[1],unique(),"upgrade-failure")
                rewrite(candidate)
                native_upgrade("upgrade-rollback",105 if windows else 10)
            if any(active[name].read_bytes()!=data for name,data in original.items()):
                raise RuntimeError("Native upgrade rollback changed configuration bytes")
            wait(readiness,"authenticated prior release after real upgrade failure")
            files(candidate,unique(),unique(),"upgrade-success")
            rewrite(candidate)
            native_upgrade("upgrade-commit",106 if windows else 11)
            wait(readiness,"authenticated target release after real upgrade")
            # Reuse normal deployment operator on the upgraded source and
            # require the sequence/snapshot reconciled by upgrade.
            original={name:f.read_bytes() for name,f in active.items()}
            os.environ["GC_ADC_COMMERCIAL_ROOT"]=str(target)
            if windows:
                os.environ["GC_ADC_SIGNED_SETUP"]=os.environ["GC_ADC_UPGRADE_SETUP"]
                os.environ["GC_ADC_SIGNED_SETUP_SHA256"]=os.environ["GC_ADC_UPGRADE_SETUP_SHA256"]
                os.environ["GC_ADC_FINALIZER_SOURCE"]=selected
            (target/"verifier.sha256").write_text((pathlib.Path(commercial)/"verifier.sha256").read_text())
            (target/"release.sha256").write_text((pathlib.Path(commercial)/"release.sha256").read_text())
            for name,data in original.items():(candidate/name).write_bytes(data)
            obj=json.loads(original["appsettings.json"])
            # Update an existing destination without assuming its generated ID.
            destination=next(iter(obj["ReverseProxy"]["Clusters"]["backend"]["Destinations"].values()))
            destination.setdefault("Metadata",{})["Weight"]="2"
            write(candidate/"appsettings.json",obj)
            invoke("commit",107 if windows else 12)
            wait(readiness,"ordinary deployment after reconciled native upgrade")
            print("ADC_LICENSED_TWO_DISTINCT_SOURCE_UPGRADE_ACCEPTANCE_PASS",flush=True)
            if windows:print("ADC_WINDOWS_SIGNED_SETUP_TWO_VERSION_ACCEPTANCE_PASS",flush=True)
        if rotation:
            run_persistence()
            raise SystemExit(0)
        if windows and upgrade_target:
            run_two_version_upgrade()
            raise SystemExit(0)
        original={name:f.read_bytes() for name,f in active.items()}
        def prepare(t,v,marker):
            files(candidate,t,v,marker)
            if separate:rewrite(candidate)
        def verify_restored():
            for name,data in original.items():
                if active[name].read_bytes()!=data:raise RuntimeError("rollback bytes differ: "+name)
            wait(readiness,"authenticated readiness after rollback")
        # Hold an exclusive real socket through the complete transaction.
        with bound() as blocker:
            blocker.listen();prepare(blocker.getsockname()[1],unique(),"l4-failure")
            invoke("rollback",1);verify_restored()
        print("PASS: real L4 bind failure automatically restored both engines",flush=True)
        with bound() as blocker:
            blocker.listen();prepare(unique(),blocker.getsockname()[1],"gateway-failure")
            invoke("rollback",2);verify_restored()
        print("PASS: real Gateway bind failure automatically restored both engines",flush=True)
        prepare(unique(),unique(),"successful-candidate")
        invoke("commit",3)
        for f in candidate.iterdir():
            if active[f.name].read_bytes()!=f.read_bytes():raise RuntimeError("commit bytes differ: "+f.name)
        wait(readiness,"authenticated readiness after commit")
        print("PASS: actual SCM/systemd dual-engine signed transaction, automatic rollback and positive HTTP/3",flush=True)
        # Backend/object-only updates must travel through exactly the same
        # signed coordinator, four-file backup and real socket readiness.
        original={name:f.read_bytes() for name,f in active.items()}
        def object_candidate(bad_port=None):
            for name,data in original.items():(candidate/name).write_bytes(data)
            gateway_obj=json.loads(original["appsettings.json"])
            gateway_obj["ReverseProxy"]["Clusters"]["backend"]["Destinations"]["a"]["Metadata"]={"Weight":"2"}
            l4_obj=json.loads(original["l4.json"])
            l4_obj["Tcp"][0]["Backends"][0]["Weight"]=2
            if bad_port is not None:l4_obj["Tcp"][0]["Backends"][0]["Port"]=bad_port
            write(candidate/"appsettings.json",gateway_obj)
            write(candidate/"l4.json",l4_obj)
        with bound() as unavailable:
            object_candidate(unavailable.getsockname()[1])
            invoke("rollback",4);verify_restored()
        object_candidate()
        invoke("commit",5)
        for f in candidate.iterdir():
            if active[f.name].read_bytes()!=f.read_bytes():
                raise RuntimeError("Same-socket commit bytes differ: "+f.name)
        for name in ("manifest.json","listeners.json"):
            if active[name].read_bytes()!=original[name]:
                raise RuntimeError("Same-socket deployment altered listener definition")
        wait(readiness,"authenticated readiness after same-socket backend update")
        print("ADC_NATIVE_SAME_SOCKET_BACKEND_UPDATE_ROLLBACK_PASS",flush=True)
        # Real lifecycle of a reusable object across the live HTTP route
        # and UDP virtual server. Both use the paired origin above; the
        # independent TCP and HTTP/3 readiness probes remain mandatory.
        unlinked={name:f.read_bytes() for name,f in active.items()}
        def shared_candidate(weight,port):
            for name,data in unlinked.items():(candidate/name).write_bytes(data)
            gateway_doc=json.loads(unlinked["appsettings.json"])
            proxy=gateway_doc["ReverseProxy"]
            cluster=proxy["Clusters"]["backend"]
            origin=f"http://127.0.0.1:{port}/"
            cluster["Destinations"]["a"]={"Address":origin,
                "Metadata":{"Weight":str(weight),"TrafficRole":"primary"}}
            cluster["LoadBalancingPolicy"]="WeightedRoundRobin"
            cluster["Metadata"]={"ADC.ServiceGroupTemplate":"shared"}
            # Preserve the real enabled HTTP health check as a reusable
            # profile. Authenticated readiness explicitly requires at
            # least one active healthy destination, not just HTTP traffic.
            proxy["AdminMonitorProfiles"]={"shared-http-health":{
                "Active":cluster["HealthCheck"]["Active"],"Metadata":{}}}
            proxy["AdminRealServers"]={"a":{"Address":origin,"Description":"Shared HTTP/UDP origin"}}
            proxy["AdminServiceGroups"]={"shared":{"Policy":"WeightedRoundRobin",
                "MonitorProfile":"shared-http-health","Members":{"a":{"Weight":str(weight),"TrafficRole":"primary"}}}}
            proxy["AdminCrossEngineBindings"]={"udp":{"Cluster":"backend","ServiceGroup":"shared","Protocol":"UDP"}}
            l4_doc=json.loads(unlinked["l4.json"])
            l4_doc["Udp"][0]["BalancingPolicy"]="WeightedRoundRobin"
            l4_doc["Udp"][0]["UdpProbePayload"]="adc-health"
            l4_doc["Udp"][0]["UdpProbeExpectedResponse"]="adc-health"
            l4_doc["Udp"][0]["Backends"]=[{"Host":"127.0.0.1","Port":port,"Weight":weight}]
            write(candidate/"appsettings.json",gateway_doc)
            write(candidate/"l4.json",l4_doc)
        def verify_object_commit(label):
            for f in candidate.iterdir():
                if active[f.name].read_bytes()!=f.read_bytes():
                    raise RuntimeError(label+" exact active byte mismatch: "+f.name)
            for name in ("manifest.json","listeners.json"):
                if active[name].read_bytes()!=unlinked[name]:
                    raise RuntimeError(label+" changed listener identity")
            wait(readiness,label+" authenticated readiness")
        shared_candidate(2,backend.server_port)
        if separate:
            before_export={name:f.read_bytes() for name,f in active.items()}
            state_view=admin_call("GET","/admin/api/state")
            if state_view.get("crossEngineBindings")!={}:
                raise RuntimeError("Unexpected baseline shared binding catalog")
            draft_proxy=json.loads((candidate/"appsettings.json").read_bytes())["ReverseProxy"]
            draft_l4=json.loads((candidate/"l4.json").read_bytes())
            payload={"routes":draft_proxy["Routes"],"clusters":draft_proxy["Clusters"],
                "disabled":draft_proxy.get("AdminDisabledDestinations",{}),
                "monitorProfiles":draft_proxy["AdminMonitorProfiles"],"realServers":draft_proxy["AdminRealServers"],
                "serviceGroups":draft_proxy["AdminServiceGroups"],"crossEngineBindings":draft_proxy["AdminCrossEngineBindings"]}
            request={"revision":state_view["revision"],"payload":payload,"l4":draft_l4}
            csrf=admin_call("GET","/admin/api/session")["csrf"]
            def export_refusal(body,token,status):
                try:admin_call("POST","/admin/api/specialist/cross-engine-draft",body,token)
                except urllib.error.HTTPError as exc:
                    if exc.code!=status:raise RuntimeError("Unexpected shared draft refusal status: "+str(exc.code)) from None
                    exc.close()
                else:raise RuntimeError("Unapproved shared draft accepted")
                for name,data in before_export.items():
                    if active[name].read_bytes()!=data:raise RuntimeError("Refused draft changed live bytes")
            export_refusal(request,None,403)
            export_refusal(dict(request,revision="0"*64),csrf,409)
            divergent=json.loads(json.dumps(request))
            divergent["l4"]["Udp"][0]["Backends"][0]["Weight"]=99
            export_refusal(divergent,csrf,400)
            exported=admin_call("POST","/admin/api/specialist/cross-engine-draft",request,csrf)
            encoded=exported["json"].encode()
            parsed=json.loads(encoded)
            if (exported["status"]!="unsigned-draft-only" or exported["deploymentReady"] is not False or
                exported["byteLength"]!=len(encoded) or exported["sha256"]!=hashlib.sha256(encoded).hexdigest().upper() or
                parsed["baselineGatewaySha256"]!=state_view["revision"] or parsed["l4"]!=draft_l4 or
                parsed["reverseProxy"]["AdminCrossEngineBindings"]!=payload["crossEngineBindings"] or
                parsed["reverseProxy"]["AdminMonitorProfiles"]!=payload["monitorProfiles"]):
                raise RuntimeError("Shared draft export differs from reviewed configuration")
            for name,data in before_export.items():
                if active[name].read_bytes()!=data:raise RuntimeError("Draft export changed live bytes")
            print("ADC_AUTHENTICATED_SHARED_DRAFT_EXPORT_PASS",flush=True)
        invoke("commit",6);verify_object_commit("shared object creation")
        if separate and admin_call("GET","/admin/api/state")["crossEngineBindings"]!={"udp":{"Cluster":"backend","ServiceGroup":"shared","Protocol":"UDP"}}:
            raise RuntimeError("Active shared binding inventory differs")
        if licensed_initial:
            def shared_probe_evidence():
                report=json.loads(evidence.read_bytes())
                if report["configSha256"]!=hashlib.sha256(active["l4.json"].read_bytes()).hexdigest().upper() or not report["running"]:
                    return False
                return any(x["protocol"]=="UDP" and x["listener"]=="udp" and x["port"]==backend.server_port and
                           x["status"]=="healthy" and x["observedUtc"] for x in report["members"])
            wait(shared_probe_evidence,"actual shared UDP probe evidence")
            print("ADC_LICENSED_SHARED_UDP_PROBE_EVIDENCE_PASS",flush=True)
            view=admin_call("GET","/admin/api/adc-runtime-health")
            if view.get("available") is not True:
                raise RuntimeError("Authenticated controller health publication unavailable")
            snapshot=view["snapshot"]
            if (snapshot["gatewayConfigSha256"]!=hashlib.sha256(active["appsettings.json"].read_bytes()).hexdigest().upper() or
                snapshot["configSha256"]!=hashlib.sha256(active["l4.json"].read_bytes()).hexdigest().upper() or
                not snapshot["gatewayAuthenticatedReady"] or not any(x["protocol"]=="UDP" and x["listener"]=="udp" and
                    x["port"]==backend.server_port and x["status"]=="healthy" for x in snapshot["members"])):
                raise RuntimeError("Dashboard health publication differs from verified live shared configuration")
            # A valid client TLS certificate alone is not an administrator session.
            unauthenticated=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=context))
            try:
                with unauthenticated.open(admin_base+"/admin/api/adc-runtime-health",timeout=10):
                    raise RuntimeError("Unauthenticated controller health disclosed")
            except urllib.error.HTTPError as exc:
                if exc.code not in (401,403):raise RuntimeError("Unexpected health authorization refusal") from None
                exc.close()
            linked=[x for x in view["sharedMembers"] if x["listener"]=="udp" and x["protocol"]=="UDP"]
            if (len(linked)!=1 or linked[0]["clusterId"]!="backend" or linked[0]["serviceGroup"]!="shared" or
                linked[0]["port"]!=backend.server_port or linked[0]["l4Status"]!="healthy" or
                not linked[0]["destinationId"] or linked[0]["l7ActiveHealth"] not in ("Healthy","Unhealthy","Unknown") or
                linked[0]["l7PassiveHealth"] not in ("Healthy","Unhealthy","Unknown")):
                raise RuntimeError("Cross-engine health join failed to bind shared endpoint and actual YARP health")
            runtime=admin_call("GET","/admin/api/runtime/destinations")
            actual_members={(c["clusterId"],d["destinationId"]) for c in runtime["clusters"] for d in c["destinations"]}
            projected_members={(d["clusterId"],d["destinationId"]):d for d in view["l7Members"]}
            if (set(projected_members)!=actual_members or len(view["l7Members"])!=len(actual_members) or
                not view["l7ObservedUtc"] or any(d["activeHealth"] not in ("Healthy","Unhealthy","Unknown") or
                    d["passiveHealth"] not in ("Healthy","Unhealthy","Unknown") for d in projected_members.values())):
                raise RuntimeError("Unified health inventory differs from actual local runtime")
            joined=projected_members[(linked[0]["clusterId"],linked[0]["destinationId"])]
            if (joined["activeHealth"]!=linked[0]["l7ActiveHealth"] or
                joined["passiveHealth"]!=linked[0]["l7PassiveHealth"]):
                raise RuntimeError("Shared member and unified L7 snapshot disagree")
            live=next(d for c in runtime["clusters"] if c["clusterId"]==linked[0]["clusterId"]
                      for d in c["destinations"] if d["destinationId"]==linked[0]["destinationId"])
            if linked[0]["l7ActiveHealth"]!=live["activeHealth"] or linked[0]["l7PassiveHealth"]!=live["passiveHealth"]:
                raise RuntimeError("Joined L7 evidence differs from actual local YARP state")
            print("ADC_AUTHENTICATED_CONTROLLER_HEALTH_DASHBOARD_PASS",flush=True)
        print("ADC_NATIVE_SHARED_OBJECT_CREATE_PASS",flush=True)
        shared_candidate(3,backend.server_port)
        invoke("commit",7);verify_object_commit("shared object update")
        if licensed_initial and admin_call("GET","/admin/api/adc-runtime-health").get("available") is not False:
            raise RuntimeError("Dashboard accepted prior configuration health evidence")
        print("ADC_NATIVE_SHARED_OBJECT_UPDATE_PASS",flush=True)
        original={name:f.read_bytes() for name,f in active.items()}
        # A syntactically valid, synchronized but unavailable shared origin
        # must reach deployment and then restore the prior linked catalog.
        # Hold both transports to ensure no other process can respond.
        with paired_origin(lambda port:bound(port=port,exclusive=False)) as (unavailable_tcp,_):
            shared_candidate(4,unavailable_tcp.getsockname()[1])
            invoke("rollback",8);verify_restored()
        print("ADC_NATIVE_SHARED_OBJECT_ROLLBACK_PASS",flush=True)
        for name,data in unlinked.items():(candidate/name).write_bytes(data)
        invoke("commit",9);verify_object_commit("shared object unlink/delete")
        for name,data in unlinked.items():
            if active[name].read_bytes()!=data:raise RuntimeError("Shared object deletion failed exact baseline restoration")
        print("ADC_NATIVE_SHARED_OBJECT_DELETE_PASS",flush=True)
        # Exercise the new Phase 3 policy through the same real signed
        # four-file transaction and protected independent service identities.
        # A previous-source two-version fixture has its own sequence-10 gate;
        # never assume that old installed binary knows this new policy.
        if separate and not upgrade_target:
            policy_baseline={name:f.read_bytes() for name,f in active.items()}
            def prepare_priority(primary_tcp_port,primary_udp_port,only_unavailable=False):
                for name,data in policy_baseline.items():(candidate/name).write_bytes(data)
                cfg=json.loads(policy_baseline["l4.json"])
                for protocol,primary_port in (("Tcp",primary_tcp_port),("Udp",primary_udp_port)):
                    listener=cfg[protocol][0]
                    backup=dict(listener["Backends"][0],Priority=1)
                    listener["BalancingPolicy"]="PrimaryBackup"
                    listener["Backends"]=[{"Host":"127.0.0.1","Port":primary_port,
                        "Weight":1,"Priority":0}]
                    if not only_unavailable:listener["Backends"].append(backup)
                    if protocol=="Udp":
                        listener["UdpProbePayload"]="adc-phase3-probe"
                        listener["UdpProbeExpectedResponse"]="adc-phase3-probe"
                write(candidate/"l4.json",cfg)
            def verify_priority_bytes():
                for name,f in active.items():
                    if f.read_bytes()!=(candidate/name).read_bytes():
                        raise RuntimeError("Signed Phase 3 policy active bytes differ: "+name)
                    if name!="l4.json" and f.read_bytes()!=policy_baseline[name]:
                        raise RuntimeError("Phase 3 policy changed unrelated configuration: "+name)
                wait(readiness,"Phase 3 signed policy authenticated readiness")
            used_udp_sources=set()
            def policy_traffic(protocol,expected,port=None):
                cfg=json.loads(active["l4.json"].read_bytes())
                target=("127.0.0.1",port if port is not None else cfg[protocol][0]["ListenPort"])
                if protocol=="Tcp":
                    with socket.create_connection(target,timeout=2) as client:
                        client.sendall(PHASE3_POLICY_PAYLOAD)
                        reply=b""
                        while len(reply)<len(expected):
                            chunk=client.recv(len(expected)-len(reply))
                            if not chunk:break
                            reply+=chunk
                        return reply==expected
                # The OS may reuse a closed client's ephemeral port before
                # its existing UDP relay expires. Explicitly reject reuse.
                for _ in range(64):
                    with bound(socket.SOCK_DGRAM) as client:
                        source=client.getsockname()
                        if source in used_udp_sources:continue
                        used_udp_sources.add(source)
                        client.settimeout(2)
                        client.connect(target)
                        client.send(PHASE3_POLICY_PAYLOAD)
                        return client.recv(1024)==expected
                raise RuntimeError("Unable to allocate fresh UDP policy source")
            def verify_policy_traffic(expected,label):
                for protocol in ("Tcp","Udp"):
                    wait(lambda:policy_traffic(protocol,expected),label+" "+protocol)
                    print("ADC_PHASE3_PRIORITY_"+protocol.upper()+"_"+label.replace(" ","_").upper()+"_PASS",flush=True)
            def recoverable_udp(origin,enabled,shutdown):
                # Drain unavailable-phase probes immediately without replying.
                # Starting recvfrom after recovery would reply to expired
                # Windows UDP peers and can produce WSAECONNRESET (10054).
                origin.settimeout(.25)
                while not shutdown.is_set():
                    try:
                        data,peer=origin.recvfrom(1024)
                        if enabled.is_set():origin.sendto(policy_echo(data,b"primary:"),peer)
                    except socket.timeout:continue
                    except ConnectionResetError as exc:
                        if windows and getattr(exc,"winerror",None)==10054:
                            continue
                        raise
                    except OSError:
                        if shutdown.is_set():return
                        raise
            with bound() as primary_tcp,bound(socket.SOCK_DGRAM) as primary_udp:
                # Primary TCP remains non-listening; UDP drains without
                # replies until deliberate recovery, so backup alone is healthy.
                enabled=threading.Event();shutdown=threading.Event()
                udp_worker=threading.Thread(target=recoverable_udp,args=(primary_udp,enabled,shutdown),daemon=True)
                udp_worker.start()
                prepare_priority(primary_tcp.getsockname()[1],primary_udp.getsockname()[1])
                invoke("commit",10)
                verify_priority_bytes()
                verify_policy_traffic(PHASE3_POLICY_PAYLOAD,"backup")
                threading.Thread(target=echo_tcp,args=(primary_tcp,b"primary:"),daemon=True).start()
                enabled.set()
                preferred=b"primary:"+PHASE3_POLICY_PAYLOAD
                # Prove the recovered fixture directly before asking the
                # native engine to detect recovery and select new flows.
                for protocol,origin in (("Tcp",primary_tcp),("Udp",primary_udp)):
                    wait(lambda:policy_traffic(protocol,preferred,origin.getsockname()[1]),
                        "direct recovered primary "+protocol,seconds=10)
                    print("ADC_PHASE3_DIRECT_PRIMARY_"+protocol.upper()+"_PASS",flush=True)
                verify_policy_traffic(preferred,"recovered primary")
                original={name:f.read_bytes() for name,f in active.items()}
                with bound() as bad_tcp,bound(socket.SOCK_DGRAM) as bad_udp:
                    prepare_priority(bad_tcp.getsockname()[1],bad_udp.getsockname()[1],True)
                    invoke("rollback",11)
                    verify_restored()
                    verify_policy_traffic(preferred,"rollback restored primary")
                for name,data in policy_baseline.items():(candidate/name).write_bytes(data)
                invoke("commit",12)
                verify_priority_bytes()
                verify_policy_traffic(PHASE3_POLICY_PAYLOAD,"baseline restored")
                original={name:f.read_bytes() for name,f in active.items()}
                shutdown.set()
                udp_worker.join(timeout=2)
                if udp_worker.is_alive():raise RuntimeError("Primary UDP fixture did not stop")
            print("ADC_PHASE3_SIGNED_PRIMARY_BACKUP_RECOVERY_ROLLBACK_PASS",flush=True)
        if separate:print("ADC_"+("WINDOWS" if windows else "LINUX")+"_INDEPENDENT_NATIVE_ROLLBACK_PASS",flush=True)
        if separate:
            boot_state=state/"journal"/"boot-interrupted"
            r=run([dotnet,controller,"--disposable-native-boot-recovery","interrupt",boot_state],False,timeout=180)
            if r.returncode!=79:raise RuntimeError("Boot interruption fixture did not exit at the durable checkpoint")
            r=run([dotnet,controller,"--disposable-native-boot-recovery","recover",boot_state],timeout=180)
            if "ADC_NATIVE_BOOT_INTERRUPTION_RECOVERY_PASS" not in r.stdout:
                raise RuntimeError("Interrupted native boot policy recovery was not proven")
            wait(readiness,"authenticated readiness after boot-policy recovery")
            r=run([dotnet,controller,"--disposable-native-boot-recovery","enable",state/"journal"/"boot-enabled"],timeout=180)
            if not {"ADC_NATIVE_BOOT_TRANSACTION_PASS","ADC_NATIVE_LIVE_UPGRADE_BOOT_PIN_PASS"}.issubset(r.stdout.splitlines()):
                raise RuntimeError("Native boot transaction not proven")
            wait(readiness,"authenticated readiness after automatic startup transaction")
            print("ADC_NATIVE_BOOT_INTERRUPTION_AND_TRANSACTION_PASS",flush=True)
        if upgrade_target:run_two_version_upgrade()
        if commercial:print("ADC_LICENSED_NATIVE_RAFT_ACCEPTANCE_PASS",flush=True)
    finally:
        if licensed_windows:
            faulthandler.dump_traceback_later(60,repeat=True)
            print('ADC_FIXTURE_CLEANUP native BEGIN',flush=True)
            # Outer signed-role fixture owns these registrations; leave them
            # stopped and disabled for its exact cleanup, not deleted here.
            for name in names:native("stop",name)
            for name in names:
                wait(lambda n=name:stopped(n),"licensed Windows cleanup "+name)
                run(["sc.exe","config",name,"start=","disabled"])
            print("ADC_FIXTURE_CLEANUP native PASS",flush=True)
        for name in created:
            native("stop",name)
        for name in created:
            wait(lambda:stopped(name),"cleanup "+name)
            if windows:run(["sc.exe","delete",name])
            else:
                run(["journalctl","--no-pager","-u",name,"-n","40"],False)
                if separate:run(["systemctl","disable",name])
                if upgrade_target:
                    run(["systemctl","unmask",name])
                (pathlib.Path("/usr/lib/systemd/system" if upgrade_target else "/etc/systemd/system" if separate else "/run/systemd/system")/name).unlink()
        if created and not windows:run(["systemctl","daemon-reload"])
        if initialized and windows:
            print('ADC_FIXTURE_CLEANUP state BEGIN',flush=True)
            shutil.rmtree(state.parent)
            print('ADC_FIXTURE_CLEANUP state PASS',flush=True)
        # Provisioning is confined to a fresh hosted VM; never remove the
        # fixed commissioned root from a customer host or reuse its state.
