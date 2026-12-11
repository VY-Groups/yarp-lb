"""Combined shipping gateway + distributed ring cutover on disposable CI.
No management endpoints are routed through the data-plane proxy.
"""
import contextlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import threading
import time

USER = {"username":"fixture-admin","password":"Disposable-fixture-password!",
        "email":"fixture@example.invalid","provider":"local"}

def private_write(path, data):
    tmp=path.with_name(path.name+".next")
    fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp,path)
    finally:
        tmp.unlink(missing_ok=True)

def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        return sock.getsockname()[1]

def request(p, path, body=None, cookie=None):
    conn=http.client.HTTPConnection("127.0.0.1",p,timeout=5)
    headers={"Accept":"application/json"}
    if cookie: headers["Cookie"]=cookie
    if body is not None: headers["Content-Type"]="application/json"
    try:
        conn.request("GET" if body is None else "POST",path,
                     None if body is None else json.dumps(body),headers)
        res=conn.getresponse()
        data=res.read()
        if res.status!=200:
            raise RuntimeError("shipping HTTP acceptance failed: "+str(res.status))
        return data,res.getheaders()
    finally: conn.close()

class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        data=self.server.label.encode("ascii")
        self.send_response(200)
        self.send_header("Content-Length",str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def log_message(self,*args): pass

class Node:
    def __init__(self,root,product,wrapping,distributed=None,tls=None):
        self.root=root;self.product=product;self.wrapping=wrapping
        self.distributed=distributed;self.process=None;self.port=port()
        self.tls=tls;self.tls_port=None if tls is None else port()
        if self.tls_port==self.port:self.tls_port=port()
        root.mkdir(mode=0o700)
        (root/"config").mkdir(mode=0o700)
    def apply(self,destinations,affinity_destinations=None):
        config={"Logging":{"LogLevel":{"Default":"Warning"}},"AllowedHosts":"localhost;127.0.0.1",
            "ReverseProxy":{"Routes":{"fixture":{"ClusterId":"fixture","Match":{"Path":"/work/{**catch-all}"},
                "Transforms":[{"PathRemovePrefix":"/work"}]}},
                "Clusters":{"fixture":{"LoadBalancingPolicy":"RoundRobin","Destinations":{
                    name:{"Address":"http://127.0.0.1:"+str(p)+"/",
                          "Metadata":{"TrafficState":"draining" if drain else "active"}}
                    for name,(p,drain) in destinations.items()}}}}}
        if affinity_destinations is not None:
            proxy=config["ReverseProxy"]
            for cluster,mode,policy,key in (
                    ("cutover-header","SecureHeader","GatewayCoreExpiringHeader","X-GatewayCore-Affinity-cutover-header"),
                    ("cutover-cookie","SecureCookie","GatewayCoreExpiringCookie","__Host-GatewayCore-cutover-cookie"),
                    ("cutover-key","HeaderKey","GatewayCoreKeyHash","X-GatewayCore-Route-Key")):
                metadata={"ADC.Persistence.Profile":mode}
                affinity={"Enabled":True,"Policy":policy,"AffinityKeyName":key,
                          "FailurePolicy":"Return503Error"}
                if mode=="SecureHeader":metadata["ADC.Persistence.LifetimeMinutes"]="30"
                if mode=="SecureCookie":
                    affinity["Cookie"]={"Path":"/","HttpOnly":True,"SecurePolicy":"Always",
                                        "SameSite":"Lax","MaxAge":"00:30:00"}
                proxy["Clusters"][cluster]={"LoadBalancingPolicy":"RoundRobin","Metadata":metadata,
                    "SessionAffinity":affinity,
                    "Destinations":{name:{"Address":"http://127.0.0.1:"+str(p)+"/"}
                                    for name,p in affinity_destinations.items()}}
                proxy["Routes"][cluster]={"ClusterId":cluster,"Match":{"Path":"/"+cluster}}
        private_write(self.root/"config"/"appsettings.json",json.dumps(config).encode())
    def start(self,extra_env=None,diagnostic_log=None):
        env={k:v for k,v in os.environ.items() if not k.startswith(("YARP_","GATEWAY_","ASPNETCORE_"))}
        env.update(ASPNETCORE_ENVIRONMENT="Production",ASPNETCORE_URLS="http://127.0.0.1:"+str(self.port),
            YARP_CONTROL_PLANE_DIR=str(self.root),
            YARP_RUNTIME_CONFIG_PATH=str(self.root/"config"/"appsettings.json"),
            YARP_LINUX_DP_CERT_PFX_PATH=self.wrapping[0],YARP_LINUX_DP_CERT_PASSWORD_FILE=self.wrapping[1])
        if self.distributed: env["YARP_LINUX_DP_DISTRIBUTED_RING_CONFIG"]=self.distributed
        if self.tls is not None:
            env["ASPNETCORE_URLS"]+=";https://127.0.0.1:"+str(self.tls_port)
            env["ASPNETCORE_Kestrel__Certificates__Default__Path"]=str(self.tls[0])
            env["ASPNETCORE_Kestrel__Certificates__Default__Password"]="disposable-cutover-tls-only"
        if extra_env is not None: env.update(extra_env)
        command=["dotnet",str(self.product)]
        if diagnostic_log is None:
            self.process=subprocess.Popen(command,cwd=self.product.parent,env=env,
                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        else:
            diagnostic_path=Path(diagnostic_log)
            with diagnostic_path.open("ab") as output:
                self.process=subprocess.Popen(command,cwd=self.product.parent,env=env,
                    stdout=output,stderr=subprocess.STDOUT)
        deadline=time.monotonic()+30
        while time.monotonic()<deadline:
            if self.process.poll() is not None:
                detail=""
                if diagnostic_log is not None:
                    try:
                        output=Path(diagnostic_log).read_text(errors="replace")
                        for key,value in env.items():
                            if value and any(marker in key.upper() for marker in
                                    ("PASSWORD","SECRET","TOKEN","REDIS","HMAC","SHA","KEY","CREDENTIAL","PIN","CERT")):
                                output=output.replace(str(value),"[REDACTED]")
                        relevant=[line.strip() for line in output.splitlines()
                                  if any(marker in line.lower() for marker in
                                         ("exception","error","fatal","fail:","refused","invalidoperation"))]
                        detail="; ".join(relevant[-6:])[-1600:]
                    except (OSError,UnicodeError):
                        pass
                suffix=("; "+detail) if detail else ""
                raise RuntimeError("shipping distributed gateway exited (code "+
                                   str(self.process.returncode)+")"+suffix)
            try:
                request(self.port,"/gateway/health")
                return
            except (OSError,http.client.HTTPException,RuntimeError):
                time.sleep(.1)
        raise RuntimeError("shipping distributed gateway failed readiness")

    def affinity_request(self,cluster,headers=None,expected=200):
        if self.tls is None:raise RuntimeError("trusted TLS fixture required")
        conn=http.client.HTTPSConnection("127.0.0.1",self.tls_port,timeout=8,
                                         context=ssl.create_default_context(cafile=str(self.tls[1])))
        try:
            conn.request("GET","/"+cluster,headers=headers or {})
            response=conn.getresponse()
            body=response.read()
            if response.status!=expected:
                raise RuntimeError("shipping data affinity HTTP status: "+str(response.status))
            return body,response.getheaders()
        finally:conn.close()
    def mint_affinity(self):
        result=[]
        for cluster,name in (("cutover-header","X-GatewayCore-Affinity-cutover-header"),
                             ("cutover-cookie","__Host-GatewayCore-cutover-cookie")):
            body,headers=self.affinity_request(cluster)
            if body not in (b"a",b"b"):raise RuntimeError("unexpected affinity origin")
            if cluster=="cutover-header":
                values=[v for k,v in headers if k.lower()==name.lower()]
                if len(values)!=1 or not values[0]:raise RuntimeError("protected header missing")
                if not any(k.lower()=="cache-control" and v=="no-store" for k,v in headers):
                    raise RuntimeError("protected header cache restriction missing")
                request_headers={name:values[0]}
            else:
                values=[v.split(";",1)[0] for k,v in headers if k.lower()=="set-cookie" and v.startswith(name+"=")]
                if len(values)!=1:raise RuntimeError("protected cookie missing")
                request_headers={"Cookie":values[0]}
            result.append((cluster,request_headers,body))
        # Non-secret routing key, no credential or server-side table.
        headers={"X-GatewayCore-Route-Key":"cutover-fixture-key"}
        body,_=self.affinity_request("cutover-key",headers)
        result.append(("cutover-key",headers,body))
        return result
    def verify_affinity(self,records):
        for cluster,headers,expected in records:
            body,_=self.affinity_request(cluster,headers)
            if body!=expected:raise RuntimeError("shipping data affinity remapped across cutover")
        self.affinity_request("cutover-header",{"X-GatewayCore-Affinity-cutover-header":"tampered"},expected=503)
    def stop(self):
        if self.process is not None:
            self.process.terminate()
            try: self.process.wait(timeout=8)
            except subprocess.TimeoutExpired: self.process.kill();self.process.wait(timeout=5)
            self.process=None
        if self.distributed:
            ring=self.root/"data-protection-keys"
            if ring.exists() and list(ring.iterdir()):
                raise RuntimeError("shipping distributed gateway persisted local keys")
    def login(self,bootstrap=False):
        raw,headers=request(self.port,"/admin/api/"+("bootstrap" if bootstrap else "login"),USER)
        if not json.loads(raw).get("authenticated"): raise RuntimeError("shipping login failed")
        tokens=[v.split(";",1)[0] for k,v in headers if k.lower()=="set-cookie" and
                v.startswith("GatewayCoreYarpAdmin=")]
        if len(tokens)!=1: raise RuntimeError("shipping login cookie missing")
        return tokens[0]
    def verify(self,cookie):
        raw,_=request(self.port,"/admin/api/session",cookie=cookie)
        result=json.loads(raw)
        if not result.get("authenticated") or result.get("username")!=USER["username"]:
            raise RuntimeError("shipping session continuity failed")

class Cutover:
    def __init__(self,root,product,wrap_a,wrap_b,writer_a,reader_b):
        self.root=root;root.mkdir(mode=0o700)
        # Dedicated disposable TLS server leaf, separate from DP wrapping cert.
        tls_key=root/"traffic.key";tls_cert=root/"traffic.crt";tls_pfx=root/"traffic.pfx"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:3072","-nodes","-days","1",
            "-subj","/CN=127.0.0.1","-keyout",str(tls_key),"-out",str(tls_cert),
            "-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:FALSE",
            "-addext","keyUsage=critical,digitalSignature,keyEncipherment"],
            check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        subprocess.run(["openssl","pkcs12","-export","-out",str(tls_pfx),"-inkey",str(tls_key),
            "-in",str(tls_cert),"-passout","pass:disposable-cutover-tls-only"],
            check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        for file in (tls_key,tls_cert,tls_pfx):file.chmod(0o600)
        self.a=Node(root/"a",product,wrap_a,writer_a,(tls_pfx,tls_cert))
        self.b=Node(root/"b",product,wrap_b,reader_b,(tls_pfx,tls_cert))
        self.proxy=Node(root/"proxy",product,wrap_a)
        self.origins=[];self.threads=[]
        self.gate=threading.Lock();self.stop_event=threading.Event()
        self.error=None;self.count=0;self.worker=None
        self.cookies=[]
        self.affinity_records=[]
    def __enter__(self):
        try:
            for label,node in (("a",self.a),("b",self.b)):
                origin=ThreadingHTTPServer(("127.0.0.1",0),Origin);origin.label=label
                self.origins.append(origin)
                thread=threading.Thread(target=origin.serve_forever,daemon=True)
                thread.start();self.threads.append(thread)
            shared={origin.label:origin.server_port for origin in self.origins}
            for node,label in ((self.a,"a"),(self.b,"b")):
                node.apply({"origin":(shared[label],False)},shared)
            self.a.start()
            self.old=self.a.login(bootstrap=True)
            self.affinity_records.extend(self.a.mint_affinity())
            # Fixture-only identity seeding while B is offline. Shared ring
            # is not an identity replication mechanism.
            private_write(self.b.root/"admin-users.json",(self.a.root/"admin-users.json").read_bytes())
            self.b.start();self.a.verify(self.old);self.b.verify(self.old)
            self.a.verify_affinity(self.affinity_records)
            self.b.verify_affinity(self.affinity_records)
            self.proxy.apply({"a":(self.a.port,False),"b":(self.b.port,False)})
            self.proxy.start()
            self.confirm({"a","b"})
            self.worker=threading.Thread(target=self.traffic,daemon=True);self.worker.start()
            return self
        except BaseException:
            self.__exit__(None,None,None);raise
    def probe(self):
        data,_=request(self.proxy.port,"/work/work/identity")
        label=data.decode("ascii")
        if label not in ("a","b"): raise RuntimeError("unexpected route result")
        return label
    def traffic(self):
        try:
            while not self.stop_event.is_set():
                with self.gate:
                    self.probe();self.count+=1
                time.sleep(.025)
        except BaseException as exc:
            self.error=exc
    def check(self):
        if self.error is not None: raise RuntimeError("continuous proxy workload failed") from self.error
    def confirm(self,active):
        deadline=time.monotonic()+20
        seen=set();consecutive=0
        while time.monotonic()<deadline:
            self.check()
            label=self.probe()
            if label in active:
                seen.add(label);consecutive+=1
                if seen==active and consecutive>=8: return
            else: seen.clear();consecutive=0
            time.sleep(.03)
        raise RuntimeError("shipping drain did not converge")
    def admit(self,active):
        self.proxy.apply({"a":(self.a.port,"a" not in active),
                          "b":(self.b.port,"b" not in active)})
        self.confirm(active)
        # Wait for the only continuous workload request to finish before
        # stopping the excluded process.
        with self.gate: self.check()
    def drain_a(self):
        self.admit({"b"});self.a.stop()
        self.b.verify(self.old);self.cookies.append(self.b.login())
        self.b.verify_affinity(self.affinity_records)
        self.before=self.count
    def rejoin(self,reader_a,writer_b):
        self.check()
        self.a.distributed=reader_a;self.a.start();self.a.verify(self.old)
        self.a.verify_affinity(self.affinity_records)
        self.affinity_records.extend(self.a.mint_affinity())
        new=self.a.login()
        import base64
        def keyid(cookie):
            token=cookie.split("=",1)[1]
            return base64.urlsafe_b64decode(token+"="*((-len(token))%4))[4:20]
        if keyid(new)==keyid(self.old): raise RuntimeError("shipping login did not use new ring key")
        self.cookies.append(new)
        self.admit({"a"});self.b.stop()
        self.a.verify(self.old);self.a.verify(new)
        self.a.verify_affinity(self.affinity_records)
        self.b.distributed=writer_b;self.b.start()
        for cookie in [self.old,*self.cookies]:
            self.a.verify(cookie);self.b.verify(cookie)
        self.a.verify_affinity(self.affinity_records)
        self.b.verify_affinity(self.affinity_records)
        self.admit({"a","b"})
        print("PASS: trusted HTTPS cookie/header/key persistence across actual shipping gateways, stopped peer and Raft writer rollover",flush=True)
        deadline=time.monotonic()+10
        while self.count<self.before+3:
            self.check()
            if time.monotonic()>deadline: raise RuntimeError("no workload progress during restart")
            time.sleep(.03)
        self.check()
        print("PASS: delivered credentials + real Raft writer rollover + actual shipping gateway login continuity and continuous YARP drain",flush=True)
    def __exit__(self,exc_type,exc,tb):
        self.stop_event.set()
        try:
            if self.worker:
                self.worker.join(8)
                if self.worker.is_alive(): raise RuntimeError("workload did not stop")
            if exc_type is None: self.check()
        finally:
            for node in (self.proxy,self.a,self.b):
                try: node.stop()
                except Exception:
                    if exc_type is None: raise
            for origin in self.origins: origin.shutdown();origin.server_close()
            for thread in self.threads: thread.join(2)
