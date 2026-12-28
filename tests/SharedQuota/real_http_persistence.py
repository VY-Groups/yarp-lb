#!/usr/bin/env python3
"""Disposable two shipping HTTP gateways sharing authenticated TLS Redis."""
import base64
from concurrent.futures import ThreadPoolExecutor
import http.client
from http.server import ThreadingHTTPServer
import json
import os
import pathlib
import secrets
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

ROOT=pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"tests/WafEtcd"))
sys.path.insert(0,str(ROOT/"tests/L4Acceptance"))
from real_dp_shipping_cutover import Node, Origin, private_write, request
from native_shared_persistence import check, eventually, port, sha, stop

def openssl(*args):
    subprocess.run(["openssl",*map(str,args)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

def pfx(root,name,traffic=False):
    key,crt,out=(root/(name+s) for s in (".key",".crt",".pfx"))
    password=root/(name+".password")
    private_write(password,(b"disposable-cutover-tls-only" if traffic else secrets.token_hex(32).encode()))
    extensions=["-addext","basicConstraints=critical,CA:FALSE",
        "-addext","keyUsage=critical,"+("digitalSignature,keyEncipherment" if traffic else "keyEncipherment")]
    if traffic: extensions+=["-addext","subjectAltName=IP:127.0.0.1"]
    openssl("req","-x509","-newkey","rsa:3072","-nodes","-sha256","-days","3",
        "-subj","/CN="+("127.0.0.1" if traffic else "Disposable HTTP persistence DP"),
        "-keyout",key,"-out",crt,*extensions)
    openssl("pkcs12","-export","-out",out,"-inkey",key,"-in",crt,"-passout","file:"+str(password))
    for f in (key,crt,out): f.chmod(0o600)
    return (str(out),str(crt if traffic else password))

def admin(node,path,cookie=None,body=None,csrf=None,expected=200):
    conn=http.client.HTTPConnection("127.0.0.1",node.port,timeout=5)
    headers={"Accept":"application/json"}
    if cookie: headers["Cookie"]=cookie
    if body is not None: headers["Content-Type"]="application/json"
    if csrf: headers["X-CSRF-Token"]=csrf
    try:
        conn.request("POST" if body is not None else "GET",path,
            json.dumps(body) if body is not None else None,headers)
        res=conn.getresponse()
        raw=res.read()
        check(res.status==expected,"Unexpected management status: "+str(res.status))
        return (json.loads(raw) if expected==200 else None),res.getheaders()
    finally: conn.close()

def fingerprint(node):
    path="/admin/api/virtual-servers/persistence-fingerprint/shared"
    admin(node,path,expected=401)
    cookie=node.login(bootstrap=True)
    session,_=admin(node,"/admin/api/session",cookie)
    admin(node,path,cookie,expected=428)
    _,headers=admin(node,"/admin/api/privacy/accept",cookie,{"version":session["privacyVersion"]},session["csrf"])
    privacy=[v.split(";",1)[0] for k,v in headers if k.lower()=="set-cookie" and v.startswith("GatewayCorePrivacy=")]
    check(len(privacy)==1,"Privacy receipt absent")
    result,_=admin(node,path,cookie+"; "+privacy[0])
    check(result["mode"]=="observation-only" and result["requiresIndependentHostApproval"] is True and
          result["clusterId"]=="shared" and len(result["clusterSha256"])==64,"Invalid fingerprint evidence")
    return result["clusterSha256"]

def traffic(node,peer="127.0.0.1",expected=200):
    conn=http.client.HTTPSConnection("127.0.0.1",node.tls_port,timeout=8,
        source_address=(peer,0),context=ssl.create_default_context(cafile=node.tls[1]))
    try:
        conn.request("GET","/shared",headers={"Connection":"close"})
        res=conn.getresponse()
        body=res.read()
        check(res.status==expected,"Unexpected HTTPS persistence status: "+str(res.status))
        return body
    finally: conn.close()

def admission_metrics(node):
    raw,_=request(node.port,"/gateway/metrics")
    prefix="yarp_control_persistence_admission_"
    return {name[len(prefix):]:int(value) for name,value in
            (line.split() for line in raw.decode().splitlines() if line.startswith(prefix))}

class PersistenceOrigin(ThreadingHTTPServer):
    # Redis release wakes up the entire admitted batch simultaneously.
    # A five-entry origin accept queue can independently drop SYNs and
    # consume the client deadline; it is not the admission limit under test.
    request_queue_size=128

def report_forwarder_failure(log, start):
    # The hosted fixture uses disposable credentials. Never print raw logs
    # (connection strings and request metadata may appear in other records).
    # Preserve a bounded, classified forwarding-error summary on failure.
    try:
        with log.open("rb") as stream:
            end=stream.seek(0,os.SEEK_END)
            stream.seek(max(start,end-131072))
            recent=stream.read(131072).decode("utf-8",errors="replace")
        records=[line for line in recent.splitlines() if "Yarp.ReverseProxy.Forwarder" in line]
        labels=("HttpRequestException","SocketException","IOException","Connection reset",
                "Connection refused","Response ended prematurely","ResponseEnded",
                "TaskCanceledException","OperationCanceledException","TimeoutException")
        counts={label:sum(label.lower() in line.lower() for line in records) for label in labels}
        print("ADC_HTTP_ADMISSION_FORWARDER_FAILURES",len(records),
              json.dumps({key:value for key,value in counts.items() if value}),flush=True)
    except OSError:
        print("ADC_HTTP_ADMISSION_FORWARDER_DIAGNOSTICS_UNAVAILABLE",flush=True)

def live_admission(node,redis,selected,peer):
    # Establish trusted TLS sessions before the short authority stall. No
    # production timeout, test hook or admission configuration is changed.
    ctx=ssl.create_default_context(cafile=node.tls[1])
    clients=[]
    paused=False
    diagnostic_log=node.root.parent/(node.root.name+"-startup.log")
    try:
        diagnostic_start=diagnostic_log.stat().st_size
    except OSError:
        diagnostic_start=0
    try:
        for _ in range(65):
            conn=http.client.HTTPSConnection("127.0.0.1",node.tls_port,timeout=8,
                source_address=(peer,0),context=ctx)
            clients.append(conn)
            conn.connect()
        before=admission_metrics(node)
        check(before["limit"]==64 and before["inflight"]==0,"Unexpected initial admission state")
        redis.send_signal(signal.SIGSTOP)
        paused=True
        deadline=time.monotonic()+2.5
        for conn in clients[:64]:
            conn.request("GET","/shared",headers={"Connection":"close"})
        while admission_metrics(node)["inflight"]!=64:
            check(time.monotonic()<deadline,"Live requests did not occupy all 64 slots")
            time.sleep(.01)
        overflow=clients[64]
        overflow.request("GET","/shared",headers={"Connection":"close"})
        response=overflow.getresponse()
        response.read()
        check(response.status==503,"Saturated HTTP admission did not refuse")
        full=admission_metrics(node)
        check(full["inflight"]==64 and full["rejected_total"]==before["rejected_total"]+1,
            "Refusal was not caused by 64 occupied slots")
        body,_=request(node.port,"/work/ordinary")
        check(body in (b"a",b"b"),"Unrelated traffic blocked during persistence saturation")
        # Disconnect an admitted client without releasing its still-pending
        # Redis work. Release the authority before its production timeout.
        clients[0].sock.shutdown(socket.SHUT_RDWR)
        clients[0].close()
        check(admission_metrics(node)["inflight"]==64,"Cancellation released unfinished Redis work")
        check(time.monotonic()<deadline,"Authority stall exceeded test budget")
        redis.send_signal(signal.SIGCONT)
        paused=False
        # All admitted responses must complete, not just the first
        # sequential reader. Collect per-client results without retries.
        def receive(item):
            index,conn=item
            try:
                response=conn.getresponse()
                body=response.read()
                check(response.status==200 and body==selected,
                    f"Admitted client {index} failed or changed origin after authority release: status={response.status}, "
                    f"originMatch={body==selected}")
            except (OSError,http.client.HTTPException) as exc:
                raise RuntimeError(f"Admitted client {index} failed after Redis resume ({type(exc).__name__})") from exc
        with ThreadPoolExecutor(max_workers=63) as readers:
            list(readers.map(receive,enumerate(clients[1:64],1)))
        deadline=time.monotonic()+5
        while True:
            final=admission_metrics(node)
            if final["inflight"]==0 and final["cancelled_total"]>before["cancelled_total"]: break
            check(time.monotonic()<deadline,"Admission did not recover or cancellation was not observed")
            time.sleep(.05)
        check(final["rejected_total"]==before["rejected_total"]+1,"Unexpected additional saturation")
        check(traffic(node,peer)==selected,"Recovered slot failed existing binding")
        print("ADC_HTTP_SHARED_PERSISTENCE_LIVE_ADMISSION_SATURATION_CANCEL_RECOVERY_PASS")
    except BaseException:
        report_forwarder_failure(diagnostic_log,diagnostic_start)
        raise
    finally:
        if paused: redis.send_signal(signal.SIGCONT)
        for conn in clients: conn.close()

def main():
    check(sys.platform.startswith("linux") and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted",
        "Disposable hosted Linux required")
    certs=pathlib.Path(sys.argv[1]).resolve()
    product=ROOT/"control-center/bin/Release/net10.0/GatewayCoreYarp.dll"
    with tempfile.TemporaryDirectory(prefix="adc-http-persistence-") as directory:
        work=pathlib.Path(directory)
        wrapping=pfx(work,"dp")
        tls=pfx(work,"traffic",traffic=True)
        redis_port=port(__import__("socket").SOCK_STREAM)
        password=secrets.token_hex(24)
        secret=base64.b64encode(secrets.token_bytes(32)).decode()
        settings=work/"redis.conf"
        private_write(settings,("\n".join(["bind 127.0.0.1","port 0",f"tls-port {redis_port}",
            f"tls-cert-file {certs/'server.crt'}",f"tls-key-file {certs/'server.key'}",
            f"tls-ca-cert-file {certs/'ca.crt'}","tls-auth-clients no",f"requirepass {password}",
            "appendonly yes","appendfsync always","maxmemory-policy noeviction",f"dir {work}",
            'save ""',f"logfile {work/'redis.log'}"])+"\n").encode())
        cli_env=dict(os.environ,REDISCLI_AUTH=password)
        def cli(*args):
            return subprocess.check_output(["redis-cli","--tls","--cacert",str(certs/"ca.crt"),
                "-h","127.0.0.1","-p",str(redis_port),"--raw",*args],env=cli_env,
                stderr=subprocess.DEVNULL,text=True,timeout=3).strip()
        def redis_start():
            proc=subprocess.Popen(["redis-server",str(settings)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            try:
                eventually(lambda: cli("PING")=="PONG")
                return proc
            except BaseException:
                stop(proc)
                raise
        origins=[]
        nodes=[]
        redis=None
        try:
            for label in ("a","b"):
                origin=PersistenceOrigin(("127.0.0.1",0),Origin)
                origin.label=label
                threading.Thread(target=origin.serve_forever,daemon=True).start()
                origins.append(origin)
            destinations={o.label:(o.server_port,False) for o in origins}
            nodes=[Node(work/name,product,wrapping,tls=tls) for name in ("a","b")]
            for node in nodes:
                node.apply(destinations)
                config_path=node.root/"config"/"appsettings.json"
                config=json.loads(config_path.read_bytes())
                proxy=config["ReverseProxy"]
                proxy["Routes"]["shared"]={"ClusterId":"shared","Match":{"Path":"/shared"}}
                proxy["Clusters"]["shared"]={"LoadBalancingPolicy":"RoundRobin",
                    "Metadata":{"ADC.Persistence.Profile":"SourceIp","ADC.Persistence.SharedRequired":"true"},
                    "SessionAffinity":{"Enabled":True,"Policy":"GatewayCoreKeyHash",
                        "AffinityKeyName":"GatewayCorePeerIp","FailurePolicy":"Return503Error"},
                    "Destinations":{name:{"Address":"http://127.0.0.1:"+str(p)+"/"}
                        for name,(p,_) in destinations.items()}}
                private_write(config_path,json.dumps(config).encode())
                node.start(diagnostic_log=work/(node.root.name+"-startup.log"))
                traffic(node,expected=503)
                body,_=request(node.port,"/work/ordinary")
                check(body in (b"a",b"b"),"Unrelated cluster should remain available")
            pins=[fingerprint(node) for node in nodes]
            check(pins[0]==pins[1],"Matching reviewed cluster fingerprints differ")
            redis=redis_start()
            # A valid private authority file and authenticated Redis connection
            # must not authorize a different reviewed cluster snapshot.
            stale=nodes[0]
            stale.stop()
            stale_private=stale.root/"persistence.json"
            wrong_pin=("0" if pins[0][0]!="0" else "1")+pins[0][1:]
            stale_raw=json.dumps({"clusterId":"shared","clusterSha256":wrong_pin,
                "fleetScope":"disposable-http","redis":f"localhost:{redis_port},ssl=true,sslHost=localhost,password={password}",
                "hmacKeyBase64":secret,"capacity":1,"lifetimeMinutes":1}).encode()
            private_write(stale_private,stale_raw)
            stale.start({"GATEWAY_ADC_PERSISTENCE_FILE":str(stale_private),
                "GATEWAY_ADC_PERSISTENCE_SHA256":sha(stale_raw)},
                diagnostic_log=work/(stale.root.name+"-startup.log"))
            traffic(stale,expected=503)
            check(cli("KEYS","gatewaycore:persistence:v1:*")=="",
                "Mismatched reviewed cluster created persistence state")
            body,_=request(stale.port,"/work/ordinary")
            check(body in (b"a",b"b"),"Snapshot mismatch affected unrelated cluster")
            print("ADC_HTTP_SHARED_PERSISTENCE_SNAPSHOT_REFUSAL_PASS")
            envs=[]
            for node,pin in zip(nodes,pins):
                node.stop()
                private=node.root/"persistence.json"
                raw=json.dumps({"clusterId":"shared","clusterSha256":pin,"fleetScope":"disposable-http",
                    "redis":f"localhost:{redis_port},ssl=true,sslHost=localhost,password={password}",
                    "hmacKeyBase64":secret,"capacity":1,"lifetimeMinutes":1}).encode()
                private_write(private,raw)
                env={"GATEWAY_ADC_PERSISTENCE_FILE":str(private),"GATEWAY_ADC_PERSISTENCE_SHA256":sha(raw)}
                envs.append(env)
                node.start(env,diagnostic_log=work/(node.root.name+"-startup.log"))
            selected=traffic(nodes[0])
            check(selected in (b"a",b"b") and traffic(nodes[1])==selected,"Shared HTTP origin not consistent")
            keys=cli("KEYS","gatewaycore:persistence:v1:*:expiry").splitlines()
            check(len(keys)==1 and cli("ZCARD",keys[0])=="1","Expected exactly one shared HTTP binding")
            initial=int(cli("ZRANGE",keys[0],"0","0","WITHSCORES").splitlines()[1])
            traffic(nodes[1],"127.0.0.2",expected=503)
            # A full shared table must preserve an existing binding while
            # concurrently refusing new peers on both shipping gateways.
            barrier=threading.Barrier(8, timeout=5)
            def concurrent_traffic(i):
                node=nodes[(i//2)%2]
                barrier.wait()
                if i%2==0:
                    check(traffic(node)==selected,"Concurrent existing binding changed")
                else:
                    traffic(node,"127.0.0."+str(i+2),expected=503)
            with ThreadPoolExecutor(max_workers=8) as pool:
                pending=[pool.submit(concurrent_traffic,i) for i in range(8)]
                for result in pending:
                    result.result(timeout=15)
            check(cli("KEYS","gatewaycore:persistence:v1:*:expiry").splitlines()==keys,
                "Concurrent full-table traffic created an unexpected scope")
            check(cli("ZCARD",keys[0])=="1","Concurrent traffic exceeded shared capacity")
            check(int(cli("ZRANGE",keys[0],"0","0","WITHSCORES").splitlines()[1])==initial,
                "Concurrent traffic extended or replaced binding expiry")
            check(all(traffic(node)==selected for node in nodes),
                "Existing binding unavailable after concurrent refusal")
            print("ADC_HTTP_SHARED_PERSISTENCE_CONCURRENT_CAPACITY_PASS")
            nodes[1].stop()
            nodes[1].start(envs[1],diagnostic_log=work/(nodes[1].root.name+"-startup.log"))
            check(traffic(nodes[1])==selected,"Shared binding lost after gateway restart")
            stop(redis)
            redis=None
            for node in nodes: traffic(node,expected=503)
            redis=redis_start()
            # Connection recovery may briefly refuse. Do not hide other status
            # mismatches or extend the original binding.
            deadline=time.monotonic()+20
            while True:
                try:
                    if all(traffic(node)==selected for node in nodes): break
                except (AssertionError,OSError,http.client.HTTPException):
                    pass
                check(time.monotonic()<deadline,"Redis authority failed to recover")
                time.sleep(.25)
            check(int(cli("ZRANGE",keys[0],"0","0","WITHSCORES").splitlines()[1])==initial,
                "Binding expiry moved or changed across Redis recovery")
            deadline=time.monotonic()+75
            while True:
                tm=cli("TIME").splitlines()
                if int(tm[0])*1000+int(tm[1])//1000>initial+500: break
                check(time.monotonic()<deadline,"Redis expiry deadline")
                time.sleep(.25)
            replacement=traffic(nodes[1],"127.0.0.2")
            check(replacement in (b"a",b"b"),"Expired entry did not release capacity")
            traffic(nodes[0],expected=503)
            check(cli("ZCARD",keys[0])=="1","Shared capacity violated")
            print("ADC_HTTP_SHARED_PERSISTENCE_TWO_GATEWAY_RESTART_PARTITION_EXPIRY_PASS")
            live_admission(nodes[1],redis,replacement,"127.0.0.2")
            check(traffic(nodes[0],"127.0.0.2")==replacement,"Peer gateway binding changed after saturation")
            check(cli("ZCARD",keys[0])=="1","Live saturation violated shared table capacity")
        finally:
            for node in nodes: node.stop()
            stop(redis)
            for origin in origins: origin.shutdown();origin.server_close()

if __name__=="__main__":
    main()
