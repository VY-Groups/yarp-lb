#!/usr/bin/env python3
"""Publish genuine signed development packages without an entitlement issuer.

Uses only disposable fixture keys, loopback traffic and separate temporary state.
Never installs or commissions a managed ADC, or deploys to a customer host.
"""
import hashlib
import http.server
import json
import os
from pathlib import Path
import socket
import socketserver
import subprocess
import tempfile
import threading
import time

from real_control_center import Client, eventually, gateway, openssl_state, port

if os.environ.get("CI")!="true" or os.environ.get("GITHUB_ACTIONS")!="true":
    raise SystemExit("Disposable CI fixture required.")
root=Path.cwd()
source=os.environ["GITHUB_SHA"]
projects=(
    ("control-center/GatewayCoreYarp.csproj","gateway","GatewayCoreYarp.dll"),
    ("engines/L4/L4Proxy.csproj","l4","L4Proxy.dll"),
    ("engines/GslbDns/GslbDns.csproj","dns","GslbDns.dll"),
    ("engines/GslbObserver/GslbObserver.csproj","observer","GslbObserver.dll"),
    ("control-center/GatewayAgent/GatewayCoreGatewayAgent.csproj","agent","GatewayCoreGatewayAgent.dll"),
)
clean_env=dict(os.environ)
for name in ("GATEWAYCORE_ENGINE_LICENSE_DIR","GATEWAYCORE_ADC_MANAGED_RUNTIME",
             "GATEWAYCORE_ADC_LICENSE_SCOPE","GATEWAYCORE_AGENT_QUORUM_CONFIG",
             "GATEWAYCORE_FLEET_QUORUM_CONFIG"):
    clean_env.pop(name,None)
    os.environ.pop(name,None)

def dotnet(*args, status=0, env=clean_env, marker=None):
    # Keep independent publish builds isolated from long-lived MSBuild servers.
    # This also bounds concurrent SDK worker memory on disposable CI.
    build_flags=["--disable-build-servers","-m:1"] if args[0] in ("build","publish") else []
    result=subprocess.run(["dotnet",*map(str,args),*build_flags],capture_output=True,text=True,
                          env=env,timeout=420)
    if result.returncode!=status or (marker is not None and marker not in result.stdout+result.stderr):
        raise AssertionError(f"Unexpected exit {result.returncode}; expected {status}\n{result.stdout[-6000:]}\n{result.stderr[-3000:]}")
    return result.stdout.strip()

class TcpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        while data:=self.request.recv(4096):
            self.request.sendall(data)

class UdpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data,sock=self.request
        sock.sendto(data,self.client_address)

class HttpOrigin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body=b"license-free-http"
        self.send_response(200);self.send_header("Content-Length",str(len(body)))
        self.end_headers();self.wfile.write(body)
    def log_message(self,*_): pass

def free_port(kind):
    with socket.socket(socket.AF_INET,kind) as sock:
        sock.bind(("127.0.0.1",0))
        return sock.getsockname()[1]

with tempfile.TemporaryDirectory(prefix="gc-standalone-release-") as td:
    folder=Path(td)
    release=folder/"release"
    fixture=folder/"fixture/OfflineLicensing.dll"
    verifier=folder/"verifier/GatewayCore.ReleasePackageVerifier.dll"
    dotnet("build","tests/OfflineLicensing/OfflineLicensing.csproj","-c","Release","-o",fixture.parent)
    dotnet("build","tools/GatewayCore.ReleasePackageVerifier/GatewayCore.ReleasePackageVerifier.csproj",
           "-c","Release","-o",verifier.parent)
    dotnet(fixture,"--ci-release-key",release)
    trust=release/"release-trust.json"
    payload=folder/"payload"
    published={}
    for project,role,dll in projects:
        output=(payload if role in ("gateway","l4") else folder)/role
        dotnet("publish",project,"-c","Release","-o",output,
               "-p:GatewayCoreReleasePackage=true",
               f"-p:GatewayCoreReleaseTrustFile={trust}",
               f"-p:GatewayCoreReleaseSourceCommit={source}","-p:UseAppHost=true")
        app=output/dll
        published[role]=app
        profile=output/"gatewaycore.standalone"
        assert profile.read_text(encoding="utf-8-sig").strip()=="standalone-no-activation-v1"
        dotnet(app,"--verify-release",status=78,marker="Standalone package integrity or profile rejected")
        dotnet(fixture,"--ci-release-manifest",release,output,source)
        assert dotnet(app,"--verify-release")=="STANDALONE_RELEASE_INTEGRITY_PASS "+source
        dotnet(app,"--license-init",status=78,marker="Standalone package integrity or profile rejected")
        dotnet(app,env=dict(clean_env,GATEWAYCORE_ADC_MANAGED_RUNTIME="1"),status=78)
        extra=output/"unsigned.txt"
        extra.write_text("unsigned")
        dotnet(app,"--verify-release",status=78)
        extra.unlink()
        # The profile file is signed and mandatory even if an operator
        # mistakenly signs a package missing its standalone marker.
        marker_bytes=profile.read_bytes()
        profile.unlink()
        dotnet(app,"--verify-release",status=78)
        manifest=output/"gatewaycore.integrity"
        manifest.unlink()
        dotnet(fixture,"--ci-release-manifest",release,output,source)
        dotnet(app,"--verify-release",status=78)
        manifest.unlink();profile.write_bytes(marker_bytes)
        dotnet(fixture,"--ci-release-manifest",release,output,source)
        assert dotnet(app,"--verify-release")=="STANDALONE_RELEASE_INTEGRITY_PASS "+source
        print("PASS: signed standalone profile, tamper refusal, and no managed downgrade:",role,flush=True)
    # The cryptographically valid standalone pair is not a managed ADC release.
    dotnet(verifier,"verify-adc",payload,source,trust,hashlib.sha256(trust.read_bytes()).hexdigest(),status=78,marker="ADC_RELEASE_PROFILE_REFUSED standalone-marker")
    # Simulate an operator stripping the marker and then signing again.
    # The immutable compiled metadata must still block managed publication.
    markers={}
    for role in ("gateway","l4"):
        output=published[role].parent
        marker=output/"gatewaycore.standalone"
        markers[role]=marker.read_bytes()
        marker.unlink();(output/"gatewaycore.integrity").unlink()
        dotnet(fixture,"--ci-release-manifest",release,output,source)
    dotnet(verifier,"verify-adc",payload,source,trust,hashlib.sha256(trust.read_bytes()).hexdigest(),status=78,marker="ADC_RELEASE_PROFILE_REFUSED not-managed")
    for role in ("gateway","l4"):
        output=published[role].parent
        (output/"gatewaycore.standalone").write_bytes(markers[role])
        (output/"gatewaycore.integrity").unlink()
        dotnet(fixture,"--ci-release-manifest",release,output,source)
    print("PASS: commissioned ADC verifier refuses signed standalone packages, even after marker stripping and re-signing",flush=True)

    # Actual L4 forwarding with no entitlement files, issuer trust or activation.
    with socketserver.ThreadingTCPServer(("127.0.0.1",0),TcpEcho) as tcp, \
         socketserver.ThreadingUDPServer(("127.0.0.1",0),UdpEcho) as udp:
        for server in (tcp,udp):
            threading.Thread(target=server.serve_forever,daemon=True).start()
        tp,up=free_port(socket.SOCK_STREAM),free_port(socket.SOCK_DGRAM)
        def row(name,listen,origin):
            return {"name":name,"listenHost":"127.0.0.1","listenPort":listen,
                    "backends":[{"host":"127.0.0.1","port":origin}]}
        cfg=folder/"l4.json"
        cfg.write_text(json.dumps({"allowNonLoopbackListeners":False,
            "tcp":[row("tcp",tp,tcp.server_address[1])],
            "udp":[row("udp",up,udp.server_address[1])]}))
        with (folder/"l4.log").open("w+") as log:
            child=subprocess.Popen(["dotnet",str(published["l4"]),str(cfg)],
                env=clean_env,stdout=log,stderr=subprocess.STDOUT)
            try:
                deadline=time.monotonic()+20
                while time.monotonic()<deadline:
                    if child.poll() is not None:
                        raise AssertionError("Standalone L4 exited")
                    try:
                        with socket.create_connection(("127.0.0.1",tp),timeout=1) as c:
                            c.sendall(b"tcp-proof")
                            received=b""
                            while len(received)<9:
                                chunk=c.recv(9-len(received))
                                if not chunk:break
                                received+=chunk
                            if received!=b"tcp-proof":continue
                        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as c:
                            c.settimeout(1);c.sendto(b"udp-proof",("127.0.0.1",up))
                            if c.recv(9)!=b"udp-proof":continue
                        break
                    except OSError: time.sleep(.2)
                else: raise AssertionError("Standalone TCP/UDP traffic not proven")
            finally:
                child.terminate()
                try:child.wait(timeout=8)
                except subprocess.TimeoutExpired:child.kill();child.wait(timeout=5)
                tcp.shutdown();udp.shutdown()
        print("PASS: signed standalone L4 forwarded real TCP and UDP without activation",flush=True)

    if os.name!="nt":
        # The existing Linux fixture provisions real encrypted Data Protection
        # keys and a separate mutable YARP config, not a license store.
        with http.server.ThreadingHTTPServer(("127.0.0.1",0),HttpOrigin) as origin:
            threading.Thread(target=origin.serve_forever,daemon=True).start()
            state=folder/"http-state";state.mkdir(mode=0o700)
            openssl_state(state,origin.server_address[1])
            with gateway(published["gateway"].parent,published["gateway"],state,port()) as url:
                client=Client(url)
                session=client.session()
                assert not session.get("commercial",False)
                client.bootstrap("standalone_admin","Temporary-Fixture-Only-923!","standalone@example.invalid")
                eventually(client,"/fixture/proof","license-free-http",seconds=12)
                assert not (state/"state/commercial-license").exists()
            origin.shutdown()
        print("PASS: signed standalone Gateway authenticated administrator and forwarded HTTP without activation",flush=True)
    print("STANDALONE_RELEASE_ACCEPTANCE_PASS",flush=True)
