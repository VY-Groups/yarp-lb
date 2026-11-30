"""Disposable hosted CI only: actual SCM/systemd and real TCP+UDP echo.
Not a cross-engine rollout or customer service installer."""
import json
import os
import pathlib
import platform
import shutil
import socket
import subprocess
import tempfile
import threading
import time

if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
    raise SystemExit("REFUSED: service acceptance requires a disposable hosted GitHub runner")
windows = platform.system() == "Windows"
if not windows and platform.system() != "Linux":
    raise SystemExit("unsupported platform")
name = "GatewayCoreL4" if windows else "gatewaycore-l4.service"
repo = pathlib.Path(__file__).resolve().parents[2]
bin_dir = repo / "engines/L4/bin/Release/net10.0"
dotnet = shutil.which("dotnet")
if not dotnet:
    raise SystemExit("dotnet unavailable")
def run(args, check=True):
    result = subprocess.run(args, text=True, capture_output=True, timeout=45)
    if check and result.returncode:
        raise RuntimeError(f"{args[0]} failed ({result.returncode}): {result.stdout} {result.stderr}")
    return result
def scm_status():
    r=run(["powershell.exe","-NoProfile","-NonInteractive","-Command",
           f"$s=Get-Service -Name '{name}' -ErrorAction SilentlyContinue; if($null -eq $s){{'Absent'}}else{{$s.Status.ToString()}}"])
    return r.stdout.strip()
def status():
    return scm_status() if windows else run(["systemctl","show",name,"--property=ActiveState","--value"],False).stdout.strip()
def start():
    return run(["sc.exe","start",name] if windows else ["sudo","systemctl","start",name],False)
def stop():
    run(["sc.exe","stop",name] if windows else ["sudo","systemctl","stop",name],False)
def stopped():
    return status() in ("Stopped","inactive","failed")
def wait(predicate, label, seconds=25):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        if predicate():
            return
        time.sleep(.25)
    raise RuntimeError(label+" timed out; status="+status())
def sock(kind):
    s=socket.socket(socket.AF_INET,kind)
    s.bind(("127.0.0.1",0))
    return s
def free(kind):
    with sock(kind) as s: return s.getsockname()[1]
def echo_tcp(server):
    server.listen()
    while True:
        try: client,_=server.accept()
        except OSError: return
        with client:
            client.settimeout(2)
            try:
                data=client.recv(1024)
                if data: client.sendall(data)
            except OSError: pass
def echo_udp(server):
    while True:
        try:
            data,peer=server.recvfrom(1024)
            server.sendto(data,peer)
        except OSError: return
def traffic(tcp_port,udp_port):
    if status() not in ("Running","active"): return False
    try:
        with socket.create_connection(("127.0.0.1",tcp_port),timeout=.8) as s:
            s.settimeout(.8)
            s.sendall(b"scm-tcp")
            if s.recv(1024)!=b"scm-tcp": return False
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
            s.settimeout(.8)
            s.sendto(b"scm-udp",("127.0.0.1",udp_port))
            if s.recvfrom(1024)[0]!=b"scm-udp": return False
        return True
    except OSError: return False
def released(tcp_port,udp_port):
    try:
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as t, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as u:
            # A refused connection proves admission stopped; TCP TIME_WAIT is not a service.
            if t.connect_ex(("127.0.0.1",tcp_port))==0: return False
            u.bind(("127.0.0.1",udp_port))
            return True
    except OSError: return False
if windows:
    if scm_status()!="Absent": raise SystemExit("REFUSED: existing L4 SCM service")
else:
    if run(["systemctl","show",name,"--property=LoadState","--value"],False).stdout.strip()!="not-found":
        raise SystemExit("REFUSED: existing L4 systemd service")
unit_path="/run/systemd/system/"+name
with tempfile.TemporaryDirectory(prefix="adc-l4-svc-") as temp, sock(socket.SOCK_STREAM) as backend_tcp, sock(socket.SOCK_DGRAM) as backend_udp:
    root=pathlib.Path(temp)
    threading.Thread(target=echo_tcp,args=(backend_tcp,),daemon=True).start()
    threading.Thread(target=echo_udp,args=(backend_udp,),daemon=True).start()
    tcp=free(socket.SOCK_STREAM); udp=free(socket.SOCK_DGRAM)
    config=root/"l4.json"; manifest=root/"adc-listeners.json"
    def files(tcp_port):
        data={"Tcp":[{"Name":"tcp","ListenHost":"127.0.0.1","ListenPort":tcp_port,
            "Backends":[{"Host":"127.0.0.1","Port":backend_tcp.getsockname()[1]}]}],
            "Udp":[{"Name":"udp","ListenHost":"127.0.0.1","ListenPort":udp,
            "Backends":[{"Host":"127.0.0.1","Port":backend_udp.getsockname()[1]}]}]}
        rows=[{"id":i,"ip":ip,"port":port,"protocol":proto} for i,ip,port,proto in
              [("gateway-http","127.0.0.1",18080,"HTTP"),("gateway-https","127.0.0.1",18443,"HTTPS"),
               ("gateway-admin","127.0.0.2",19443,"ADMIN"),("gateway-metrics","127.0.0.2",19444,"METRICS"),
               ("tcp","127.0.0.1",tcp_port,"TCP"),("udp","127.0.0.1",udp,"UDP")]]
        config.write_text(json.dumps(data),encoding="utf-8")
        manifest.write_text(json.dumps({"version":1,"listeners":rows}),encoding="utf-8")
    files(tcp)
    original=(config.read_bytes(),manifest.read_bytes())
    created=False
    try:
        if windows:
            exe=bin_dir/"L4Proxy.exe"
            if not exe.is_file(): raise RuntimeError("missing shipping apphost")
            run(["sc.exe","create",name,"binPath=",f'"{exe}" "{config}"',"start=","demand"])
            created=True
            # Only this freshly created disposable service gets an environment.
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,r"SYSTEM\CurrentControlSet\Services"+"\\"+name,0,winreg.KEY_SET_VALUE) as key:
                winreg.SetValueEx(key,"Environment",0,winreg.REG_MULTI_SZ,[
                    "GATEWAYCORE_ADC_LISTENER_PLAN_FILE="+str(manifest),
                    "DOTNET_ROOT="+str(pathlib.Path(dotnet).parent)])
        else:
            user=run(["id","-un"]).stdout.strip()
            if not user.isidentifier() and "-" not in user: raise RuntimeError("unexpected runner identity")
            for value in (str(dotnet),str(bin_dir),str(config),str(manifest)):
                if any(c in value for c in "\n\r\"%"): raise RuntimeError("unsupported fixture path")
            unit=("[Service]\nType=exec\nUser="+user+"\nRestart=on-failure\nRestartSec=20s\nTimeoutStopSec=25\n"
                  +f'ExecStart="{dotnet}" "{bin_dir / "L4Proxy.dll"}" "{config}"\n'
                  +f'Environment="GATEWAYCORE_ADC_LISTENER_PLAN_FILE={manifest}"\n')
            staged=root/"test.service"; staged.write_text(unit)
            run(["sudo","install","-m","0644",str(staged),unit_path]); created=True
            run(["sudo","systemctl","daemon-reload"])
        result=start()
        if result.returncode: raise RuntimeError(result.stdout+result.stderr)
        wait(lambda:traffic(tcp,udp),"initial native service TCP/UDP")
        print("PASS: actual native service runs and forwards TCP/UDP",flush=True)
        controller=repo/"control-center/tests/FleetConfigSignatureTests/bin/Release/net10.0/FleetConfigSignatureTests.dll"
        if not controller.is_file(): raise RuntimeError("native controller fixture missing")
        args=[dotnet,str(controller),"--disposable-native-l4",str(manifest)]
        if not windows:
            args=["sudo","--preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT,DOTNET_ROOT"]+args
        result=run(args)
        print(result.stdout,flush=True)
        pins=[line.removeprefix("ADC_L4_PIN ") for line in result.stdout.splitlines() if line.startswith("ADC_L4_PIN ")]
        if len(pins)!=1: raise RuntimeError("missing exact healthy fixture service pin")
        quiesce=[dotnet,str(controller),"--disposable-native-l4-quiesce",pins[0]]
        if not windows:
            quiesce=["sudo","--preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT,DOTNET_ROOT"]+quiesce
        wait(lambda:traffic(tcp,udp),"native controller restarted service TCP/UDP")
        stop(); wait(stopped,"service stop"); wait(lambda:released(tcp,udp),"listener release")
        print("PASS: native service stop releases TCP and UDP admission",flush=True)
        # Real bind conflict, with matching manifest and engine config. The
        # failed candidate must never be accepted as ready. Restore exact prior bytes.
        with sock(socket.SOCK_STREAM) as blocked:
            blocked.listen()
            files(blocked.getsockname()[1])
            start()
            if windows:
                wait(stopped,"conflicting candidate rejected")
            else:
                # The stock units restart on failure. Require real manager
                # evidence of a scheduled restart before exercising Stop.
                def auto_restart():
                    state=run(["systemctl","show",name,"--property=SubState","--value"]).stdout.strip()
                    return state=="auto-restart"
                wait(auto_restart,"conflicting candidate scheduled automatic restart")
            result=run(quiesce)
            print(result.stdout,flush=True)
            wait(stopped,"native controller quiesced failed candidate")
            if not windows:
                # Check the pending restart was canceled, not merely delayed.
                state=run(["systemctl","show",name,"--property=SubState","--value"]).stdout.strip()
                if state not in ("dead","failed"): raise RuntimeError("restart job still pending: "+state)
        config.write_bytes(original[0]); manifest.write_bytes(original[1])
        if (config.read_bytes(),manifest.read_bytes())!=original: raise RuntimeError("restore bytes differ")
        result=start()
        if result.returncode: raise RuntimeError(result.stdout+result.stderr)
        wait(lambda:traffic(tcp,udp),"restored native service TCP/UDP")
        print("PASS: failed candidate restored exact bytes and restarted real service",flush=True)
    finally:
        if created:
            if not windows:
                run(["sudo","journalctl","-u",name,"--no-pager","-n","80"],False)
            stop()
            wait(stopped,"cleanup service stop")
            if windows:
                run(["sc.exe","delete",name])
            else:
                run(["sudo","rm","-f",unit_path])
                run(["sudo","systemctl","daemon-reload"])
