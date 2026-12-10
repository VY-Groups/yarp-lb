"""Two-stage positive native upgrade reboot acceptance on a disposable VM.

Run under the permanent controller identity with independently authenticated
inputs. No reboot is initiated by this script. The operator/hypervisor must
actually reboot the disposable VM between capture and verify, keeping real
quorum and protocol origins available. No service starts or state edits here.
"""
import argparse
import base64
import ctypes
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys

def require(ok, message):
    if not ok:
        raise RuntimeError(message)

def canonical(path, directory=False):
    p = pathlib.Path(path)
    require(p.is_absolute() and p.resolve(strict=True) == p, "Canonical existing local path required")
    require(p.is_dir() if directory else p.is_file(), "Unexpected input type")
    for q in (p, *p.parents):
        require(not q.is_symlink() and not getattr(q.stat(), "st_file_attributes", 0) & 0x400,
                "Linked evidence or authority path")
    if os.name != "nt":
        for q in (p, *p.parents):
            s=q.stat()
            require(s.st_uid == 0 and not s.st_mode & 0o022, "Unprotected root-owned path")
    if not directory:
        require(p.stat().st_nlink == 1, "Linked input")
    return p

def sha(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest().upper()

def boot():
    if os.name=="nt":
        ps=pathlib.Path(os.environ["SystemRoot"])/"System32/WindowsPowerShell/v1.0/powershell.exe"
        env=dict(os.environ,PSModulePath=os.pathsep.join((str(ps.parent/"Modules"),
            str(pathlib.Path(os.environ["ProgramFiles"])/"WindowsPowerShell/Modules"))))
        # Match the controller's local WMI / legacy CIM provider order and UTC ticks.
        # No wall-clock/uptime fallback and no raw errors are accepted as identity.
        queries=(
            r"$o=@(Get-WmiObject -Namespace 'root\cimv2' -Class Win32_OperatingSystem -Property LastBootUpTime); if($o.Count -ne 1 -or [string]::IsNullOrWhiteSpace([string]$o[0].LastBootUpTime)){exit 45}; $stamp=[System.Management.ManagementDateTimeConverter]::ToDateTime([string]$o[0].LastBootUpTime);",
            "$o=@(Get-CimInstance -ClassName Win32_OperatingSystem -Property LastBootUpTime -OperationTimeoutSec 8); if($o.Count -ne 1 -or $o[0].LastBootUpTime -isnot [datetime]){exit 45}; $stamp=$o[0].LastBootUpTime;")
        import datetime
        ticks=None
        for index in (0,1,0):
            script="$ErrorActionPreference='Stop'; "+queries[index]+" [Console]::WriteLine($stamp.ToUniversalTime().Ticks.ToString([Globalization.CultureInfo]::InvariantCulture))"
            encoded=base64.b64encode(script.encode("utf-16-le")).decode("ascii")
            try:
                result=subprocess.run([str(ps),"-NoLogo","-NoProfile","-NonInteractive","-EncodedCommand",encoded],
                    capture_output=True,text=True,timeout=12,env=env)
                raw=result.stdout.strip()
                now=datetime.datetime.now(datetime.timezone.utc)-datetime.datetime(1,1,1,tzinfo=datetime.timezone.utc)
                upper=(now.days*86400+now.seconds)*10000000+now.microseconds*10
                if result.returncode==0 and re.fullmatch(r"[0-9]{1,19}",raw) and 0<int(raw)<=upper:
                    ticks=int(raw)
                    break
            except (OSError,subprocess.TimeoutExpired):
                pass
        require(ticks is not None,"Windows native boot identity unavailable")
        value="windows:"+str(ticks)
    else:
        import uuid
        value="linux:"+str(uuid.UUID(pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip()))
    return hashlib.sha256(value.encode()).hexdigest().upper()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("stage",choices=("capture","verify"))
    p.add_argument("--disposable-vm",required=True,choices=("confirmed",))
    p.add_argument("--evidence-directory",required=True)
    p.add_argument("--policy",required=True)
    p.add_argument("--policy-pin",required=True)
    p.add_argument("--launcher",required=True,help="Independently authenticated target Setup or self-contained verifier")
    p.add_argument("--launcher-pin",required=True)
    args=p.parse_args()
    require(os.name=="nt" and ctypes.windll.shell32.IsUserAnAdmin() or
            sys.platform.startswith("linux") and os.geteuid()==0, "Permanent elevated controller identity required")
    root=canonical(args.evidence_directory,True)
    if os.name!="nt":
        require(root.stat().st_mode&0o777==0o700,"Private evidence directory required")
    policy=canonical(args.policy);launcher=canonical(args.launcher)
    require(sha(policy)==args.policy_pin and sha(launcher)==args.launcher_pin,"Independent pin differs")
    cfg=json.loads(policy.read_bytes())
    release=cfg["upgrade"]
    require(cfg["purpose"]=="two-version-upgrade" and release["gatewayBoot"] and release["l4Boot"],"Approved automatic startup upgrade required")
    approval=canonical(cfg["approval"]["path"])
    require(sha(approval)==cfg["approval"]["sha256"],"Independent approval pin differs")
    tx=json.loads(approval.read_bytes())["transaction"]
    require(re.fullmatch(r"rollout_[A-Fa-f0-9]{24}",tx),"Invalid approved transaction")
    source=release["targetSource"]
    require(re.fullmatch(r"[0-9a-f]{40}",source),"Invalid target source")
    worker=canonical(release["workerPayload"],True)
    trust=canonical(release["trust"]["path"])
    require(sha(trust)==release["trust"]["sha256"],"Independent trust pin differs")
    journal=canonical(cfg["journalDirectory"],True)
    receipt=canonical(journal/("adc-upgrade-"+tx+".json"))
    history=canonical(journal/"adc-deployment.json")
    fence=canonical(pathlib.Path(cfg["lockDirectory"])/("adc-fence-"+tx+".json"))
    row=json.loads(receipt.read_bytes())
    require(row["schema"]==2 and row["intent"]["transaction"]==tx and row["intent"]["policySha256"]==args.policy_pin and
        row["intent"]["targetSource"]==source and row["phase"]==4 and row["evidence"]["source"]==source and
        row["evidence"]["gatewayReady"] and row["evidence"]["l4Ready"], "Exact committed upgrade receipt required")
    original=row["dispatchBootIdentity"]
    require(re.fullmatch(r"[0-9A-F]{64}",original),"Original native boot identity absent")
    require(json.loads(fence.read_bytes())["released"],"Original fence not released")
    baseline={"schema":1,"transaction":tx,"source":source,"policySha256":args.policy_pin,
        "launcherSha256":args.launcher_pin,"dispatchBootIdentity":original,
        "receiptSha256":sha(receipt),"historySha256":sha(history),"fenceSha256":sha(fence)}
    checkpoint=root/"upgrade-pre-reboot.json"
    evidence=root/"upgrade-post-reboot.json"
    current=boot()
    def invoke():
        if os.name=="nt":
            command=[str(launcher),"upgrade","verify-upgrade-reboot",str(worker),str(policy),args.policy_pin]
        else:
            command=[str(launcher),"run-upgrade-worker",str(worker),source,str(trust),release["trust"]["sha256"],
                     "verify-upgrade-reboot",str(policy),args.policy_pin]
        return subprocess.run(command,capture_output=True,text=True,timeout=1900)
    def save(path,obj):
        # Only public digests/identifiers, never credentials or raw logs.
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"w",encoding="utf-8") as f:
            json.dump(obj,f,sort_keys=True,separators=(",",":"));f.flush();os.fsync(f.fileno())
        if os.name!="nt":
            fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(fd)
            finally:os.close(fd)
    if args.stage=="capture":
        require(current==original,"Capture must precede actual reboot")
        require(not checkpoint.exists() and not evidence.exists(),"Existing evidence; do not overwrite")
        result=invoke()
        require(result.returncode==78 and "ADC_UPGRADE_POST_REBOOT_VERIFIED" not in result.stdout,
                "Same-boot proof must be refused")
        require(sha(receipt)==baseline["receiptSha256"] and sha(history)==baseline["historySha256"] and sha(fence)==baseline["fenceSha256"],
                "Same-boot check modified transaction history")
        save(checkpoint,baseline)
        print("ADC_REBOOT_CAPTURED "+original)
    else:
        require(json.loads(canonical(checkpoint).read_bytes())==baseline,"Original upgrade evidence changed")
        require(current!=original,"Actual operating system reboot required")
        result=invoke()
        marker="ADC_UPGRADE_POST_REBOOT_VERIFIED previous="+original+" current="+current+" "+source
        require(result.returncode==0 and result.stdout.strip()==marker,"Signed authenticated post-reboot verification failed")
        require(boot()==current and sha(receipt)==baseline["receiptSha256"] and sha(history)==baseline["historySha256"] and
                sha(fence)==baseline["fenceSha256"] and sha(launcher)==args.launcher_pin and sha(policy)==args.policy_pin,
                "Evidence changed during read-only verification")
        save(evidence,dict(baseline,currentBootIdentity=current))
        print(marker)

if __name__=="__main__":
    try:main()
    except Exception as exc:
        # Never emit arbitrary policy contents or child output.
        print("Native reboot acceptance refused: "+type(exc).__name__,file=sys.stderr)
        sys.exit(78)
