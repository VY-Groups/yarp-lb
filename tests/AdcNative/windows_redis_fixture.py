"""Hosted Windows TLS Redis fixture: no implicit package download or trust bypass."""
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import stat
import shutil

def sha(path):
    with path.open("rb") as stream:return hashlib.file_digest(stream,"sha256").hexdigest().upper()

def no_reparse(path):
    info=path.lstat()
    if path.is_symlink() or getattr(info,"st_file_attributes",0)&stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise RuntimeError("Linked Redis package path refused")
    return info

def unique_pairs(pairs):
    result={}
    seen=set()
    for key,value in pairs:
        if key.casefold() in seen:raise RuntimeError("Duplicate Redis inventory member")
        seen.add(key.casefold());result[key]=value
    return result

def stage_redis(destination):
    if os.name!="nt" or os.environ.get("GITHUB_ACTIONS")!="true" or os.environ.get("RUNNER_ENVIRONMENT")!="github-hosted" or os.environ.get("GITHUB_EVENT_NAME")!="workflow_dispatch":
        raise RuntimeError("Explicit hosted Windows Redis acceptance required")
    expected=os.environ.get("GC_ADC_WINDOWS_REDIS_MANIFEST_SHA256","")
    if not re.fullmatch(r"[0-9A-F]{64}",expected):raise RuntimeError("Independent Redis package manifest pin required")
    source=Path(os.environ["RUNNER_TEMP"])/"adc-windows-redis-tls"
    no_reparse(source)
    manifest=source/"sha256.json"
    info=no_reparse(manifest)
    if not stat.S_ISREG(info.st_mode) or not 1<=info.st_size<=65536:raise RuntimeError("Redis manifest size invalid")
    raw=manifest.read_bytes()
    if hashlib.sha256(raw).hexdigest().upper()!=expected:raise RuntimeError("Redis manifest pin differs")
    items=json.loads(raw,object_pairs_hook=unique_pairs)
    if not isinstance(items,dict) or not {"redis-server.exe","redis-cli.exe"}<=items.keys() or len(items)>64:
        raise RuntimeError("Exact native Redis executable inventory required")
    if set(p.name for p in source.iterdir())!=set(items)|{"sha256.json"}:raise RuntimeError("Redis inventory differs")
    for name,pin in items.items():
        if not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,100}\.(?:exe|dll)",name,re.ASCII|re.IGNORECASE) or not isinstance(pin,str) or not re.fullmatch(r"[0-9A-F]{64}",pin):
            raise RuntimeError("Invalid Redis package member")
        info=no_reparse(source/name)
        if not stat.S_ISREG(info.st_mode) or not 1<=info.st_size<=128*1024*1024 or sha(source/name)!=pin:
            raise RuntimeError("Redis member differs from independent inventory")
    destination.mkdir()
    for name,pin in items.items():
        with (source/name).open("rb") as src,(destination/name).open("xb") as dst:shutil.copyfileobj(src,dst)
        if sha(destination/name)!=pin:raise RuntimeError("Staged Redis member digest differs")
    return destination/"redis-server.exe",destination/"redis-cli.exe"

def trust_disposable_ca(ca,root,resources,run):
    # The newly generated fixture CA alone is placed in local machine trust
    # for the real independently licensed Windows SCM service identities.
    cer=root/"redis-ca.cer"
    with cer.open("xb") as out:out.write(ssl.PEM_cert_to_DER_cert(ca.read_text()))
    system=Path(os.environ["SystemRoot"])/"System32"
    env=dict(os.environ,GC_ADC_TEST_REDIS_CA=str(cer))
    def remove():
        script=("$ErrorActionPreference='Stop';"
            "$expected=[Convert]::ToBase64String([IO.File]::ReadAllBytes($env:GC_ADC_TEST_REDIS_CA));"
            "$store=[Security.Cryptography.X509Certificates.X509Store]::new('Root','LocalMachine');"
            "$store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite);"
            "try{$matches=@();foreach($cert in $store.Certificates){if([Convert]::ToBase64String($cert.RawData) -ceq $expected){$matches+=$cert}};"
            "foreach($cert in $matches){$store.Remove($cert);$cert.Dispose()}}finally{$store.Close()}")
        run([system/"WindowsPowerShell/v1.0/powershell.exe","-NoProfile","-NonInteractive","-Command",script],env=env)
    resources.callback(remove)
    run([system/"certutil.exe","-f","-addstore","Root",cer])
