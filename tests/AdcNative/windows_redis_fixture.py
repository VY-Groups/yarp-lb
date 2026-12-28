"""Hosted Windows TLS Redis fixture: no implicit package download or trust bypass."""
import os
from pathlib import Path
import ssl
import shutil
import subprocess

from windows_redis_package import ARTIFACT_NAME, sha, validate_inventory


def stage_redis(destination):
    if os.name!="nt" or os.environ.get("GITHUB_ACTIONS")!="true" or os.environ.get("RUNNER_ENVIRONMENT")!="github-hosted" or os.environ.get("GITHUB_EVENT_NAME")!="workflow_dispatch":
        raise RuntimeError("Explicit hosted Windows Redis acceptance required")
    expected=os.environ.get("GC_ADC_WINDOWS_REDIS_MANIFEST_SHA256","")
    source=Path(os.environ["RUNNER_TEMP"])/ARTIFACT_NAME
    return stage_verified_inventory(source, expected, destination)


def stage_verified_inventory(source, expected, destination):
    items=validate_inventory(source, expected)
    # The reviewed MSYS build locates its runtime from portable/usr/bin.
    # Preserve that layout rather than placing the executable at the root.
    destination.mkdir(mode=0o700)
    try:
        binaries=destination/"usr"/"bin"
        binaries.mkdir(parents=True)
        for name,pin in items.items():
            with (source/name).open("rb") as src,(binaries/name).open("xb") as dst:
                shutil.copyfileobj(src,dst)
            if sha(binaries/name)!=pin:
                raise RuntimeError("Staged Redis member digest differs")
        return binaries/"redis-server.exe",binaries/"redis-cli.exe"
    except BaseException:
        shutil.rmtree(destination)
        raise


def runtime_environment(executable, credential=None):
    # A native Windows parent and an isolated DLL/executable lookup path.
    system=Path(os.environ["SystemRoot"])
    env=dict(os.environ)
    for key in ("REDISCLI_AUTH", "MSYSTEM", "MSYS", "MSYS2_PATH_TYPE", "MSYS2_ARG_CONV_EXCL"):
        env.pop(key, None)
    env["PATH"]=os.pathsep.join(map(str,(executable.parent,system/"System32",system)))
    if credential is not None:
        env["REDISCLI_AUTH"]=credential
    return env


def start_redis(server, work):
    return subprocess.Popen([str(server),"redis.conf"],cwd=work,
        env=runtime_environment(server),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)


def run_redis_cli(client, work, port, credential, *args, tls=True):
    options=["--tls","--cacert","ca.crt"] if tls else []
    return subprocess.run([str(client),*options,"-h","127.0.0.1","-p",str(port),"--raw",*args],
        cwd=work,env=runtime_environment(client,credential),
        capture_output=True,text=True,timeout=5)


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

