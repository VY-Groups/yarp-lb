"""Hosted Windows TLS Redis fixture: no implicit package download or trust bypass."""
import os
from pathlib import Path
import ssl
import shutil

from windows_redis_package import ARTIFACT_NAME, sha, validate_inventory


def stage_redis(destination):
    if os.name!="nt" or os.environ.get("GITHUB_ACTIONS")!="true" or os.environ.get("RUNNER_ENVIRONMENT")!="github-hosted" or os.environ.get("GITHUB_EVENT_NAME")!="workflow_dispatch":
        raise RuntimeError("Explicit hosted Windows Redis acceptance required")
    expected=os.environ.get("GC_ADC_WINDOWS_REDIS_MANIFEST_SHA256","")
    source=Path(os.environ["RUNNER_TEMP"])/ARTIFACT_NAME
    items=validate_inventory(source, expected)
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

