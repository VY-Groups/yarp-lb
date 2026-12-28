#Requires -Version 5.1
#Requires -RunAsAdministrator
$ErrorActionPreference='Stop'
if($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted'){throw 'Hosted disposable runner required'}
$root=Join-Path $env:ProgramFiles ('ADC-authority-negative-'+[Guid]::NewGuid().ToString('N'))
$state=Join-Path $env:ProgramData 'GatewayCoreADC'
$installed=Join-Path $env:ProgramFiles 'GatewayCore\ADC'
if((Test-Path $state) -or (Test-Path $installed)){throw 'Fresh runner required'}
foreach($name in @('GatewayCoreYarp','GatewayCoreL4')){if(Get-Service $name -ErrorAction SilentlyContinue){throw 'Fresh runner required'}}
try{
    New-Item -ItemType Directory -Path $root|Out-Null
    $payload=Join-Path $root 'payload'
    foreach($role in @('gateway','l4')){
        $folder=Join-Path $payload $role
        New-Item -ItemType Directory -Path $folder -Force|Out-Null
        Set-Content -LiteralPath (Join-Path $folder 'gatewaycore.integrity') -Value 'invalid signature'
    }
    $approved=Join-Path $root 'approved.txt'
    $trust=Join-Path $root 'trust.json'
    $provision=Join-Path $root 'provision.ps1'
    $fake=Join-Path $root 'fake.exe'
    $marker=Join-Path $root 'verifier-ran'
    $provisionMarker=Join-Path $root 'provision-ran'
    Set-Content -LiteralPath $approved -Value 'independently approved bytes'
    Set-Content -LiteralPath $trust -Value '{}'
    Set-Content -LiteralPath $provision -Value ("Set-Content -LiteralPath '"+$provisionMarker+"' -Value ran")
    $code=@'
using System;
using System.IO;
public static class FakeVerifier {
    public static int Main(string[] args) {
        File.WriteAllText(@"__MARKER__", "ran");
        Console.WriteLine("ADC_WINDOWS_RELEASE_INSTALLED " + args[2]);
        return 0;
    }
}
'@
    Add-Type -TypeDefinition ($code.Replace('__MARKER__',$marker)) -Language CSharp -OutputAssembly $fake -OutputType ConsoleApplication
    $refused=$false
    try{
        & .\ops\adc\Install-CommercialWindows.ps1 -Payload $payload -SourceCommit ('1'*40) -ReleaseVerifier $fake -VerifierSha256 (Get-FileHash $approved).Hash -ReleaseTrust $trust -ReleaseTrustSha256 (Get-FileHash $trust).Hash -ProvisionScript $provision -ProvisionSha256 (Get-FileHash $provision).Hash
    }catch{
        if($_.Exception.Message -notmatch 'Independent release authority digest mismatch'){throw}
        $refused=$true
    }
    if(-not $refused -or (Test-Path $marker) -or (Test-Path $provisionMarker) -or (Test-Path $state) -or (Test-Path $installed)){throw 'Untrusted verifier executed or mutated host state'}
    foreach($name in @('GatewayCoreYarp','GatewayCoreL4')){if(Get-Service $name -ErrorAction SilentlyContinue){throw 'Unexpected service mutation'}}
    Write-Output 'ADC_WINDOWS_UNTRUSTED_VERIFIER_REFUSED_BEFORE_COMMISSIONING'
}finally{
    if(Test-Path $root){Remove-Item -LiteralPath $root -Recurse -Force}
}
