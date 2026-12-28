#Requires -Version 5.1
$ErrorActionPreference='Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Hosted runner only' }
$install=Join-Path $env:ProgramFiles 'GatewayCore\ADC'
$root=Join-Path $env:ProgramData 'GatewayCoreADC'
if ((Test-Path $install) -or (Test-Path $root)) { throw 'Existing ADC fixture' }
$names=@('GatewayCoreYarp','GatewayCoreL4')
foreach ($n in $names) { if (Get-Service $n -ErrorAction SilentlyContinue) { throw 'Existing service' } }
try {
    New-Item -ItemType Directory -Path $install | Out-Null
    Copy-Item -Recurse -LiteralPath 'artifacts/adc-provision/gateway' -Destination $install
    Copy-Item -Recurse -LiteralPath 'artifacts/adc-provision/l4' -Destination $install
    # A hostile staged executable prints the expected source marker even
    # though its manifest is invalid. The provisioning path must refuse before
    # executing it or mutating SCM/storage.
    $marker=Join-Path $env:TEMP ('adc-fake-engine-'+[Guid]::NewGuid().ToString('N')+'.txt')
    $env:GC_ADC_FAKE_ENGINE_MARKER=$marker
    $env:GC_ADC_FAKE_ENGINE_SOURCE=('0'*40)
    $fake=Join-Path $env:TEMP ('adc-fake-engine-'+[Guid]::NewGuid().ToString('N')+'.exe')
    Add-Type -TypeDefinition @'
using System;
using System.IO;
internal static class FakeReleaseEngine {
    public static int Main() {
        File.WriteAllText(Environment.GetEnvironmentVariable("GC_ADC_FAKE_ENGINE_MARKER"), "executed");
        Console.WriteLine("COMMERCIAL_RELEASE_INTEGRITY_PASS " + Environment.GetEnvironmentVariable("GC_ADC_FAKE_ENGINE_SOURCE"));
        return 0;
    }
}
'@ -Language CSharp -OutputAssembly $fake -OutputType ConsoleApplication
    Copy-Item -LiteralPath $fake -Destination (Join-Path $install 'gateway\GatewayCoreYarp.exe') -Force
    Copy-Item -LiteralPath $fake -Destination (Join-Path $install 'l4\L4Proxy.exe') -Force
    Set-Content -LiteralPath (Join-Path $install 'gateway\gatewaycore.integrity') -Value 'invalid signature'
    Set-Content -LiteralPath (Join-Path $install 'l4\gatewaycore.integrity') -Value 'invalid signature'
    $refused=$false
    try {
        & .\ops\adc\Provision-Identities.ps1 -CommercialSourceCommit ('0'*40)
    } catch {
        if ($_.Exception.Message -notmatch 'Commercial provisioning is disabled until a trusted installer verifies the complete package') { throw }
        $refused=$true
    }
    if (-not $refused -or (Test-Path $marker) -or (Test-Path $root)) { throw 'Untrusted commercial executable ran or mutated state' }
    foreach ($n in $names) {
        if (Get-Service $n -ErrorAction SilentlyContinue) { throw 'Commercial preflight registered a service' }
    }
    Remove-Item -LiteralPath $fake -Force
    Remove-Item Env:\GC_ADC_FAKE_ENGINE_MARKER,Env:\GC_ADC_FAKE_ENGINE_SOURCE -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath (Join-Path $install 'gateway\gatewaycore.integrity'),(Join-Path $install 'l4\gatewaycore.integrity') -Force
    & .\ops\adc\Provision-Identities.ps1
    $g=([Security.Principal.NTAccount]::new('NT SERVICE\GatewayCoreYarp')).Translate([Security.Principal.SecurityIdentifier]).Value
    $l=([Security.Principal.NTAccount]::new('NT SERVICE\GatewayCoreL4')).Translate([Security.Principal.SecurityIdentifier]).Value
    if ($g -eq $l) { throw 'Identities not distinct' }
    function Assert-Rules($path,$allowed,$readonly) {
        $acl=Get-Acl -LiteralPath $path
        if (-not $acl.AreAccessRulesProtected) { throw 'Inherited DACL' }
        $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object AccessControlType -eq Allow)
        $actual=@($rules | ForEach-Object {$_.IdentityReference.Value} | Sort-Object -Unique)
        $expected=@(@('S-1-5-18','S-1-5-32-544')+$allowed | Sort-Object -Unique)
        if (@(Compare-Object $actual $expected).Count) { throw 'Unexpected directory principal' }
        $writeMask = [Security.AccessControl.FileSystemRights]::WriteData -bor
            [Security.AccessControl.FileSystemRights]::AppendData -bor
            [Security.AccessControl.FileSystemRights]::WriteExtendedAttributes -bor
            [Security.AccessControl.FileSystemRights]::WriteAttributes -bor
            [Security.AccessControl.FileSystemRights]::Delete -bor
            [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
            [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
            [Security.AccessControl.FileSystemRights]::TakeOwnership
        $readMask = [Security.AccessControl.FileSystemRights]::ReadAndExecute -bor
            [Security.AccessControl.FileSystemRights]::Synchronize
        foreach ($sid in $readonly) {
            $serviceRules=@($rules | Where-Object {$_.IdentityReference.Value -eq $sid})
            if ($serviceRules.Count -eq 0) { throw 'Readonly service SID missing from DACL' }
            foreach ($rule in $serviceRules) {
                if (($rule.FileSystemRights -band $writeMask) -ne 0) { throw 'Readonly principal has write/delete/control rights' }
                if (($rule.FileSystemRights -band (-bnot $readMask)) -ne 0) { throw 'Readonly principal has unexpected rights' }
            }
        }
    }
    Assert-Rules "$root\shared" @($g,$l) @($g,$l)
    Assert-Rules "$root\gateway\config" @($g) @($g)
    Assert-Rules "$root\l4\config" @($l) @($l)
    Assert-Rules "$root\gateway\secrets" @($g) @($g)
    Assert-Rules "$root\l4\secrets" @($l) @($l)
    Assert-Rules "$root\controller\secrets" @() @()
    foreach ($n in $names) {
        $s=Get-CimInstance Win32_Service -Filter "Name='$n'"
        if ($s.StartName -ne ('NT SERVICE\'+$n) -or $s.State -ne 'Stopped' -or $s.StartMode -ne 'Disabled') { throw 'Unexpected service registration' }
    }
    $refused=$false
    try { & .\ops\adc\Provision-Identities.ps1 } catch { $refused=$true }
    if (-not $refused) { throw 'Existing installation accepted' }
    & python tests/AdcNative/bootstrap_import.py
    if ($LASTEXITCODE -ne 0) { throw 'Shipping bootstrap import acceptance failed' }
    & dotnet control-center/tests/FleetConfigSignatureTests/bin/Release/net10.0/FleetConfigSignatureTests.dll --disposable-provisioned-active-storage
    if ($LASTEXITCODE -ne 0) { throw 'Shipping active storage acceptance failed' }
    & .\tests\AdcNative\persistence_import_windows.ps1
    Write-Output 'PASS: real Windows virtual service registration, protected DACL separation, existing-install refusal'
} finally {
    foreach ($n in $names) {
        if (Get-Service $n -ErrorAction SilentlyContinue) {
            & sc.exe delete $n | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'Fixture service cleanup failed' }
        }
    }
    if (Test-Path $root) { Remove-Item -LiteralPath $root -Recurse -Force }
    if (Test-Path $install) { Remove-Item -LiteralPath $install -Recurse -Force }
}
