#Requires -Version 5.1
$ErrorActionPreference='Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Hosted runner only' }
$root=Join-Path $env:ProgramData 'GatewayCoreADC'
$stage=Join-Path $root 'controller\persistence-import'
if (Test-Path -LiteralPath $stage) { throw 'Existing persistence staging' }
$admin=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$system=[Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$acl=[Security.AccessControl.DirectorySecurity]::new()
$acl.SetAccessRuleProtection($true,$false)
$acl.SetOwner($admin)
foreach ($sid in @($admin,$system)) {
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
}
[IO.Directory]::CreateDirectory($stage,$acl) | Out-Null
$dll='control-center/tests/FleetConfigSignatureTests/bin/Release/net10.0/FleetConfigSignatureTests.dll'
function Invoke-Fixture([string[]]$Arguments,[bool]$Success) {
    # Windows PowerShell 5.1 native stderr can become a terminating
    # ErrorRecord under Stop. Capture the process exit, not that conversion.
    $previous=$ErrorActionPreference
    try {
        $ErrorActionPreference='Continue'
        $output=& dotnet $dll @Arguments 2>&1
        $exitCode=$LASTEXITCODE
    } finally { $ErrorActionPreference=$previous }
    if (($exitCode -eq 0) -ne $Success) { throw ('Unexpected persistence fixture result: '+$Arguments[0]) }
}
try {
    foreach ($role in @('gateway','l4')) {
        $account=if ($role -eq 'gateway') {'GatewayCoreYarp'} else {'GatewayCoreL4'}
        $other=if ($role -eq 'gateway') {'GatewayCoreL4'} else {'GatewayCoreYarp'}
        $sid=([Security.Principal.NTAccount]::new('NT SERVICE',$account)).Translate([Security.Principal.SecurityIdentifier])
        $otherSid=([Security.Principal.NTAccount]::new('NT SERVICE',$other)).Translate([Security.Principal.SecurityIdentifier])
        $source=Join-Path $stage ($role+'.json')
        [IO.File]::WriteAllText($source,('{"fixtureRole":"'+$role+'"}'),[Text.UTF8Encoding]::new($false))
        $digest=(Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
        $directory=Join-Path $root ($role+'\config')
        $settings=Join-Path $directory 'persistence.json'
        $pin=Join-Path $directory 'persistence.sha256'
        $sidecar=Join-Path $directory 'persistence.json.redis-credential'
        # The unsupported sidecar inventory must not be adopted or erased.
        $untracked=[IO.File]::Open($sidecar,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        $untracked.Dispose()
        try {
            Invoke-Fixture @('--adc-import-persistence',$role,$digest) $false
            if (!(Test-Path -LiteralPath $sidecar) -or (Test-Path -LiteralPath $settings) -or (Test-Path -LiteralPath $pin)) {
                throw 'Unjournaled credential import mutated inventory'
            }
        } finally { Remove-Item -LiteralPath $sidecar -Force }
        # An exact pin cannot authorize unsupported split settings.
        [IO.File]::WriteAllText($source,('{"fixtureRole":"'+$role+'","redisCredentialVerifierBase64":"fixture"}'),[Text.UTF8Encoding]::new($false))
        $splitDigest=(Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
        Invoke-Fixture @('--adc-import-persistence',$role,$splitDigest) $false
        if ((Test-Path -LiteralPath $settings) -or (Test-Path -LiteralPath $pin)) { throw 'Unsupported split settings left files' }
        [IO.File]::WriteAllText($source,('{"fixtureRole":"'+$role+'"}'),[Text.UTF8Encoding]::new($false))
        if ((Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -cne $digest) { throw 'Fixture restore differs' }
        Invoke-Fixture @('--adc-import-persistence',$role,('0'*64)) $false
        if ((Test-Path $settings) -or (Test-Path $pin)) { throw 'Refused import left files' }
        Invoke-Fixture @('--adc-import-persistence',$role,$digest) $true
        Invoke-Fixture @('--adc-import-persistence',$role,$digest) $false
        if ((Get-FileHash -LiteralPath $settings -Algorithm SHA256).Hash -cne $digest -or
            [IO.File]::ReadAllText($pin) -cne $digest) { throw 'Authority bytes differ' }
        foreach ($file in @($settings,$pin)) {
            $security=Get-Acl -LiteralPath $file
            if ($security.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $admin.Value) { throw 'Unexpected authority owner' }
            $readers=@($security.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -notin @($admin.Value,$system.Value) })
            if ($readers.Count -eq 0 -or @($readers | Where-Object { $_.IdentityReference.Value -ne $sid.Value -or $_.AccessControlType -ne 'Allow' -or ($_.FileSystemRights -band (-bnot ([Security.AccessControl.FileSystemRights]::ReadAndExecute -bor [Security.AccessControl.FileSystemRights]::Synchronize))) -ne 0 }).Count) {
                throw 'Unexpected or writable role authority ACL'
            }
        }
        Invoke-Fixture @('--disposable-windows-persistence-readback',$role,$settings,$digest) $true
        $untracked=[IO.File]::Open($sidecar,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        $untracked.Dispose()
        try {
            Invoke-Fixture @('--disposable-windows-persistence-readback',$role,$settings,$digest) $false
            if (!(Test-Path -LiteralPath $sidecar) -or (Get-FileHash -LiteralPath $settings -Algorithm SHA256).Hash -cne $digest -or
                [IO.File]::ReadAllText($pin) -cne $digest) { throw 'Refused readback changed authority inventory' }
        } finally { Remove-Item -LiteralPath $sidecar -Force }
        Invoke-Fixture @('--disposable-windows-persistence-readback',$role,$settings,$digest) $true
        $before=Get-Acl -LiteralPath $settings
        $modified=Get-Acl -LiteralPath $settings
        $modified.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($otherSid,'Read','Allow'))
        Set-Acl -LiteralPath $settings -AclObject $modified
        try { Invoke-Fixture @('--disposable-windows-persistence-readback',$role,$settings,$digest) $false }
        finally { Set-Acl -LiteralPath $settings -AclObject $before }
        $modified=Get-Acl -LiteralPath $settings
        $modified.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'WriteData','Allow'))
        Set-Acl -LiteralPath $settings -AclObject $modified
        try { Invoke-Fixture @('--disposable-windows-persistence-readback',$role,$settings,$digest) $false }
        finally { Set-Acl -LiteralPath $settings -AclObject $before }
        Invoke-Fixture @('--disposable-windows-persistence-readback',$role,$settings,$digest) $true
        Remove-Item -LiteralPath $settings,$pin,$source -Force
    }
    Write-Output 'ADC_WINDOWS_MANAGED_PERSISTENCE_IMPORT_DACL_PASS'
} finally {
    Remove-Item -LiteralPath $stage -Recurse -Force
}
