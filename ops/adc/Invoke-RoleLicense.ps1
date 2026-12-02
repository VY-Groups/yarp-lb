#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('gateway','l4')][string]$Role,
    [Parameter(Mandatory)][ValidateSet('init','request','import','verify')][string]$Command,
    [ValidatePattern('^[A-F0-9]{64}$')][string]$Pin,
    [ValidatePattern('^[A-F0-9]{64}$')][string]$Scope
)
$ErrorActionPreference='Stop'
$root=Join-Path $env:ProgramData 'GatewayCoreADC'
$base=Join-Path $root $Role
$name=if($Role -eq 'gateway'){'GatewayCoreYarp'}else{'GatewayCoreL4'}
$job=Join-Path $base 'config\license-job.json'
$state=Join-Path $base 'state'
$nonce=[Guid]::NewGuid().ToString('N').ToUpperInvariant()
$result=Join-Path $state "license-job-$nonce.json"
$exe=Join-Path $env:ProgramFiles $(if($Role -eq 'gateway'){'GatewayCore\ADC\gateway\GatewayCoreYarp.exe'}else{'GatewayCore\ADC\l4\L4Proxy.exe'})
$expected=if($Role -eq 'gateway'){ '"{0}"' -f $exe }else{ '"{0}" "{1}"' -f $exe,(Join-Path $base 'config\l4.json') }
if (($Command -eq 'import' -and (-not $Pin -or -not $Scope)) -or
    ($Command -eq 'verify' -and ($Pin -or -not $Scope)) -or
    ($Command -in @('init','request') -and ($Pin -or $Scope))) { throw 'Invalid licensing arguments' }
function Check-Path([string]$Path) {
    $p=$Path
    while($p){
        $i=Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
        if($i -and ($i.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Linked role path'}
        $parent=Split-Path -Parent $p
        if(-not $parent -or $parent -eq $p){break}
        $p=$parent
    }
}
foreach($p in @($job,$result,$exe)){Check-Path $p}
$service=Get-CimInstance Win32_Service -Filter "Name='$name'"
if(-not $service -or $service.StartName -ne ('NT SERVICE\'+$name) -or
   $service.State -ne 'Stopped' -or $service.StartMode -ne 'Disabled' -or
   $service.PathName -ne $expected){throw 'Expected exact disabled commissioned service'}
if(Test-Path -LiteralPath $job){throw 'Interrupted licensing job: keep disabled and reconcile before retry'}
if(Test-Path -LiteralPath $result){throw 'Existing job receipt'}
# Do not publish an operation unless the normal runtime service environment
# is already fixed and the installed commercial package is verified.
& $exe --verify-release | Out-Null
if($LASTEXITCODE -ne 0){throw 'Engine package integrity check failed'}
$body=[ordered]@{command=$Command;nonce=$nonce;pin=$(if($Pin){$Pin}else{$null});scope=$(if($Scope){$Scope}else{$null})}
$bytes=[Text.UTF8Encoding]::new($false).GetBytes(($body | ConvertTo-Json -Compress))
$file=[IO.File]::Open($job,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
$confirmedStopped=$false
try{
    # Own this marker from successful exclusive creation. Even write/ACL
    # failure must run the disabled/stopped cleanup, never enable a service.
    try{$file.Write($bytes,0,$bytes.Length);$file.Flush($true)}finally{$file.Dispose()}
    $acl=Get-Acl -LiteralPath $job
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    Set-Acl -LiteralPath $job -AclObject $acl
    Set-Service -Name $name -StartupType Manual
    # Accept only a fresh matching receipt and confirmed stop.
    $receipt=$null
    try{Start-Service -Name $name -ErrorAction Stop}catch{Write-Verbose 'SCM one-shot start returned before receipt confirmation'}
    $deadline=[DateTime]::UtcNow.AddSeconds(45)
    do{
        if(Test-Path -LiteralPath $result){
            Check-Path $result
            try{$receipt=Get-Content -LiteralPath $result -Raw | ConvertFrom-Json;break}catch{}
        }
        if((Get-Service $name).Status -eq 'Stopped'){break}
        Start-Sleep -Milliseconds 250
    }while([DateTime]::UtcNow -lt $deadline)
    if(-not $receipt -and (Test-Path -LiteralPath $result)){$receipt=Get-Content -LiteralPath $result -Raw | ConvertFrom-Json}
    if(-not $receipt -or $receipt.nonce -cne $nonce -or $receipt.code -ne 0){throw 'Role licensing job did not confirm success'}
}finally{
    # Disable first; a crash before this point leaves a job marker which
    # diverts every subsequent start into the no-traffic licensing path.
    Set-Service -Name $name -StartupType Disabled
    if((Get-Service $name).Status -ne 'Stopped'){
        try{Stop-Service -Name $name -ErrorAction Stop}catch{
            # A one-shot process can stop between the status read and
            # the stop request. Ignore only an independently observed stop.
            if((Get-Service $name).Status -ne 'Stopped'){throw}
        }
        (Get-Service $name).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(30))
    }
    # CIM can briefly report the old PID after SCM has reached Stopped.
    # Wait for both sources to converge; never delete the marker while
    # the role process may still be active or the service is enabled.
    $stopDeadline=[DateTime]::UtcNow.AddSeconds(30)
    do{
        $actual=Get-CimInstance Win32_Service -Filter "Name='$name'"
        $confirmedStopped=$actual -and $actual.StartName -eq ('NT SERVICE\'+$name) -and
            $actual.PathName -eq $expected -and $actual.State -eq 'Stopped' -and
            $actual.StartMode -eq 'Disabled' -and $actual.ProcessId -eq 0 -and
            (Get-Service -Name $name).Status -eq 'Stopped'
        if($confirmedStopped){break}
        Start-Sleep -Milliseconds 250
    }while([DateTime]::UtcNow -lt $stopDeadline)
    if(-not $confirmedStopped){throw 'Service stop unconfirmed; licensing job retained for recovery'}
    Remove-Item -LiteralPath $job -Force -ErrorAction Stop
    if(Test-Path -LiteralPath $job){throw 'Licensing job removal not confirmed'}
}
Write-Output "ADC_WINDOWS_ROLE_JOB_COMPLETE $Role $Command"
