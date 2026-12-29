#Requires -Version 5.1
#Requires -RunAsAdministrator
# Disposable hosted SCM identity acceptance, not signed installer acceptance.
$ErrorActionPreference='Stop'
if($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted'){
    throw 'Disposable hosted runner only'
}
$install=Join-Path $env:ProgramFiles 'GatewayCore\ADC'
$root=Join-Path $env:ProgramData 'GatewayCoreADC'
$fixture=Join-Path $env:RUNNER_TEMP ('adc-deployment-identity-'+[Guid]::NewGuid().ToString('N'))
$fixtureDll=Join-Path $env:GITHUB_WORKSPACE 'tests\OfflineLicensing\bin\Release\net10.0\OfflineLicensing.dll'
$services=@{gateway='GatewayCoreYarp';l4='GatewayCoreL4'}
$executables=@{
    gateway=(Join-Path $install 'gateway\GatewayCoreYarp.exe')
    l4=(Join-Path $install 'l4\L4Proxy.exe')
}
$directories=@{
    controller=(Join-Path $root 'controller\deployment-identity')
    gateway=(Join-Path $root 'gateway\state\ControlPlane\deployment-identity')
    l4=(Join-Path $root 'l4\state\deployment-identity')
}
$admins=@('S-1-5-18','S-1-5-32-544')
$utf8=[Text.UTF8Encoding]::new($false)
$successfulJobs=@{}
function Must($condition,[string]$message){if(-not $condition){throw $message}}
function Ordinary([string]$path){
    while($path){
        $item=Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
        if($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Linked fixture path'}
        $parent=Split-Path -Parent $path
        if(-not $parent -or $parent -eq $path){break}
        $path=$parent
    }
}
foreach($path in @($root,$install,$fixture,$fixtureDll)){Ordinary $path}
Must (-not (Test-Path -LiteralPath $root) -and -not (Test-Path -LiteralPath $install) -and
      -not (Test-Path -LiteralPath $fixture)) 'Existing ADC fixture'
foreach($name in $services.Values){Must (-not (Get-Service $name -ErrorAction SilentlyContinue)) 'Existing ADC service'}
Must (Test-Path -LiteralPath $fixtureDll -PathType Leaf) 'Missing proof verifier fixture'

function Random-Hex {
    $bytes=New-Object byte[] 32
    $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
    try{$rng.GetBytes($bytes);return [BitConverter]::ToString($bytes).Replace('-','')}
    finally{$rng.Dispose()}
}
function Write-New([string]$path,[byte[]]$bytes){
    Ordinary (Split-Path -Parent $path)
    $stream=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try{$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
}
function Write-RoleMarker([string]$path,[byte[]]$bytes){
    Write-New $path $bytes
    # Inherit the controller-owned config directory's read-only role ACL.
    $acl=Get-Acl -LiteralPath $path
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    Set-Acl -LiteralPath $path -AclObject $acl
}
function Expected-Image([string]$role){
    if($role -eq 'gateway'){return ('"{0}"' -f $executables[$role])}
    return ('"{0}" "{1}"' -f $executables[$role],(Join-Path $root 'l4\config\l4.json'))
}
function Service-Stopped([string]$role){
    $name=$services[$role]
    $service=Get-CimInstance Win32_Service -Filter "Name='$name'"
    return ($service -and $service.StartName -eq ('NT SERVICE\'+$name) -and
        $service.PathName -eq (Expected-Image $role) -and $service.State -eq 'Stopped' -and
        $service.StartMode -eq 'Disabled' -and $service.ProcessId -eq 0 -and
        (Get-Service -Name $name).Status -eq 'Stopped')
}
function Restore-RoleStopped([string]$role){
    $name=$services[$role]
    Set-Service -Name $name -StartupType Disabled
    if((Get-Service $name).Status -ne 'Stopped'){
        try{Stop-Service -Name $name -ErrorAction Stop}catch{
            if((Get-Service $name).Status -ne 'Stopped'){throw}
        }
        (Get-Service $name).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(30))
    }
    $deadline=[DateTime]::UtcNow.AddSeconds(30)
    do{
        $stopped=Service-Stopped $role
        if($stopped){break}
        Start-Sleep -Milliseconds 250
    }while([DateTime]::UtcNow -lt $deadline)
    Must $stopped 'Role stop unconfirmed; job marker retained'
}
function Assert-PrivateRoleKey([string]$role){
    $dir=$directories[$role]
    $key=Join-Path $dir 'identity.key'
    $sid=([Security.Principal.NTAccount]::new('NT SERVICE\'+$services[$role])).Translate(
        [Security.Principal.SecurityIdentifier]).Value
    foreach($path in @($dir,$key)){
        Ordinary $path
        $acl=Get-Acl -LiteralPath $path
        Must ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -in ($admins+@($sid))) 'Unexpected role key owner'
        if($path -eq $dir){Must $acl.AreAccessRulesProtected 'Role store inherits DACL'}
        $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
        Must (@($rules | Where-Object {$_.AccessControlType -ne 'Allow'}).Count -eq 0) 'Unexpected role ACL deny rule'
        $actual=@($rules | ForEach-Object {$_.IdentityReference.Value} | Sort-Object -Unique)
        Must (@(Compare-Object $actual @($admins+@($sid) | Sort-Object -Unique)).Count -eq 0) 'Role key ACL includes unexpected principal'
    }
    # The elevated controller can read the protected bytes, but DPAPI must
    # refuse to open the private key created under the virtual service SID.
    & dotnet $fixtureDll --ci-deployment-foreign-key-refused $key
    Must ($LASTEXITCODE -eq 0) 'Role key not isolated from the controller DPAPI identity'
}
function Invoke-Controller([string[]]$arguments){
    $output=& ($executables['gateway']) --adc-controller deployment-identity @arguments
    Must ($LASTEXITCODE -eq 0) 'Controller identity operation failed'
    return (($output | Out-String).Trim())
}
# Call the real shipping binary via the actual SCM service. Require a fresh
# receipt for both success AND deliberate operation refusal; SCM failures
# alone can never satisfy the negative tests. Restore disabled/stopped before
# deleting the disposable marker. Do not issue or import any license.
function Invoke-RoleJob([string]$role,[string]$command,[string]$pin,[string]$challenge,[int]$expectedCode){
    $name=$services[$role]
    Must (Service-Stopped $role) 'Unexpected pre-job service identity, image or state'
    $base=Join-Path $root $role
    $job=Join-Path $base 'config\identity-job.json'
    $legacy=Join-Path $base 'config\license-job.json'
    $nonce=[Guid]::NewGuid().ToString('N').ToUpperInvariant()
    $result=Join-Path $base "state\identity-job-$nonce.json"
    foreach($path in @($job,$legacy,$result)){Ordinary $path;Must (-not (Test-Path -LiteralPath $path)) 'Existing role job or receipt'}
    $body=[ordered]@{command=$command;nonce=$nonce;pin=$(if($pin){$pin}else{$null});challenge=$(if($challenge){$challenge}else{$null})}
    $bytes=$utf8.GetBytes(($body | ConvertTo-Json -Compress))
    Write-RoleMarker $job $bytes
    $receipt=$null
    try{
        Set-Service -Name $name -StartupType Manual
        try{Start-Service -Name $name -ErrorAction Stop}catch{Write-Verbose 'SCM one-shot start returned before receipt confirmation'}
        $deadline=[DateTime]::UtcNow.AddSeconds(45)
        do{
            if(Test-Path -LiteralPath $result){
                Ordinary $result
                try{$receipt=Get-Content -LiteralPath $result -Raw | ConvertFrom-Json;break}catch{}
            }
            if((Get-Service $name).Status -eq 'Stopped'){break}
            Start-Sleep -Milliseconds 250
        }while([DateTime]::UtcNow -lt $deadline)
    }finally{
        Restore-RoleStopped $role
        if(-not $receipt -and (Test-Path -LiteralPath $result)){
            Ordinary $result
            $receipt=Get-Content -LiteralPath $result -Raw | ConvertFrom-Json
        }
        Remove-Item -LiteralPath $job -Force
        Must (-not (Test-Path -LiteralPath $job)) 'Identity job marker remains'
    }
    Must ($receipt -and $receipt.nonce -ceq $nonce -and $receipt.code -eq $expectedCode) "Unexpected $role $command receipt; expected code $expectedCode"
    if($expectedCode -eq 0){
        Must ($receipt.output -is [string] -and $receipt.output.Length -gt 0) 'Missing role public result'
        # Keep the exact completed job bytes and nonce to replay, not an
        # invented marker or an unrelated failure receipt.
        $successfulJobs[$role]=@{nonce=$nonce;bytes=$bytes;result=$result}
    }
    else{Must ($null -eq $receipt.output) 'Refused role job unexpectedly returned a result'}
    Write-Host "PASS: real Windows SCM role $role $command code $expectedCode"
    return $receipt.output
}
# Audit the real process exit and permitted/blocked socket bind/listen events
# (4689, 5154/5155, 5158/5159). A post-exit socket table alone could miss
# transient listeners. Audit controls below must first produce actual events;
# missing/rolled-over audit evidence is a failure, never a skipped check.
function Audit-Boundary {
    $latest=Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction Stop
    Must ($null -ne $latest -and $latest.RecordId -gt 0) 'Security audit boundary unavailable'
    return [long]$latest.RecordId
}
function Audit-Number([string]$value){
    if($value -cmatch '^0[xX][A-Fa-f0-9]+$'){return [Convert]::ToUInt64($value.Substring(2),16)}
    if($value -cmatch '^[0-9]+$'){return [Convert]::ToUInt64($value,10)}
    throw 'Invalid numeric Windows audit field'
}
function Read-RoleAudit([long]$after){
    # Guard against a log rollover that might otherwise turn missing events
    # into an apparent pass. Filter by record ID rather than wall-clock time.
    $oldest=Get-WinEvent -LogName Security -Oldest -MaxEvents 1 -ErrorAction Stop
    Must ($oldest.RecordId -le $after) 'Security audit evidence rolled over'
    $xpath="*[System[(EventID=4689 or EventID=5154 or EventID=5155 or EventID=5158 or EventID=5159) and (EventRecordID > $after)]]"
    try{
        $records=@(Get-WinEvent -LogName Security -FilterXPath $xpath -ErrorAction Stop)
    }catch{
        if($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*'){return}
        throw
    }
    foreach($record in $records){
        $data=@{}
        $xml=[xml]$record.ToXml()
        foreach($field in $xml.Event.EventData.Data){$data[[string]$field.Name]=[string]$field.'#text'}
        if($record.Id -eq 4689){
            [pscustomobject]@{id=$record.Id;image=$data.ProcessName;process=(Audit-Number $data.ProcessId);
                status=(Audit-Number $data.Status);port=$null;protocol=$null}
        }else{
            [pscustomobject]@{id=$record.Id;image=$data.Application;process=(Audit-Number $data.ProcessId);
                status=$null;port=(Audit-Number $data.SourcePort);protocol=(Audit-Number $data.Protocol)}
        }
    }
}
function Wait-AuditedExit([long]$after,[string]$image,[long]$expectedProcess=0){
    $deadline=[DateTime]::UtcNow.AddSeconds(25)
    do{
        $exits=@(Read-RoleAudit $after | Where-Object {
            $_.id -eq 4689 -and $_.image -eq $image -and
            ($expectedProcess -eq 0 -or $_.process -eq $expectedProcess)
        })
        if($exits.Count -gt 0){
            Must ($exits.Count -eq 1) 'Ambiguous process termination evidence'
            return $exits[0]
        }
        Start-Sleep -Milliseconds 300
    }while([DateTime]::UtcNow -lt $deadline)
    throw "No audited exit for $image"
}
function Assert-AuditBindWitness {
    # Bind only ephemeral loopback test sockets in the test process, never
    # in the Gateway or L4 role. Confirm TCP listen AND UDP bind observation.
    $after=Audit-Boundary
    $tcp=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
    $udp=$null
    try{
        $tcp.Start()
        $tcpPort=$tcp.LocalEndpoint.Port
        $udp=[Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback,0))
        $udpPort=$udp.Client.LocalEndPoint.Port
        $deadline=[DateTime]::UtcNow.AddSeconds(25)
        do{
            $events=@(Read-RoleAudit $after | Where-Object {$_.process -eq $PID})
            $tcpSeen=@($events | Where-Object {$_.id -eq 5154 -and $_.protocol -eq 6 -and $_.port -eq $tcpPort}).Count -gt 0
            $udpSeen=@($events | Where-Object {$_.id -eq 5158 -and $_.protocol -eq 17 -and $_.port -eq $udpPort}).Count -gt 0
            if($tcpSeen -and $udpSeen){return}
            Start-Sleep -Milliseconds 300
        }while([DateTime]::UtcNow -lt $deadline)
        throw 'Windows network audit witness did not observe both TCP listen and UDP bind'
    }finally{
        if($null -ne $udp){$udp.Dispose()}
        $tcp.Stop()
    }
}
function Assert-AuditExitWitness {
    $after=Audit-Boundary
    $cmd=Join-Path $env:SystemRoot 'System32\cmd.exe'
    $process=Start-Process -FilePath $cmd -ArgumentList @('/d','/c','exit','78') -NoNewWindow -Wait -PassThru
    try{
        Must ($process.ExitCode -eq 78) 'Process exit audit witness did not exit 78'
        $observed=Wait-AuditedExit $after $cmd $process.Id
        Must ($observed.status -eq 78) 'Process termination audit exit-code witness differs'
    }finally{$process.Dispose()}
}
function State-Fingerprint {
    # Inventory the entire disposable ADC protected tree (including marker
    # files, all prior receipts, role keys, approvals, ACLs and directories).
    # Do not follow any new reparse point or log protected material. Include
    # write timestamps to detect even an otherwise identical replacement.
    $pending=[Collections.Generic.Stack[string]]::new()
    $pending.Push($root)
    $rows=@()
    $sections=[Security.AccessControl.AccessControlSections]::Access -bor
        [Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group
    while($pending.Count -gt 0){
        $path=$pending.Pop()
        $item=Get-Item -LiteralPath $path -Force
        Must (-not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Unexpected linked protected state'
        $acl=Get-Acl -LiteralPath $path
        $row=[ordered]@{
            path=$item.FullName.Substring($root.Length)
            directory=$item.PSIsContainer
            acl=$acl.GetSecurityDescriptorSddlForm($sections)
            lastWrite=$item.LastWriteTimeUtc.Ticks
            hash=$(if($item.PSIsContainer){$null}else{(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash})
        }
        $rows+=[pscustomobject]$row
        if($item.PSIsContainer){
            foreach($child in Get-ChildItem -LiteralPath $path -Force){$pending.Push($child.FullName)}
        }
    }
    return (ConvertTo-Json -InputObject @($rows | Sort-Object path) -Depth 4 -Compress)
}
function Invoke-PreHostRefusal([string]$role,[ValidateSet('conflict','replay','replay-import')][string]$scenario,[string]$pin){
    $name=$services[$role]
    Must (Service-Stopped $role) 'Unexpected initial role identity, image or state'
    $base=Join-Path $root $role
    $job=Join-Path $base 'config\identity-job.json'
    $legacy=Join-Path $base 'config\license-job.json'
    foreach($path in @($job,$legacy)){Ordinary $path;Must (-not (Test-Path -LiteralPath $path)) 'Existing marker before negative test'}
    $legacyReceipt=$null
    if($scenario -eq 'conflict'){
        $nonce=[Guid]::NewGuid().ToString('N').ToUpperInvariant()
        $result=Join-Path $base "state\identity-job-$nonce.json"
        $otherNonce=[Guid]::NewGuid().ToString('N').ToUpperInvariant()
        $legacyReceipt=Join-Path $base "state\license-job-$otherNonce.json"
        Must (-not (Test-Path -LiteralPath $result) -and -not (Test-Path -LiteralPath $legacyReceipt)) 'Unexpected conflict receipt'
        # Both documents are independently valid jobs; legacy init would
        # create entitlement state if the wrong job dispatcher were reached.
        $body=[ordered]@{command='key-pin';nonce=$nonce;pin=$null;challenge=$null}
        $bytes=$utf8.GetBytes(($body | ConvertTo-Json -Compress))
        $legacyBody=[ordered]@{command='init';nonce=$otherNonce;pin=$null;scope=$null}
    }else{
        $previous=$successfulJobs[$role]
        Must ($previous -and (Test-Path -LiteralPath $previous.result -PathType Leaf)) 'No successful nonce available to replay'
        $nonce=$previous.nonce
        $result=$previous.result
        $bytes=$previous.bytes
        $oldReceipt=Get-Content -LiteralPath $result -Raw | ConvertFrom-Json
        Must ($oldReceipt.nonce -ceq $nonce -and $oldReceipt.code -eq 0) 'Replay does not target a completed successful job'
        $receiptHash=(Get-FileHash -LiteralPath $result -Algorithm SHA256).Hash
        if($scenario -eq 'replay-import'){
            # Reusing a nonce for a different, valid mutating command must
            # also refuse BEFORE execution. The role is still uncommissioned;
            # a late CreateNew receipt failure cannot hide a published approval.
            Must (-not (Test-Path -LiteralPath (Join-Path $directories[$role] 'approval'))) 'Replay-import role was already commissioned'
            $body=[ordered]@{command='import';nonce=$nonce;pin=$pin;challenge=$null}
            $bytes=$utf8.GetBytes(($body | ConvertTo-Json -Compress))
        }
    }
    $ownedMarkers=@()
    try{
        Write-RoleMarker $job $bytes
        $ownedMarkers+=@($job)
        if($scenario -eq 'conflict'){
            Write-RoleMarker $legacy ($utf8.GetBytes(($legacyBody | ConvertTo-Json -Compress)))
            $ownedMarkers+=@($legacy)
        }
        $before=State-Fingerprint
        $after=Audit-Boundary
        Set-Service -Name $name -StartupType Manual
        $scmAccepted=$false
        try{Start-Service -Name $name -ErrorAction Stop;$scmAccepted=$true}catch{Write-Verbose 'Pre-host SCM refusal may make Start-Service fail'}
        # Require an OS-audited exit of the exact installed application, not
        # an SCM startup error, a timeout, a forcibly killed process or an
        # existing receipt being mistaken for a new success.
        $exit=Wait-AuditedExit $after $executables[$role]
        Must ($exit.status -eq 78) "Expected actual role process refusal exit 78 ($role $scenario)"
        Must (-not $scmAccepted) "SCM accepted a pre-host refused job ($role $scenario)"
        Restore-RoleStopped $role
        # A later positive bind witness confirms audit delivery remains live
        # after the role has terminated, before checking the whole interval.
        Assert-AuditBindWitness
        $events=@(Read-RoleAudit $after)
        $roleSuffix='\'+(Split-Path -Leaf (Split-Path -Parent $executables[$role]))+'\'+(Split-Path -Leaf $executables[$role])
        $network=@($events | Where-Object {
            $_.id -in @(5154,5155,5158,5159) -and
            ($_.process -eq $exit.process -or ($_.image -and $_.image.EndsWith($roleSuffix,[StringComparison]::OrdinalIgnoreCase)))
        })
        Must ($network.Count -eq 0) "Refused role attempted a socket bind or listener ($role $scenario)"
        $exits=@($events | Where-Object {$_.id -eq 4689 -and $_.image -eq $executables[$role]})
        Must ($exits.Count -eq 1 -and $exits[0].process -eq $exit.process -and $exits[0].status -eq 78) 'Unexpected additional role execution'
        if($scenario -eq 'conflict'){
            Must (-not (Test-Path -LiteralPath $result) -and -not (Test-Path -LiteralPath $legacyReceipt)) 'Conflicting job published a receipt'
        }else{
            Must ((Get-FileHash -LiteralPath $result -Algorithm SHA256).Hash -ceq $receiptHash) 'Replay changed the completed receipt'
        }
        Must ((State-Fingerprint) -ceq $before) "Protected state changed during refusal ($role $scenario)"
        foreach($peer in $services.Keys){Must (Service-Stopped $peer) 'Refusal left a role enabled or running'}
        Write-Host "PASS: actual Windows SCM $role $scenario exit 78; no bind/listen, state change or new receipt"
    }finally{
        # Never remove markers from a service that may still be running.
        Restore-RoleStopped $role
        foreach($path in $ownedMarkers){Remove-Item -LiteralPath $path -Force;Must (-not (Test-Path -LiteralPath $path)) 'Refusal marker remains'}
    }
}
function Assert-HostPreHostRefusals([string]$pin,[hashtable]$pins){
    # Enable only the audit subcategories needed for the disposable test.
    # Preserve the runner's original policy in an exclusive fixture file.
    $backup=Join-Path $fixture 'audit-policy.csv'
    Must (-not (Test-Path -LiteralPath $backup)) 'Existing audit backup'
    & auditpol.exe /backup "/file:$backup" | Out-Null
    Must ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $backup -PathType Leaf)) 'Audit policy backup failed'
    try{
        & auditpol.exe /set '/subcategory:{0CCE922C-69AE-11D9-BED3-505054503030}' /success:enable | Out-Null
        Must ($LASTEXITCODE -eq 0) 'Process termination auditing not enabled'
        & auditpol.exe /set '/subcategory:{0CCE9226-69AE-11D9-BED3-505054503030}' /success:enable /failure:enable | Out-Null
        Must ($LASTEXITCODE -eq 0) 'Filtering Platform Connection auditing not enabled'
        Assert-AuditExitWitness
        Assert-AuditBindWitness
        foreach($role in @('gateway','l4')){
            # Same valid operation with fresh nonce succeeds before and
            # after each negative; this isolates conflict/replay from an
            # infrastructure failure or invalid otherwise-valid command.
            $expected='ADC_DEPLOYMENT_KEY_PIN '+$pins[$role]
            Must ((Invoke-RoleJob $role 'key-pin' '' '' 0) -ceq $expected) 'Pre-conflict positive control failed'
            Invoke-PreHostRefusal $role 'conflict' $pin
            Must ((Invoke-RoleJob $role 'key-pin' '' '' 0) -ceq $expected) 'Post-conflict/pre-replay positive control failed'
            Invoke-PreHostRefusal $role 'replay' $pin
            Invoke-PreHostRefusal $role 'replay-import' $pin
            Must ((Invoke-RoleJob $role 'key-pin' '' '' 0) -ceq $expected) 'Post-replay positive control failed'
        }
        Write-Host 'ADC_WINDOWS_CONFLICT_AND_REPLAY_REFUSALS_VERIFIED'
    }finally{
        & auditpol.exe /restore "/file:$backup" | Out-Null
        Must ($LASTEXITCODE -eq 0) 'Original Windows audit policy restoration failed'
    }
}
function Verify-Proof([string]$role,[string]$output,[string]$approval,[string]$pin,[string]$challenge){
    $prefix='ADC_DEPLOYMENT_ROLE_PROOF '
    Must ($output.StartsWith($prefix,[StringComparison]::Ordinal)) 'Missing role proof'
    $proof=Join-Path $fixture "$role.proof"
    Write-New $proof ($utf8.GetBytes($output.Substring($prefix.Length)))
    & dotnet $fixtureDll --ci-deployment-role-proof $approval $pin $role $challenge $proof
    Must ($LASTEXITCODE -eq 0) 'Independent role proof verification failed'
}

try{
    # These are disposable build outputs, not trusted deployment packages.
    New-Item -ItemType Directory -Path $install,$fixture | Out-Null
    Copy-Item -LiteralPath (Join-Path $env:RUNNER_TEMP 'adc-identity-gateway') -Destination (Join-Path $install 'gateway') -Recurse
    Copy-Item -LiteralPath (Join-Path $env:RUNNER_TEMP 'adc-identity-l4') -Destination (Join-Path $install 'l4') -Recurse
    & .\ops\adc\Provision-Identities.ps1
    $pins=@{}
    $keyPrefix='ADC_DEPLOYMENT_KEY_PIN '
    $output=Invoke-Controller @('init')
    Must ($output -cmatch '^ADC_DEPLOYMENT_KEY_PIN [A-F0-9]{64}$') 'Invalid controller key pin'
    $pins.controller=$output.Substring($keyPrefix.Length)
    Must ((Invoke-Controller @('key-pin')) -ceq $output) 'Controller key changed after reopening'
    foreach($role in @('gateway','l4')){
        $output=Invoke-RoleJob $role 'init' '' '' 0
        Must ($output -cmatch '^ADC_DEPLOYMENT_KEY_PIN [A-F0-9]{64}$') 'Invalid role key pin'
        $pins[$role]=$output.Substring($keyPrefix.Length)
        Must ((Invoke-RoleJob $role 'key-pin' '' '' 0) -ceq $output) 'Role key changed across SCM processes'
        Assert-PrivateRoleKey $role
        $null=Invoke-RoleJob $role 'init' '' '' 78
        $null=Invoke-RoleJob $role 'verify' ('0'*64) '' 78
    }
    Must (@($pins.Values | Sort-Object -Unique).Count -eq 3) 'Deployment role keys are not distinct'
    $deployment=Random-Hex
    $approval=Join-Path $directories.controller 'approval.in'
    $bytes=$utf8.GetBytes(('GCDI1.{0}.hosted-node.{1}.{2}.{3}' -f $deployment,$pins.controller,$pins.gateway,$pins.l4))
    Write-New $approval $bytes
    $pin=(Get-FileHash -LiteralPath $approval -Algorithm SHA256).Hash
    foreach($role in @('gateway','l4')){
        $staged=Join-Path $directories[$role] 'approval.in'
        Write-New $staged $bytes
        # Publish the test approval as an administrator-owned, read-only
        # input for the service; never rely on the runner's default owner.
        $roleSid=([Security.Principal.NTAccount]::new('NT SERVICE\'+$services[$role])).Translate(
            [Security.Principal.SecurityIdentifier])
        $acl=[Security.AccessControl.FileSecurity]::new()
        $acl.SetAccessRuleProtection($true,$false)
        $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
        foreach($sid in $admins){
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                [Security.Principal.SecurityIdentifier]::new($sid),'FullControl','Allow'))
        }
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($roleSid,'ReadAndExecute','Allow'))
        Set-Acl -LiteralPath $staged -AclObject $acl
        $null=Invoke-RoleJob $role 'import' ('0'*64) '' 78
        Must (-not (Test-Path -LiteralPath (Join-Path $directories[$role] 'approval'))) 'Refused import published an approval'
    }
    # The valid approval is staged but not yet imported by either service.
    Assert-HostPreHostRefusals $pin $pins
    $scope=Invoke-Controller @('import',$pin)
    Must ($scope -cmatch '^ADC_DEPLOYMENT_SCOPE [A-F0-9]{64}$') 'Invalid controller scope'
    # Exercise the actual privileged Windows controller's new separate
    # staging path. Positive live quorum verification runs on hosted Linux.
    function Refuse-ControllerQuorum([string[]]$arguments){
        $output=Join-Path $fixture 'quorum-refusal.out'
        $errorOutput=Join-Path $fixture 'quorum-refusal.err'
        $process=Start-Process -FilePath $executables['gateway'] -ArgumentList (@('--adc-controller','deployment-identity')+$arguments) -NoNewWindow -Wait -PassThru -RedirectStandardOutput $output -RedirectStandardError $errorOutput
        try{
            Must ($process.ExitCode -eq 78) 'Expected actual controller refusal exit 78'
            Must ([string]::IsNullOrWhiteSpace((Get-Content -LiteralPath $output -Raw))) 'Refused quorum command returned success output'
        }finally{$process.Dispose()}
    }
    $quorumStage=Join-Path $root 'controller\deployment-quorum-import'
    $quorumInstalled=Join-Path $root 'controller\deployment-quorum'
    Refuse-ControllerQuorum @('quorum-prepare',('0'*64))
    Must (-not (Test-Path -LiteralPath $quorumStage)) 'Wrong approval created quorum staging'
    Must ((Invoke-Controller @('quorum-prepare',$pin)) -ceq 'ADC_DEPLOYMENT_QUORUM_STAGING_READY') 'Controller quorum staging not created'
    Must ((Get-Acl -LiteralPath $quorumStage).AreAccessRulesProtected) 'Controller staging must use protected DACL'
    Refuse-ControllerQuorum @('quorum-prepare',$pin)
    Refuse-ControllerQuorum @('quorum-import',$pin,('0'*64))
    Refuse-ControllerQuorum @('quorum-verify',$pin,('0'*64))
    Must (-not (Test-Path -LiteralPath $quorumInstalled)) 'Refused controller quorum operation published installed state'
    Must (-not (Test-Path -LiteralPath (Join-Path $root 'controller\quorum'))) 'Unexpected legacy quorum state'
    Write-Host 'ADC_WINDOWS_DEPLOYMENT_QUORUM_STAGING_REFUSALS_VERIFIED'
    # Schema-2 authority staging is deliberately independent of the
    # existing mTLS-only store and uses the same privileged DACL checks.
    $authorityStage=Join-Path $root 'controller\deployment-quorum-authority-import'
    $authorityInstalled=Join-Path $root 'controller\deployment-quorum-authority'
    Refuse-ControllerQuorum @('quorum-authority-prepare',('0'*64))
    Must (-not (Test-Path -LiteralPath $authorityStage)) 'Wrong approval created authority staging'
    Must ((Invoke-Controller @('quorum-authority-prepare',$pin)) -ceq 'ADC_DEPLOYMENT_QUORUM_STAGING_READY') 'Controller scoped authority staging not created'
    Must ((Get-Acl -LiteralPath $authorityStage).AreAccessRulesProtected) 'Scoped authority staging must use protected DACL'
    Refuse-ControllerQuorum @('quorum-authority-prepare',$pin)
    Refuse-ControllerQuorum @('quorum-authority-import',$pin,('0'*64))
    Refuse-ControllerQuorum @('quorum-authority-verify',$pin,('0'*64))
    Must (-not (Test-Path -LiteralPath $authorityInstalled)) 'Refused authority operation published installed state'
    Must (-not (Test-Path -LiteralPath $quorumInstalled)) 'Scoped authority staging mutated schema-1 store'
    Write-Host 'ADC_WINDOWS_DEPLOYMENT_AUTHORITY_STAGING_REFUSALS_VERIFIED'
    $operationTx='rollout_'+(Random-Hex).Substring(0,24)
    $operationStage=Join-Path $root ('controller\deployment-operation-'+$operationTx)
    Refuse-ControllerQuorum @('operation-stage',$operationTx,('0'*64))
    Must (-not (Test-Path -LiteralPath $operationStage)) 'Invalid signed operation approval created staging'
    Must ((Invoke-Controller @('operation-stage',$operationTx,$pin)) -ceq 'ADC_DEPLOYMENT_OPERATION_STAGING_READY') 'Signed operation staging not created'
    Must ((Get-Acl -LiteralPath $operationStage).AreAccessRulesProtected) 'Signed operation staging must use protected DACL'
    Refuse-ControllerQuorum @('operation-stage',$operationTx,$pin)
    Refuse-ControllerQuorum @('operation-prepare',$operationTx,$pin,('0'*64),('0'*64),('0'*64))
    Refuse-ControllerQuorum @('operation-preflight',$operationTx,$pin,('0'*64),('0'*64),('0'*64))
    Must (-not (Test-Path -LiteralPath (Join-Path $operationStage 'challenge'))) 'Refused operation issued a challenge'
    Must (-not (Test-Path -LiteralPath (Join-Path $operationStage 'consumed'))) 'Refused operation consumed an unauthorized challenge'
    Write-Host 'ADC_WINDOWS_SIGNED_DEPLOYMENT_OPERATION_STAGING_REFUSALS_VERIFIED'
    Must ((Invoke-Controller @('verify',$pin)) -ceq $scope) 'Controller scope changed'
    $challenge=Random-Hex
    Verify-Proof 'controller' (Invoke-Controller @('proof',$pin,$challenge)) $approval $pin $challenge
    foreach($role in @('gateway','l4')){
        Must ((Invoke-RoleJob $role 'import' $pin '' 0) -ceq $scope) 'Role import scope differs'
        Must ((Invoke-RoleJob $role 'verify' $pin '' 0) -ceq $scope) 'Role verify scope differs'
        $challenge=Random-Hex
        Verify-Proof $role (Invoke-RoleJob $role 'proof' $pin $challenge 0) $approval $pin $challenge
        $null=Invoke-RoleJob $role 'import' $pin '' 78
        Assert-PrivateRoleKey $role
        Must (Service-Stopped $role) 'Role not disabled/stopped at completion'
    }
    foreach($path in @('controller\commercial-license','gateway\state\ControlPlane\commercial-license',
        'l4\state\commercial-license','gateway\config\appsettings.json','l4\config\l4.json')){
        Must (-not (Test-Path -LiteralPath (Join-Path $root $path))) 'Unexpected entitlement or traffic state'
    }
    Write-Host 'ADC_INDEPENDENT_WINDOWS_ROLE_IDENTITIES_VERIFIED'
}finally{
    # Hosted runner and absent-path preflight make removal fixture-specific.
    # Disable and stop any fixture role before removing its files.
    foreach($name in $services.Values){
        if(Get-Service -Name $name -ErrorAction SilentlyContinue){
            Set-Service -Name $name -StartupType Disabled
            if((Get-Service $name).Status -ne 'Stopped'){
                Stop-Service -Name $name -ErrorAction Stop
                (Get-Service $name).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(30))
            }
            & sc.exe delete $name | Out-Null
            Must ($LASTEXITCODE -eq 0) 'Fixture service cleanup failed'
        }
    }
    foreach($path in @($root,$install,$fixture)){
        if(Test-Path -LiteralPath $path){Ordinary $path;Remove-Item -LiteralPath $path -Recurse -Force}
    }
}
