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
    Write-New $job $bytes
    $receipt=$null
    try{
        $acl=Get-Acl -LiteralPath $job
        $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
        Set-Acl -LiteralPath $job -AclObject $acl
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
        Must $stopped 'Role stop unconfirmed; identity marker retained'
        if(-not $receipt -and (Test-Path -LiteralPath $result)){
            Ordinary $result
            $receipt=Get-Content -LiteralPath $result -Raw | ConvertFrom-Json
        }
        Remove-Item -LiteralPath $job -Force
        Must (-not (Test-Path -LiteralPath $job)) 'Identity job marker remains'
    }
    Must ($receipt -and $receipt.nonce -ceq $nonce -and $receipt.code -eq $expectedCode) "Unexpected $role $command receipt; expected code $expectedCode"
    if($expectedCode -eq 0){Must ($receipt.output -is [string] -and $receipt.output.Length -gt 0) 'Missing role public result'}
    else{Must ($null -eq $receipt.output) 'Refused role job unexpectedly returned a result'}
    Write-Host "PASS: real Windows SCM role $role $command code $expectedCode"
    return $receipt.output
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
    $scope=Invoke-Controller @('import',$pin)
    Must ($scope -cmatch '^ADC_DEPLOYMENT_SCOPE [A-F0-9]{64}$') 'Invalid controller scope'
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
