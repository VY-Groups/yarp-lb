#Requires -Version 5.1
#Requires -RunAsAdministrator
# Fresh commissioning or licensed finalization. Run from an independently authenticated installer.
# All pins must originate from that installer or the authorized release operator.
[CmdletBinding(DefaultParameterSetName='Commission')]
param(
    [Parameter(Mandatory,ParameterSetName='Commission')][string]$Payload,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$')][string]$SourceCommit,
    [Parameter(Mandatory)][string]$ReleaseVerifier,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$VerifierSha256,
    [Parameter(Mandatory)][string]$ReleaseTrust,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ReleaseTrustSha256,
    [Parameter(Mandatory,ParameterSetName='Commission')][string]$ProvisionScript,
    [Parameter(Mandatory,ParameterSetName='Commission')][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ProvisionSha256,
    [Parameter(Mandatory,ParameterSetName='BindScope')][switch]$BindScope,
    [Parameter(Mandatory,ParameterSetName='BindScope')]
    [Parameter(Mandatory,ParameterSetName='Authority')][string]$RoleLicenseScript,
    [Parameter(Mandatory,ParameterSetName='BindScope')]
    [Parameter(Mandatory,ParameterSetName='Authority')][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$RoleLicenseSha256,
    [Parameter(Mandatory,ParameterSetName='Authority')][ValidateSet('prepare','license-init','license-request','license-import','license-scope','quorum-import','verify','bootstrap-import','role-init','role-request','role-import','role-verify','stage')][string]$AuthorityAction,
    [Parameter(ParameterSetName='Authority')][string]$StageInput,
    [Parameter(ParameterSetName='Authority')][string]$StageItem,
    [Parameter(ParameterSetName='Authority')][ValidatePattern('^[A-F0-9]{64}$')][string]$AuthorityPin,
    [Parameter(ParameterSetName='Authority')][ValidatePattern('^[A-F0-9]{64}$')][string]$AuthorityScope,
    [Parameter(ParameterSetName='Authority')][ValidateSet('gateway','l4')][string]$AuthorityRole,
    [Parameter(Mandatory,ParameterSetName='BindScope')][ValidatePattern('^[A-F0-9]{64}$')][string]$ExpectedScope,
    [Parameter(Mandatory,ParameterSetName='Finalize')][switch]$Finalize,
    [Parameter(ParameterSetName='Finalize')][ValidateSet('before','after','reboot')][string]$RuntimeProof,
    [Parameter(ParameterSetName='Finalize')][ValidateSet('prepare-migration','migrate-state','recover-migration')][string]$MigrationAction,
    [Parameter(Mandatory,ParameterSetName='Finalize')][string]$Policy,
    [Parameter(Mandatory,ParameterSetName='Finalize')][ValidatePattern('^[A-F0-9]{64}$')][string]$PolicySha256
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$programFiles=[Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
$programData=[Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
if($programFiles -ne $env:ProgramFiles -or $programData -ne $env:ProgramData){throw 'Unexpected installer environment'}
$installed=Join-Path $programFiles 'GatewayCore\ADC'
$state=Join-Path $programData 'GatewayCoreADC'
$names=@('GatewayCoreYarp','GatewayCoreL4')
$trusted=@('S-1-5-18','S-1-5-32-544')
function Assert-NoLinks([string]$Path){
    for($p=$Path;$p;){
        $item=Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
        if($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Linked installer path refused'}
        $parent=Split-Path -Parent $p
        if(-not $parent -or $parent -eq $p){break}
        $p=$parent
    }
}
function Resolve-Local([string]$Path,[bool]$Directory){
    if($Path -notmatch '^[A-Za-z]:\\'){throw 'Absolute local release path required'}
    $full=[IO.Path]::GetFullPath($Path).TrimEnd('\')
    if($full.Length -le 3 -or $full -ne $Path.TrimEnd('\')){throw 'Noncanonical release path refused'}
    Assert-NoLinks $full
    if($Directory){
        if(-not (Test-Path -LiteralPath $full -PathType Container)){throw 'Missing payload directory'}
    }else{
        if(-not (Test-Path -LiteralPath $full -PathType Leaf)){throw 'Missing release input'}
    }
    return $full
}
function Assert-Fresh {
    foreach($p in @($installed,$state)){Assert-NoLinks $p;if(Test-Path -LiteralPath $p){throw 'Existing installation or state: reviewed migration required'}}
    foreach($name in $names){if(Get-Service -Name $name -ErrorAction SilentlyContinue){throw 'Existing service: reviewed migration required'}}
    foreach($old in Get-ChildItem -LiteralPath $programData -Directory -Force){
        if($old.Name.EndsWith('Yarp',[StringComparison]::OrdinalIgnoreCase)){
            Assert-NoLinks $old.FullName
            $legacy=Join-Path $old.FullName 'ControlPlane'
            Assert-NoLinks $legacy
            if(Test-Path -LiteralPath $legacy){throw 'Existing Gateway state: reviewed migration required'}
        }
    }
}
function Copy-Pinned([string]$Source,[string]$Destination,[string]$Pin,[long]$Limit){
    $inputFile=[IO.File]::Open($Source,'Open','Read','Read')
    try{
        if($inputFile.Length -le 0 -or $inputFile.Length -gt $Limit){throw 'Invalid release authority size'}
        $outputFile=[IO.File]::Open($Destination,'CreateNew','Write','None')
        try{$inputFile.CopyTo($outputFile);$outputFile.Flush($true)}finally{$outputFile.Dispose()}
    }finally{$inputFile.Dispose()}
    if((Get-FileHash -LiteralPath $Destination -Algorithm SHA256).Hash -cne $Pin.ToUpperInvariant()){throw 'Independent release authority digest mismatch'}
}
function Invoke-Verified([string]$Action,[string]$Path,[string]$Marker){
    $info=[Diagnostics.ProcessStartInfo]::new()
    $info.FileName=$pinnedVerifier
    $info.Arguments='{0} "{1}" {2} "{3}" {4}' -f $Action,$Path,$SourceCommit,$pinnedTrust,$ReleaseTrustSha256
    $info.WorkingDirectory=$scratch
    $info.UseShellExecute=$false
    $info.CreateNoWindow=$true
    $info.RedirectStandardOutput=$true
    $info.RedirectStandardError=$true
    $info.EnvironmentVariables.Clear()
    $info.EnvironmentVariables['SystemRoot']=$env:SystemRoot
    $info.EnvironmentVariables['PATH']=(Join-Path $env:SystemRoot 'System32')
    $info.EnvironmentVariables['ProgramFiles']=$programFiles
    $info.EnvironmentVariables['TEMP']=$scratch
    $info.EnvironmentVariables['TMP']=$scratch
    $info.EnvironmentVariables['DOTNET_BUNDLE_EXTRACT_BASE_DIR']=$scratch
    $process=[Diagnostics.Process]::Start($info)
    try{
        $stdout=$process.StandardOutput.ReadToEndAsync()
        $stderr=$process.StandardError.ReadToEndAsync()
        if(-not $process.WaitForExit(300000)){$process.Kill();$process.WaitForExit();throw 'Independent package verification timed out'}
        $process.WaitForExit()
        $observed=$stdout.GetAwaiter().GetResult().Trim()
        $null=$stderr.GetAwaiter().GetResult()
        if($process.ExitCode -ne 0 -or $observed -cne ($Marker+' '+$SourceCommit)){throw 'Independent package verification failed'}
    }finally{$process.Dispose()}
}
$finalizing=$PSCmdlet.ParameterSetName -eq 'Finalize'
$binding=$PSCmdlet.ParameterSetName -eq 'BindScope'
$authority=$PSCmdlet.ParameterSetName -eq 'Authority'
$commissioning=-not ($finalizing -or $binding -or $authority)
$commissionStage='preflight'
$ReleaseVerifier=Resolve-Local $ReleaseVerifier $false
$ReleaseTrust=Resolve-Local $ReleaseTrust $false
$inputs=@($ReleaseVerifier,$ReleaseTrust)
if($finalizing){
    if(-not $Finalize){throw 'Explicit finalization required'}
    $Policy=Resolve-Local $Policy $false
    $inputs+=@($Policy)
}elseif($binding){
    if(-not $BindScope){throw 'Explicit license binding required'}
    $RoleLicenseScript=Resolve-Local $RoleLicenseScript $false
    $inputs+=@($RoleLicenseScript)
}elseif($authority){
    $roleAction=$AuthorityAction.StartsWith('role-',[StringComparison]::Ordinal)
    $needsPin=$AuthorityAction -in @('license-import','quorum-import','bootstrap-import','role-import','stage')
    $needsScope=$AuthorityAction -in @('role-import','role-verify')
    if($roleAction -ne [bool]$AuthorityRole -or $needsPin -ne [bool]$AuthorityPin -or $needsScope -ne [bool]$AuthorityScope){throw 'Unexpected commissioning authority arguments'}
    $RoleLicenseScript=Resolve-Local $RoleLicenseScript $false
    $inputs+=@($RoleLicenseScript)
    if($AuthorityAction -eq 'stage'){
        if(-not $StageItem -or -not $StageInput){throw 'Exact staging item and private input required'}
        $StageInput=Resolve-Local $StageInput $false
        $inputs+=@($StageInput)
    }elseif($StageItem -or $StageInput){throw 'Unexpected staging arguments'}
}else{
    $Payload=Resolve-Local $Payload $true
    $ProvisionScript=Resolve-Local $ProvisionScript $false
    $inputs+=@($ProvisionScript)
}
foreach($path in $inputs){
    if(((-not $finalizing -and -not $binding -and -not $authority) -and $path.StartsWith($Payload+'\',[StringComparison]::OrdinalIgnoreCase)) -or
       $path.StartsWith($installed+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Release authority must be outside engine payloads'}
}
function Invoke-Controller([string]$Arguments) {
    $controller=Join-Path $state 'controller'
    Assert-NoLinks $controller
    $controllerAcl=Get-Acl -LiteralPath $controller
    if(-not $controllerAcl.AreAccessRulesProtected -or $controllerAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted){throw 'Unprotected controller authority'}
    foreach($rule in $controllerAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
        if($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $trusted){throw 'Unexpected controller principal'}
    }
    $info=[Diagnostics.ProcessStartInfo]::new()
    $info.FileName=Join-Path $installed 'gateway\GatewayCoreYarp.exe'
    $info.Arguments=$Arguments
    $info.WorkingDirectory=Join-Path $installed 'gateway'
    $info.UseShellExecute=$false
    $info.CreateNoWindow=$true
    $info.RedirectStandardOutput=$true
    $info.RedirectStandardError=$true
    # Retain the permanent controller user's profile for user-scoped DPAPI.
    # Do not inherit runtime, configuration or dynamic loader overrides.
    $info.EnvironmentVariables.Clear()
    foreach($name in @('SystemRoot','WINDIR','SystemDrive','USERPROFILE','LOCALAPPDATA','APPDATA','USERDOMAIN','USERNAME','ProgramFiles','ProgramData','ALLUSERSPROFILE')){
        $value=[Environment]::GetEnvironmentVariable($name)
        if($value){$info.EnvironmentVariables[$name]=$value}
    }
    $info.EnvironmentVariables['PATH']=(Join-Path $env:SystemRoot 'System32')
    $info.EnvironmentVariables['TEMP']=$scratch
    $info.EnvironmentVariables['TMP']=$scratch
    $info.EnvironmentVariables['YARP_CONTROL_PLANE_DIR']=$controller
    $process=[Diagnostics.Process]::Start($info)
    try{
        $stdout=$process.StandardOutput.ReadToEndAsync()
        $stderr=$process.StandardError.ReadToEndAsync()
        # Initial commissioning includes native service transitions, authenticated
        # readiness and fenced rollback. Its supervisor must outlive this budget.
        # Other controller commands retain their existing deadline.
        $initial=$Arguments.StartsWith('--adc-controller complete-initial-install ',[StringComparison]::Ordinal)
        $budget=if($initial){720000}else{240000}
        $completed=$process.WaitForExit($budget)
        if(-not $completed){
            $process.Kill();$process.WaitForExit()
        }
        $process.WaitForExit()
        $observed=$stdout.GetAwaiter().GetResult().Trim()
        $errors=$stderr.GetAwaiter().GetResult()
        if($initial){
            # Only exact static stage labels cross the protected output boundary.
            $allowed=@('ADC_INITIAL_STAGE controller-authority','ADC_INITIAL_STAGE controller-activation','ADC_INITIAL_STAGE read-policy','ADC_INITIAL_STAGE validate-host-layout','ADC_INITIAL_STAGE inspect-service-pins','ADC_INITIAL_STAGE inspect-active-storage','ADC_INITIAL_STAGE verify-activation-grant','ADC_INITIAL_STAGE definitive-management-refusal','ADC_INITIAL_STAGE privacy-version-refused','ADC_INITIAL_STAGE otp-required','ADC_INITIAL_STAGE authentication-refused','ADC_INITIAL_STAGE readiness-or-start-refused','ADC_INITIAL_STAGE stopped-preflight','ADC_INITIAL_STAGE fence-acquire','ADC_INITIAL_STAGE fence-confirmed','ADC_INITIAL_STAGE configuration-validation','ADC_INITIAL_STAGE start-l4','ADC_INITIAL_STAGE start-gateway','ADC_INITIAL_STAGE authenticated-readiness','ADC_INITIAL_STAGE readiness-process','ADC_INITIAL_STAGE readiness-sockets','ADC_INITIAL_STAGE readiness-management','ADC_INITIAL_STAGE readiness-data','ADC_INITIAL_STAGE readiness-isolation','ADC_INITIAL_STAGE readiness-recheck','ADC_INITIAL_STAGE verify-running','ADC_INITIAL_STAGE rollback-gateway','ADC_INITIAL_STAGE rollback-l4','ADC_INITIAL_STAGE forward-budget-expired','ADC_INITIAL_STAGE verify-stopped-baseline','ADC_INITIAL_STAGE publish-outcome','ADC_INITIAL_STAGE release-fence','ADC_INITIAL_STAGE terminal-receipt','ADC_INITIAL_STAGE controller-boot')
            foreach($line in ($errors -split '\r?\n')){
                if($allowed -ccontains $line){[Console]::Error.WriteLine($line)}
                elseif($line -cmatch '^ADC_INITIAL_TIMING ([a-z-]{1,48}) ([0-9]{1,9})
            }
            if(-not $completed){[Console]::Error.WriteLine('ADC_INITIAL_STAGE controller-timeout')}
        }
        if(-not $completed){throw 'Licensed finalization interrupted: reviewed controller recovery required'}
        if($process.ExitCode -ne 0){throw 'Licensed controller operation refused or incomplete'}
        return $observed
    }finally{$process.Dispose()}
}
function Get-DaclBytes([Security.AccessControl.FileSecurity]$Security) {
    $raw=[Security.AccessControl.RawSecurityDescriptor]::new($Security.GetSecurityDescriptorBinaryForm(),0)
    $dacl=$raw.DiscretionaryAcl
    if($null -eq $dacl){throw 'Staged file DACL absent'}
    $bytes=[byte[]]::new($dacl.BinaryLength)
    $dacl.GetBinaryForm($bytes,0)
    return [Convert]::ToBase64String($bytes)
}
function Invoke-ProtectedStage {
    $roleSid=$null
    $limit=1048576
    $target=$null
    switch -CaseSensitive ($StageItem){
        'controller.lic' {$target=Join-Path $state 'controller\authority-import\controller.lic'}
        'gateway.lic' {$target=Join-Path $state 'gateway\state\ControlPlane\license-exchange\activation.lic';$roleSid=([Security.Principal.NTAccount]::new('NT SERVICE\GatewayCoreYarp')).Translate([Security.Principal.SecurityIdentifier]).Value}
        'l4.lic' {$target=Join-Path $state 'l4\state\license-exchange\activation.lic';$roleSid=([Security.Principal.NTAccount]::new('NT SERVICE\GatewayCoreL4')).Translate([Security.Principal.SecurityIdentifier]).Value}
        {$_ -cin @('quorum.json','quorum-import.json','ca.pem','client.pem','client.key')} {$target=Join-Path $state ('controller\authority-import\'+$_);$limit=65536}
        {$_ -cin @('import.json','manifest.json','appsettings.json','listeners.json','l4.json','traffic.pfx','traffic.password','management.pfx','management.password','ca.crt')} {$target=Join-Path $state ('controller\import\'+$_)}
        default {throw 'Unknown fixed commissioning item'}
    }
    $parent=Split-Path -Parent $target
    Assert-NoLinks $parent
    Assert-NoLinks $target
    if(Test-Path -LiteralPath $target){throw 'Existing commissioning input refused'}
    if($StageInput.StartsWith($state+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'External staging source required'}
    # Reject externally exposed secrets. Both the file and immediate parent
    # must be private to the elevated operator, SYSTEM or Administrators.
    $operator=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    foreach($sourcePath in @($StageInput,(Split-Path -Parent $StageInput))){
        $sourceAcl=Get-Acl -LiteralPath $sourcePath
        $allowedSource=@($trusted)+@($operator)
        if($sourceAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $allowedSource){throw 'Untrusted staging source owner'}
        foreach($rule in $sourceAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
            if($rule.AccessControlType -ne 'Allow' -or $rule.IdentityReference.Value -notin $allowedSource){throw 'External staging source is not private'}
        }
    }
    $allowed=@($trusted)
    if($roleSid){$allowed+=@($roleSid)}
    # The controller creates authority-import with its own elevated user SID,
    # in addition to SYSTEM and Administrators. Keep other destinations fixed.
    if($parent -ieq (Join-Path $state 'controller\authority-import')){$allowed+=@($operator)}
    $parentAcl=Get-Acl -LiteralPath $parent
    if($parentAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $allowed){throw 'Untrusted staging destination owner'}
    foreach($rule in $parentAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
        if($rule.AccessControlType -ne 'Allow' -or $rule.IdentityReference.Value -notin $allowed){throw 'Unprotected staging destination'}
    }
    $pinned=Join-Path $scratch 'external-input.bin'
    Copy-Pinned $StageInput $pinned $AuthorityPin $limit
    $temporary=Join-Path $parent ('.adc-stage-'+[Guid]::NewGuid().ToString('N'))
    $created=$false
    try{
        $inputFile=[IO.File]::Open($pinned,'Open','Read','Read')
        try{
            $outputFile=[IO.File]::Open($temporary,'CreateNew','Write','None')
            $created=$true
            try{$inputFile.CopyTo($outputFile);$outputFile.Flush($true)}finally{$outputFile.Dispose()}
        }finally{$inputFile.Dispose()}
        $acl=[Security.AccessControl.FileSecurity]::new()
        $acl.SetAccessRuleProtection($true,$false)
        $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
        foreach($sid in $trusted){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'FullControl','Allow'))}
        if($roleSid){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($roleSid),'Read','Allow'))}
        Set-Acl -LiteralPath $temporary -AclObject $acl
        $actual=Get-Acl -LiteralPath $temporary
        if(-not $actual.AreAccessRulesProtected -or $actual.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne 'S-1-5-32-544' -or
            (Get-DaclBytes $actual) -cne (Get-DaclBytes $acl)){
            throw 'Staged file protection readback differs'
        }
        if((Get-FileHash -LiteralPath $temporary -Algorithm SHA256).Hash -cne $AuthorityPin){throw 'Staged input digest differs'}
        Assert-NoLinks $parent
        [IO.File]::Move($temporary,$target)
        $created=$false
        if((Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -cne $AuthorityPin){throw 'Published staging digest differs'}
    }finally{if($created){Remove-Item -LiteralPath $temporary -Force -ErrorAction Stop}}
}
function Invoke-LicensedFinalization {
    if((Get-FileHash -LiteralPath $Policy -Algorithm SHA256).Hash -cne $PolicySha256){throw 'Independent activation policy digest mismatch'}
    try{$null=Invoke-Controller ('--adc-controller complete-initial-install "{0}" {1}' -f $Policy,$PolicySha256)}
    catch{if($_.Exception.Message -eq 'Licensed controller operation refused or incomplete'){throw 'Licensed finalization refused or incomplete'};throw}
}
function Invoke-LicenseBinding {
    $scopeOutput=Invoke-Controller '--adc-controller license-scope'
    if($scopeOutput -cne ('ADC_CONTROLLER_LICENSE_SCOPE '+$ExpectedScope)){throw 'Independent controller license scope mismatch'}
    $pinnedRole=Join-Path $scratch 'Invoke-RoleLicense.ps1'
    Copy-Pinned $RoleLicenseScript $pinnedRole $RoleLicenseSha256 1048576
    # All three permanent identities must prove the same allocation before
    # changing a service definition. Role jobs never start traffic listeners.
    foreach($role in @('gateway','l4')){
        & $pinnedRole -Role $role -Command verify -Scope $ExpectedScope -ReleaseVerifier $pinnedVerifier -VerifierSha256 $VerifierSha256 -ReleaseTrust $pinnedTrust -ReleaseTrustSha256 $ReleaseTrustSha256 -SourceCommit $SourceCommit | Out-Null
    }
    $common=@("GATEWAYCORE_ADC_LISTENER_PLAN_FILE=$(Join-Path $state 'shared\manifest.json')")
    $expected=@{
        GatewayCoreYarp=$common+@('ASPNETCORE_ENVIRONMENT=Production','GATEWAYCORE_ADC_MANAGED_RUNTIME=1',
            "YARP_CONTROL_PLANE_DIR=$(Join-Path $state 'gateway\state\ControlPlane')",
            "YARP_RUNTIME_CONFIG_PATH=$(Join-Path $state 'gateway\config\appsettings.json')",
            "YARP_LISTENERS_CONFIG_FILE=$(Join-Path $state 'gateway\config\listeners.json')")
        GatewayCoreL4=$common+@('GATEWAYCORE_ADC_MANAGED_RUNTIME=1',
            "GATEWAYCORE_ENGINE_LICENSE_DIR=$(Join-Path $state 'l4\state\commercial-license')")
    }
    $previous=@{};$desired=@{}
    function Read-DisabledEnvironment([string]$Name){
        $service=Get-CimInstance Win32_Service -Filter "Name='$Name'"
        $image=if($Name -eq 'GatewayCoreYarp'){ '"{0}"' -f (Join-Path $installed 'gateway\GatewayCoreYarp.exe') }
            else{ '"{0}" "{1}"' -f (Join-Path $installed 'l4\L4Proxy.exe'),(Join-Path $state 'l4\config\l4.json') }
        if(-not $service -or $service.StartName -ne ('NT SERVICE\'+$Name) -or $service.PathName -cne $image -or
            $service.State -ne 'Stopped' -or $service.StartMode -ne 'Disabled' -or $service.ProcessId -ne 0){throw 'Expected exact disabled commissioned service'}
        $key="HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
        return @((Get-ItemProperty -LiteralPath $key -Name Environment).Environment)
    }
    function Equal-Environment($a,$b){return (($a.Count -eq $b.Count) -and (@(Compare-Object -ReferenceObject $a -DifferenceObject $b -CaseSensitive -SyncWindow 0).Count -eq 0))}
    foreach($name in $names){
        $previous[$name]=@(Read-DisabledEnvironment $name)
        $desired[$name]=@($expected[$name])+@("GATEWAYCORE_ADC_LICENSE_SCOPE=$ExpectedScope")
        if(-not (Equal-Environment $previous[$name] $expected[$name]) -and -not (Equal-Environment $previous[$name] $desired[$name])){
            throw 'Unexpected commissioned service environment'
        }
    }
    if((Equal-Environment $previous[$names[0]] $desired[$names[0]]) -ne (Equal-Environment $previous[$names[1]] $desired[$names[1]])){
        throw 'Interrupted scope binding: reviewed reconciliation required'
    }
    $changed=@()
    try{
        foreach($name in $names){
            if(-not (Equal-Environment @(Read-DisabledEnvironment $name) $previous[$name])){throw 'Service definition changed during binding'}
            if(-not (Equal-Environment $previous[$name] $desired[$name])){
                $changed+=@($name)
                Set-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name" -Name Environment -Value ([string[]]$desired[$name])
            }
            if(-not (Equal-Environment @(Read-DisabledEnvironment $name) $desired[$name])){throw 'License scope readback differs'}
        }
        if((Invoke-Controller '--adc-controller license-scope') -cne ('ADC_CONTROLLER_LICENSE_SCOPE '+$ExpectedScope)){throw 'Controller license changed during binding'}
    }catch{
        foreach($name in $changed){
            Set-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name" -Name Environment -Value ([string[]]$previous[$name])
            if(-not (Equal-Environment @(Read-DisabledEnvironment $name) $previous[$name])){throw 'Scope rollback unconfirmed; keep services disabled'}
        }
        throw
    }
}
Assert-NoLinks $programFiles
# Serialize cooperating fresh installers. An abandoned mutex is not an
# authorization to resume; existing installation/state remains untouched.
$mutex=[Threading.Mutex]::new($false,'Global\GatewayCoreADC-FreshCommissioning')
$locked=$false
$scratch=$null
try{
    try{$locked=$mutex.WaitOne(0)}catch [Threading.AbandonedMutexException]{$locked=$true;throw 'Interrupted installation: reviewed recovery required'}
    if(-not $locked){throw 'Installation lock held'}
    if($commissioning){Assert-Fresh;$commissionStage='workspace'}
    $acl=[Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    foreach($sid in $trusted){
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
    }
    $candidate=Join-Path $programFiles ('GatewayCoreADC-verifier-'+[Guid]::NewGuid().ToString('N'))
    if(Test-Path -LiteralPath $candidate){throw 'Existing verifier workspace'}
    [IO.Directory]::CreateDirectory($candidate,$acl)|Out-Null
    $scratch=$candidate
    Assert-NoLinks $scratch
    $actual=Get-Acl -LiteralPath $scratch
    if(-not $actual.AreAccessRulesProtected -or $actual.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted){throw 'Unprotected verifier workspace'}
    foreach($rule in $actual.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
        if($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $trusted){throw 'Unexpected verifier principal'}
    }
    $pinnedVerifier=Join-Path $scratch 'GatewayCore.ReleasePackageVerifier.exe'
    $pinnedTrust=Join-Path $scratch 'release-trust.json'
    Copy-Pinned $ReleaseVerifier $pinnedVerifier $VerifierSha256 536870912
    Copy-Pinned $ReleaseTrust $pinnedTrust $ReleaseTrustSha256 16384
    if($finalizing){
        [Console]::Error.WriteLine('ADC_WINDOWS_FINALIZE_STAGE verify-release')
        Invoke-Verified 'verify-installed-adc' $installed 'ADC_RELEASE_PACKAGES_VERIFIED'
        if($RuntimeProof -and $MigrationAction){throw 'Select exactly one controller operation'}
        if($MigrationAction){
            if((Get-FileHash -LiteralPath $Policy -Algorithm SHA256).Hash -cne $PolicySha256){throw 'Independent migration policy digest mismatch'}
            $migrationEvidence=Invoke-Controller ('--adc-controller {0} "{1}" {2}' -f $MigrationAction,$Policy,$PolicySha256)
            $allowed=if($MigrationAction -eq 'prepare-migration'){@('ADC_CUSTOMER_MIGRATION_PREPARED')}elseif($MigrationAction -eq 'migrate-state'){@('ADC_CUSTOMER_MIGRATION_COMMITTED')}else{@('ADC_CUSTOMER_MIGRATION_COMMITTED','ADC_CUSTOMER_MIGRATION_ROLLEDBACK')}
            if($allowed -cnotcontains $migrationEvidence){throw 'Exact migration evidence absent'}
        }elseif($RuntimeProof){
            if((Get-FileHash -LiteralPath $Policy -Algorithm SHA256).Hash -cne $PolicySha256){throw 'Independent runtime policy digest mismatch'}
            if($RuntimeProof -eq 'reboot'){
                $proof=Invoke-Controller ('--adc-controller verify-reboot "{0}" {1}' -f $Policy,$PolicySha256)
                if($proof -cnotmatch '^ADC_POST_REBOOT_VERIFIED previous=([A-F0-9]{64}) current=([A-F0-9]{64})$'){throw 'Licensed reboot proof evidence absent'}
                if($Matches[1] -ceq $Matches[2]){throw 'Distinct OS boot identities required'}
            }else{
                $proof=Invoke-Controller ('--adc-controller verify-runtime-{0} "{1}" {2}' -f $RuntimeProof,$Policy,$PolicySha256)
                if($proof -cne ('ADC_LICENSED_RUNTIME_VERIFIED '+$RuntimeProof)){throw 'Licensed runtime proof evidence absent'}
            }
        }else{
            [Console]::Error.WriteLine('ADC_WINDOWS_FINALIZE_STAGE activate-controller')
            Invoke-LicensedFinalization
        }
        [Console]::Error.WriteLine('ADC_WINDOWS_FINALIZE_STAGE verify-final-release')
        Invoke-Verified 'verify-installed-adc' $installed 'ADC_RELEASE_PACKAGES_VERIFIED'
    }elseif($binding){
        Invoke-Verified 'verify-installed-adc' $installed 'ADC_RELEASE_PACKAGES_VERIFIED'
        Invoke-LicenseBinding
        Invoke-Verified 'verify-installed-adc' $installed 'ADC_RELEASE_PACKAGES_VERIFIED'
    }elseif($authority){
        Invoke-Verified 'verify-installed-adc' $installed 'ADC_RELEASE_PACKAGES_VERIFIED'
        function Assert-DisabledRoles {
            foreach($name in $names){
                $service=Get-CimInstance Win32_Service -Filter "Name='$name'"
                if(-not $service -or $service.StartName -ne ('NT SERVICE\'+$name) -or
                    $service.State -ne 'Stopped' -or $service.StartMode -ne 'Disabled' -or $service.ProcessId -ne 0){throw 'Expected disabled stopped commissioned services'}
            }
        }
        Assert-DisabledRoles
        if($AuthorityAction -eq 'stage'){
            try{Invoke-ProtectedStage}
            catch{
                $reason=switch -Exact ($_.Exception.Message){
                    'Untrusted staging source owner' {'source-owner'}
                    'External staging source is not private' {'source-acl'}
                    'Untrusted staging destination owner' {'destination-owner'}
                    'Unprotected staging destination' {'destination-acl'}
                    'Independent release authority digest mismatch' {'input-pin'}
                    'Staged file protection readback differs' {'file-acl'}
                    'Staged file DACL absent' {'file-acl'}
                    'Existing commissioning input refused' {'input-exists'}
                    default {'operation-refused'}
                }
                [Console]::Error.WriteLine("ADC_WINDOWS_STAGE_REFUSED $reason")
                throw
            }
        }elseif($roleAction){
            $pinnedRole=Join-Path $scratch 'Invoke-RoleLicense.ps1'
            Copy-Pinned $RoleLicenseScript $pinnedRole $RoleLicenseSha256 1048576
            $command=$AuthorityAction.Substring(5)
            $params=@{Role=$AuthorityRole;Command=$command;ReleaseVerifier=$pinnedVerifier;
                VerifierSha256=$VerifierSha256;ReleaseTrust=$pinnedTrust;ReleaseTrustSha256=$ReleaseTrustSha256;SourceCommit=$SourceCommit}
            if($AuthorityPin){$params.Pin=$AuthorityPin}
            if($AuthorityScope){$params.Scope=$AuthorityScope}
            $observed=@(& $pinnedRole @params)
            if($observed -cnotcontains ('ADC_WINDOWS_ROLE_JOB_COMPLETE '+$AuthorityRole+' '+$command)){throw 'Role licensing evidence absent'}
        }else{
            $command=if($AuthorityAction -eq 'bootstrap-import'){'--adc-import-bootstrap '+$AuthorityPin}
                else{'--adc-controller '+$AuthorityAction+$(if($AuthorityPin){' '+$AuthorityPin}else{''})}
            $observed=Invoke-Controller $command
            $expected=switch($AuthorityAction){
                'prepare' {'ADC_CONTROLLER_AUTHORITY_STAGING_READY'}
                'license-init' {'ADC_CONTROLLER_LICENSE_IDENTITY_READY'}
                'license-request' {'ADC_CONTROLLER_LICENSE_REQUEST_READY'}
                'license-import' {'ADC_CONTROLLER_LICENSE_ACTIVE'}
                'quorum-import' {'ADC_CONTROLLER_QUORUM_IMPORTED'}
                'verify' {'ADC_CONTROLLER_AUTHORITY_VERIFIED'}
                default {$null}
            }
            if($expected -and $observed -cne $expected){throw 'Controller authority evidence absent'}
            if($AuthorityAction -eq 'license-scope'){
                if($observed -cnotmatch '^ADC_CONTROLLER_LICENSE_SCOPE [A-F0-9]{64}$'){throw 'Controller scope evidence absent'}
                $publicScope=$observed
            }
        }
        Invoke-Verified 'verify-installed-adc' $installed 'ADC_RELEASE_PACKAGES_VERIFIED'
        Assert-DisabledRoles
    }else{
        $pinnedProvision=Join-Path $scratch 'Provision-Identities.ps1'
        Copy-Pinned $ProvisionScript $pinnedProvision $ProvisionSha256 1048576
        $commissionStage='publish'
        Invoke-Verified 'install-windows-adc' $Payload 'ADC_WINDOWS_RELEASE_INSTALLED'
        $commissionStage='verify-publication'
        Invoke-Verified 'verify-installed-adc' $installed 'ADC_RELEASE_PACKAGES_VERIFIED'
        $commissionStage='provision'
        & $pinnedProvision
        $commissionStage='verify-commissioning'
        Invoke-Verified 'verify-installed-adc' $installed 'ADC_RELEASE_PACKAGES_VERIFIED'
        foreach($name in $names){
            $service=Get-CimInstance Win32_Service -Filter "Name='$name'"
            if(-not $service -or $service.StartName -ne ('NT SERVICE\'+$name) -or
               $service.State -ne 'Stopped' -or $service.StartMode -ne 'Disabled' -or $service.ProcessId -ne 0){throw 'Commissioned service is not disabled/stopped under its dedicated identity'}
        }
    }
}catch{
    if($commissioning){
        $reason=switch -Exact ($_.Exception.Message){
            'ADC DACL readback differs' {'acl-readback'}
            'ADC DACL not protected' {'acl-protection'}
            'Unexpected registered account or startup state' {'service-identity'}
            'Independent package verification failed' {'package-verifier'}
            default {'operation-refused'}
        }
        [Console]::Error.WriteLine("ADC_WINDOWS_COMMISSION_REFUSED $commissionStage $reason")
        if($commissionStage -eq 'provision'){
            # Expose only the embedded script's line number, never raw child errors.
            $location=[regex]::Match($_.ScriptStackTrace,'(?im)Provision-Identities\.ps1: line ([0-9]{1,4})\s*$')
            if($location.Success){[Console]::Error.WriteLine('ADC_WINDOWS_PROVISION_LINE '+$location.Groups[1].Value)}
        }
    }
    throw
}finally{
    try{
        if($scratch){
            $deadline=[DateTime]::UtcNow.AddSeconds(30)
            while(Test-Path -LiteralPath $scratch){
                Assert-NoLinks $scratch
                try{Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction Stop}
                catch{
                    $cause=$_.Exception
                    while($cause.InnerException){$cause=$cause.InnerException}
                    if($cause -isnot [IO.IOException] -or [DateTime]::UtcNow -ge $deadline){throw}
                    Start-Sleep -Milliseconds 250
                }
                if([DateTime]::UtcNow -ge $deadline -and (Test-Path -LiteralPath $scratch)){throw 'Verifier workspace cleanup unconfirmed'}
            }
        }
    }finally{if($locked){$mutex.ReleaseMutex()};$mutex.Dispose()}
}
if($finalizing){
    if($MigrationAction){Write-Output ('ADC_WINDOWS_SIGNED_MIGRATION '+$SourceCommit+' '+$migrationEvidence)}
    elseif($RuntimeProof -eq 'reboot'){Write-Output ('ADC_WINDOWS_SIGNED_REBOOT_VERIFIED '+$SourceCommit+' '+$proof)}
    elseif($RuntimeProof){Write-Output ('ADC_WINDOWS_SIGNED_RUNTIME_VERIFIED '+$SourceCommit+' '+$RuntimeProof)}
    else{Write-Output ('ADC_WINDOWS_SIGNED_INSTALL_FINALIZED '+$SourceCommit)}
}
elseif($binding){Write-Output ('ADC_WINDOWS_LICENSE_SCOPE_BOUND '+$ExpectedScope)}
elseif($authority){
    if($AuthorityAction -eq 'license-scope'){Write-Output $publicScope}
    Write-Output ('ADC_WINDOWS_AUTHORITY_OPERATION_COMPLETE '+$AuthorityAction+$(if($AuthorityRole){' '+$AuthorityRole}else{''}))
}
else{Write-Output ('ADC_WINDOWS_SIGNED_COMMISSIONING_READY '+$SourceCommit)}
 -and
                       $allowed -ccontains ('ADC_INITIAL_STAGE '+$Matches[1])){[Console]::Error.WriteLine($line)}
            }
            if(-not $completed){[Console]::Error.WriteLine('ADC_INITIAL_STAGE controller-timeout')}
        }
        if(-not $completed){throw 'Licensed finalization interrupted: reviewed controller recovery required'}
        if($process.ExitCode -ne 0){throw 'Licensed controller operation refused or incomplete'}
        return $observed
    }finally{$process.Dispose()}
}
function Get-DaclBytes([Security.AccessControl.FileSecurity]$Security) {
    $raw=[Security.AccessControl.RawSecurityDescriptor]::new($Security.GetSecurityDescriptorBinaryForm(),0)
    $dacl=$raw.DiscretionaryAcl
    if($null -eq $dacl){throw 'Staged file DACL absent'}
    $bytes=[byte[]]::new($dacl.BinaryLength)
    $dacl.GetBinaryForm($bytes,0)
    return [Convert]::ToBase64String($bytes)
}
function Invoke-ProtectedStage {
    $roleSid=$null
    $limit=1048576
    $target=$null
    switch -CaseSensitive ($StageItem){
        'controller.lic' {$target=Join-Path $state 'controller\authority-import\controller.lic'}
        'gateway.lic' {$target=Join-Path $state 'gateway\state\ControlPlane\license-exchange\activation.lic';$roleSid=([Security.Principal.NTAccount]::new('NT SERVICE\GatewayCoreYarp')).Translate([Security.Principal.SecurityIdentifier]).Value}
        'l4.lic' {$target=Join-Path $state 'l4\state\license-exchange\activation.lic';$roleSid=([Security.Principal.NTAccount]::new('NT SERVICE\GatewayCoreL4')).Translate([Security.Principal.SecurityIdentifier]).Value}
        {$_ -cin @('quorum.json','quorum-import.json','ca.pem','client.pem','client.key')} {$target=Join-Path $state ('controller\authority-import\'+$_);$limit=65536}
        {$_ -cin @('import.json','manifest.json','appsettings.json','listeners.json','l4.json','traffic.pfx','traffic.password','management.pfx','management.password','ca.crt')} {$target=Join-Path $state ('controller\import\'+$_)}
        default {throw 'Unknown fixed commissioning item'}
    }
    $parent=Split-Path -Parent $target
    Assert-NoLinks $parent
    Assert-NoLinks $target
    if(Test-Path -LiteralPath $target){throw 'Existing commissioning input refused'}
    if($StageInput.StartsWith($state+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'External staging source required'}
    # Reject externally exposed secrets. Both the file and immediate parent
    # must be private to the elevated operator, SYSTEM or Administrators.
    $operator=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    foreach($sourcePath in @($StageInput,(Split-Path -Parent $StageInput))){
        $sourceAcl=Get-Acl -LiteralPath $sourcePath
        $allowedSource=@($trusted)+@($operator)
        if($sourceAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $allowedSource){throw 'Untrusted staging source owner'}
        foreach($rule in $sourceAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
            if($rule.AccessControlType -ne 'Allow' -or $rule.IdentityReference.Value -notin $allowedSource){throw 'External staging source is not private'}
        }
    }
    $allowed=@($trusted)
    if($roleSid){$allowed+=@($roleSid)}
    # The controller creates authority-import with its own elevated user SID,
    # in addition to SYSTEM and Administrators. Keep other destinations fixed.
    if($parent -ieq (Join-Path $state 'controller\authority-import')){$allowed+=@($operator)}
    $parentAcl=Get-Acl -LiteralPath $parent
    if($parentAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $allowed){throw 'Untrusted staging destination owner'}
    foreach($rule in $parentAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
        if($rule.AccessControlType -ne 'Allow' -or $rule.IdentityReference.Value -notin $allowed){throw 'Unprotected staging destination'}
    }
    $pinned=Join-Path $scratch 'external-input.bin'
    Copy-Pinned $StageInput $pinned $AuthorityPin $limit
    $temporary=Join-Path $parent ('.adc-stage-'+[Guid]::NewGuid().ToString('N'))
    $created=$false
    try{
        $inputFile=[IO.File]::Open($pinned,'Open','Read','Read')
        try{
            $outputFile=[IO.File]::Open($temporary,'CreateNew','Write','None')
            $created=$true
            try{$inputFile.CopyTo($outputFile);$outputFile.Flush($true)}finally{$outputFile.Dispose()}
        }finally{$inputFile.Dispose()}
        $acl=[Security.AccessControl.FileSecurity]::new()
        $acl.SetAccessRuleProtection($true,$false)
        $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
        foreach($sid in $trusted){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'FullControl','Allow'))}
        if($roleSid){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($roleSid),'Read','Allow'))}
        Set-Acl -LiteralPath $temporary -AclObject $acl
        $actual=Get-Acl -LiteralPath $temporary
        if(-not $actual.AreAccessRulesProtected -or $actual.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne 'S-1-5-32-544' -or
            (Get-DaclBytes $actual) -cne (Get-DaclBytes $acl)){
            throw 'Staged file protection readback differs'
        }
        if((Get-FileHash -LiteralPath $temporary -Algorithm SHA256).Hash -cne $AuthorityPin){throw 'Staged input digest differs'}
        Assert-NoLinks $parent
        [IO.File]::Move($temporary,$target)
        $created=$false
        if((Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -cne $AuthorityPin){throw 'Published staging digest differs'}
    }finally{if($created){Remove-Item -LiteralPath $temporary -Force -ErrorAction Stop}}
}
function Invoke-LicensedFinalization {
    if((Get-FileHash -LiteralPath $Policy -Algorithm SHA256).Hash -cne $PolicySha256){throw 'Independent activation policy digest mismatch'}
    try{$null=Invoke-Controller ('--adc-controller complete-initial-install "{0}" {1}' -f $Policy,$PolicySha256)}
    catch{if($_.Exception.Message -eq 'Licensed controller operation refused or incomplete'){throw 'Licensed finalization refused or incomplete'};throw}
}
function Invoke-LicenseBinding {
    $scopeOutput=Invoke-Controller '--adc-controller license-scope'
    if($scopeOutput -cne ('ADC_CONTROLLER_LICENSE_SCOPE '+$ExpectedScope)){throw 'Independent controller license scope mismatch'}
    $pinnedRole=Join-Path $scratch 'Invoke-RoleLicense.ps1'
    Copy-Pinned $RoleLicenseScript $pinnedRole $RoleLicenseSha256 1048576
    # All three permanent identities must prove the same allocation before
    # changing a service definition. Role jobs never start traffic listeners.
    foreach($role in @('gateway','l4')){
        & $pinnedRole -Role $role -Command verify -Scope $ExpectedScope -ReleaseVerifier $pinnedVerifier -VerifierSha256 $VerifierSha256 -ReleaseTrust $pinnedTrust -ReleaseTrustSha256 $ReleaseTrustSha256 -SourceCommit $SourceCommit | Out-Null
    }
    $common=@("GATEWAYCORE_ADC_LISTENER_PLAN_FILE=$(Join-Path $state 'shared\manifest.json')")
    $expected=@{
        GatewayCoreYarp=$common+@('ASPNETCORE_ENVIRONMENT=Production','GATEWAYCORE_ADC_MANAGED_RUNTIME=1',
            "YARP_CONTROL_PLANE_DIR=$(Join-Path $state 'gateway\state\ControlPlane')",
            "YARP_RUNTIME_CONFIG_PATH=$(Join-Path $state 'gateway\config\appsettings.json')",
            "YARP_LISTENERS_CONFIG_FILE=$(Join-Path $state 'gateway\config\listeners.json')")
        GatewayCoreL4=$common+@('GATEWAYCORE_ADC_MANAGED_RUNTIME=1',
            "GATEWAYCORE_ENGINE_LICENSE_DIR=$(Join-Path $state 'l4\state\commercial-license')")
    }
    $previous=@{};$desired=@{}
    function Read-DisabledEnvironment([string]$Name){
        $service=Get-CimInstance Win32_Service -Filter "Name='$Name'"
        $image=if($Name -eq 'GatewayCoreYarp'){ '"{0}"' -f (Join-Path $installed 'gateway\GatewayCoreYarp.exe') }
            else{ '"{0}" "{1}"' -f (Join-Path $installed 'l4\L4Proxy.exe'),(Join-Path $state 'l4\config\l4.json') }
        if(-not $service -or $service.StartName -ne ('NT SERVICE\'+$Name) -or $service.PathName -cne $image -or
            $service.State -ne 'Stopped' -or $service.StartMode -ne 'Disabled' -or $service.ProcessId -ne 0){throw 'Expected exact disabled commissioned service'}
        $key="HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
        return @((Get-ItemProperty -LiteralPath $key -Name Environment).Environment)
    }
    function Equal-Environment($a,$b){return (($a.Count -eq $b.Count) -and (@(Compare-Object -ReferenceObject $a -DifferenceObject $b -CaseSensitive -SyncWindow 0).Count -eq 0))}
    foreach($name in $names){
        $previous[$name]=@(Read-DisabledEnvironment $name)
        $desired[$name]=@($expected[$name])+@("GATEWAYCORE_ADC_LICENSE_SCOPE=$ExpectedScope")
        if(-not (Equal-Environment $previous[$name] $expected[$name]) -and -not (Equal-Environment $previous[$name] $desired[$name])){
            throw 'Unexpected commissioned service environment'
        }
    }
    if((Equal-Environment $previous[$names[0]] $desired[$names[0]]) -ne (Equal-Environment $previous[$names[1]] $desired[$names[1]])){
        throw 'Interrupted scope binding: reviewed reconciliation required'
    }
    $changed=@()
    try{
        foreach($name in $names){
            if(-not (Equal-Environment @(Read-DisabledEnvironment $name) $previous[$name])){throw 'Service definition changed during binding'}
            if(-not (Equal-Environment $previous[$name] $desired[$name])){
                $changed+=@($name)
                Set-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name" -Name Environment -Value ([string[]]$desired[$name])
            }
            if(-not (Equal-Environment @(Read-DisabledEnvironment $name) $desired[$name])){throw 'License scope readback differs'}
        }
        if((Invoke-Controller '--adc-controller license-scope') -cne ('ADC_CONTROLLER_LICENSE_SCOPE '+$ExpectedScope)){throw 'Controller license changed during binding'}
    }catch{
        foreach($name in $changed){
            Set-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name" -Name Environment -Value ([string[]]$previous[$name])
            if(-not (Equal-Environment @(Read-DisabledEnvironment $name) $previous[$name])){throw 'Scope rollback unconfirmed; keep services disabled'}
        }
        throw
    }
}
Assert-NoLinks $programFiles
# Serialize cooperating fresh installers. An abandoned mutex is not an
# authorization to resume; existing installation/state remains untouched.
$mutex=[Threading.Mutex]::new($false,'Global\GatewayCoreADC-FreshCommissioning')
$locked=$false
$scratch=$null
try{
    try{$locked=$mutex.WaitOne(0)}catch [Threading.AbandonedMutexException]{$locked=$true;throw 'Interrupted installation: reviewed recovery required'}
    if(-not $locked){throw 'Installation lock held'}
    if($commissioning){Assert-Fresh;$commissionStage='workspace'}
    $acl=[Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    foreach($sid in $trusted){
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
    }
    $candidate=Join-Path $programFiles ('GatewayCoreADC-verifier-'+[Guid]::NewGuid().ToString('N'))
    if(Test-Path -LiteralPath $candidate){throw 'Existing verifier workspace'}
    [IO.Directory]::CreateDirectory($candidate,$acl)|Out-Null
    $scratch=$candidate
    Assert-NoLinks $scratch
    $actual=Get-Acl -LiteralPath $scratch
    if(-not $actual.AreAccessRulesProtected -or $actual.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted){throw 'Unprotected verifier workspace'}
    foreach($rule in $actual.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
        if($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $trusted){throw 'Unexpected verifier principal'}
    }
    $pinnedVerifier=Join-Path $scratch 'GatewayCore.ReleasePackageVerifier.exe'
    $pinnedTrust=Join-Path $scratch 'release-trust.json'
    Copy-Pinned $ReleaseVerifier $pinnedVerifier $VerifierSha256 536870912
    Copy-Pinned $ReleaseTrust $pinnedTrust $ReleaseTrustSha256 16384
    if($finalizing){
        [Console]::Error.WriteLine('ADC_WINDOWS_FINALIZE_STAGE verify-release')
        Invoke-Verified 'verify-installed-adc' $installed 'ADC_RELEASE_PACKAGES_VERIFIED'
        if($RuntimeProof -and $MigrationAction){throw 'Select exactly one controller operation'}
        if($MigrationAction){
            if((Get-FileHash -LiteralPath $Policy -Algorithm SHA256).Hash -cne $PolicySha256){throw 'Independent migration policy digest mismatch'}
            $migrationEvidence=Invoke-Controller ('--adc-controller {0} "{1}" {2}' -f $MigrationAction,$Policy,$PolicySha256)
            $allowed=if($MigrationAction -eq 'prepare-migration'){@('ADC_CUSTOMER_MIGRATION_PREPARED')}elseif($MigrationAction -eq 'migrate-state'){@('ADC_CUSTOMER_MIGRATION_COMMITTED')}else{@('ADC_CUSTOMER_MIGRATION_COMMITTED','ADC_CUSTOMER_MIGRATION_ROLLEDBACK')}
            if($allowed -cnotcontains $migrationEvidence){throw 'Exact migration evidence absent'}
        }elseif($RuntimeProof){
            if((Get-FileHash -LiteralPath $Policy -Algorithm SHA256).Hash -cne $PolicySha256){throw 'Independent runtime policy digest mismatch'}
            if($RuntimeProof -eq 'reboot'){
                $proof=Invoke-Controller ('--adc-controller verify-reboot "{0}" {1}' -f $Policy,$PolicySha256)
                if($proof -cnotmatch '^ADC_POST_REBOOT_VERIFIED previous=([A-F0-9]{64}) current=([A-F0-9]{64})$'){throw 'Licensed reboot proof evidence absent'}
                if($Matches[1] -ceq $Matches[2]){throw 'Distinct OS boot identities required'}
            }else{
                $proof=Invoke-Controller ('--adc-controller verify-runtime-{0} "{1}" {2}' -f $RuntimeProof,$Policy,$PolicySha256)
                if($proof -cne ('ADC_LICENSED_RUNTIME_VERIFIED '+$RuntimeProof)){throw 'Licensed runtime proof evidence absent'}
            }
        }else{
            [Console]::Error.WriteLine('ADC_WINDOWS_FINALIZE_STAGE activate-controller')
            Invoke-LicensedFinalization
        }
        [Console]::Error.WriteLine('ADC_WINDOWS_FINALIZE_STAGE verify-final-release')
        Invoke-Verified 'verify-installed-adc' $installed 'ADC_RELEASE_PACKAGES_VERIFIED'
    }elseif($binding){
        Invoke-Verified 'verify-installed-adc' $installed 'ADC_RELEASE_PACKAGES_VERIFIED'
        Invoke-LicenseBinding
        Invoke-Verified 'verify-installed-adc' $installed 'ADC_RELEASE_PACKAGES_VERIFIED'
    }elseif($authority){
        Invoke-Verified 'verify-installed-adc' $installed 'ADC_RELEASE_PACKAGES_VERIFIED'
        function Assert-DisabledRoles {
            foreach($name in $names){
                $service=Get-CimInstance Win32_Service -Filter "Name='$name'"
                if(-not $service -or $service.StartName -ne ('NT SERVICE\'+$name) -or
                    $service.State -ne 'Stopped' -or $service.StartMode -ne 'Disabled' -or $service.ProcessId -ne 0){throw 'Expected disabled stopped commissioned services'}
            }
        }
        Assert-DisabledRoles
        if($AuthorityAction -eq 'stage'){
            try{Invoke-ProtectedStage}
            catch{
                $reason=switch -Exact ($_.Exception.Message){
                    'Untrusted staging source owner' {'source-owner'}
                    'External staging source is not private' {'source-acl'}
                    'Untrusted staging destination owner' {'destination-owner'}
                    'Unprotected staging destination' {'destination-acl'}
                    'Independent release authority digest mismatch' {'input-pin'}
                    'Staged file protection readback differs' {'file-acl'}
                    'Staged file DACL absent' {'file-acl'}
                    'Existing commissioning input refused' {'input-exists'}
                    default {'operation-refused'}
                }
                [Console]::Error.WriteLine("ADC_WINDOWS_STAGE_REFUSED $reason")
                throw
            }
        }elseif($roleAction){
            $pinnedRole=Join-Path $scratch 'Invoke-RoleLicense.ps1'
            Copy-Pinned $RoleLicenseScript $pinnedRole $RoleLicenseSha256 1048576
            $command=$AuthorityAction.Substring(5)
            $params=@{Role=$AuthorityRole;Command=$command;ReleaseVerifier=$pinnedVerifier;
                VerifierSha256=$VerifierSha256;ReleaseTrust=$pinnedTrust;ReleaseTrustSha256=$ReleaseTrustSha256;SourceCommit=$SourceCommit}
            if($AuthorityPin){$params.Pin=$AuthorityPin}
            if($AuthorityScope){$params.Scope=$AuthorityScope}
            $observed=@(& $pinnedRole @params)
            if($observed -cnotcontains ('ADC_WINDOWS_ROLE_JOB_COMPLETE '+$AuthorityRole+' '+$command)){throw 'Role licensing evidence absent'}
        }else{
            $command=if($AuthorityAction -eq 'bootstrap-import'){'--adc-import-bootstrap '+$AuthorityPin}
                else{'--adc-controller '+$AuthorityAction+$(if($AuthorityPin){' '+$AuthorityPin}else{''})}
            $observed=Invoke-Controller $command
            $expected=switch($AuthorityAction){
                'prepare' {'ADC_CONTROLLER_AUTHORITY_STAGING_READY'}
                'license-init' {'ADC_CONTROLLER_LICENSE_IDENTITY_READY'}
                'license-request' {'ADC_CONTROLLER_LICENSE_REQUEST_READY'}
                'license-import' {'ADC_CONTROLLER_LICENSE_ACTIVE'}
                'quorum-import' {'ADC_CONTROLLER_QUORUM_IMPORTED'}
                'verify' {'ADC_CONTROLLER_AUTHORITY_VERIFIED'}
                default {$null}
            }
            if($expected -and $observed -cne $expected){throw 'Controller authority evidence absent'}
            if($AuthorityAction -eq 'license-scope'){
                if($observed -cnotmatch '^ADC_CONTROLLER_LICENSE_SCOPE [A-F0-9]{64}$'){throw 'Controller scope evidence absent'}
                $publicScope=$observed
            }
        }
        Invoke-Verified 'verify-installed-adc' $installed 'ADC_RELEASE_PACKAGES_VERIFIED'
        Assert-DisabledRoles
    }else{
        $pinnedProvision=Join-Path $scratch 'Provision-Identities.ps1'
        Copy-Pinned $ProvisionScript $pinnedProvision $ProvisionSha256 1048576
        $commissionStage='publish'
        Invoke-Verified 'install-windows-adc' $Payload 'ADC_WINDOWS_RELEASE_INSTALLED'
        $commissionStage='verify-publication'
        Invoke-Verified 'verify-installed-adc' $installed 'ADC_RELEASE_PACKAGES_VERIFIED'
        $commissionStage='provision'
        & $pinnedProvision
        $commissionStage='verify-commissioning'
        Invoke-Verified 'verify-installed-adc' $installed 'ADC_RELEASE_PACKAGES_VERIFIED'
        foreach($name in $names){
            $service=Get-CimInstance Win32_Service -Filter "Name='$name'"
            if(-not $service -or $service.StartName -ne ('NT SERVICE\'+$name) -or
               $service.State -ne 'Stopped' -or $service.StartMode -ne 'Disabled' -or $service.ProcessId -ne 0){throw 'Commissioned service is not disabled/stopped under its dedicated identity'}
        }
    }
}catch{
    if($commissioning){
        $reason=switch -Exact ($_.Exception.Message){
            'ADC DACL readback differs' {'acl-readback'}
            'ADC DACL not protected' {'acl-protection'}
            'Unexpected registered account or startup state' {'service-identity'}
            'Independent package verification failed' {'package-verifier'}
            default {'operation-refused'}
        }
        [Console]::Error.WriteLine("ADC_WINDOWS_COMMISSION_REFUSED $commissionStage $reason")
        if($commissionStage -eq 'provision'){
            # Expose only the embedded script's line number, never raw child errors.
            $location=[regex]::Match($_.ScriptStackTrace,'(?im)Provision-Identities\.ps1: line ([0-9]{1,4})\s*$')
            if($location.Success){[Console]::Error.WriteLine('ADC_WINDOWS_PROVISION_LINE '+$location.Groups[1].Value)}
        }
    }
    throw
}finally{
    try{
        if($scratch){
            $deadline=[DateTime]::UtcNow.AddSeconds(30)
            while(Test-Path -LiteralPath $scratch){
                Assert-NoLinks $scratch
                try{Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction Stop}
                catch{
                    $cause=$_.Exception
                    while($cause.InnerException){$cause=$cause.InnerException}
                    if($cause -isnot [IO.IOException] -or [DateTime]::UtcNow -ge $deadline){throw}
                    Start-Sleep -Milliseconds 250
                }
                if([DateTime]::UtcNow -ge $deadline -and (Test-Path -LiteralPath $scratch)){throw 'Verifier workspace cleanup unconfirmed'}
            }
        }
    }finally{if($locked){$mutex.ReleaseMutex()};$mutex.Dispose()}
}
if($finalizing){
    if($MigrationAction){Write-Output ('ADC_WINDOWS_SIGNED_MIGRATION '+$SourceCommit+' '+$migrationEvidence)}
    elseif($RuntimeProof -eq 'reboot'){Write-Output ('ADC_WINDOWS_SIGNED_REBOOT_VERIFIED '+$SourceCommit+' '+$proof)}
    elseif($RuntimeProof){Write-Output ('ADC_WINDOWS_SIGNED_RUNTIME_VERIFIED '+$SourceCommit+' '+$RuntimeProof)}
    else{Write-Output ('ADC_WINDOWS_SIGNED_INSTALL_FINALIZED '+$SourceCommit)}
}
elseif($binding){Write-Output ('ADC_WINDOWS_LICENSE_SCOPE_BOUND '+$ExpectedScope)}
elseif($authority){
    if($AuthorityAction -eq 'license-scope'){Write-Output $publicScope}
    Write-Output ('ADC_WINDOWS_AUTHORITY_OPERATION_COMPLETE '+$AuthorityAction+$(if($AuthorityRole){' '+$AuthorityRole}else{''}))
}
else{Write-Output ('ADC_WINDOWS_SIGNED_COMMISSIONING_READY '+$SourceCommit)}
