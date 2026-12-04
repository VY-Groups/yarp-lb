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
    [Parameter(Mandatory,ParameterSetName='Finalize')][switch]$Finalize,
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
$ReleaseVerifier=Resolve-Local $ReleaseVerifier $false
$ReleaseTrust=Resolve-Local $ReleaseTrust $false
$inputs=@($ReleaseVerifier,$ReleaseTrust)
if($finalizing){
    if(-not $Finalize){throw 'Explicit finalization required'}
    $Policy=Resolve-Local $Policy $false
    $inputs+=@($Policy)
}else{
    $Payload=Resolve-Local $Payload $true
    $ProvisionScript=Resolve-Local $ProvisionScript $false
    $inputs+=@($ProvisionScript)
}
foreach($path in $inputs){
    if(((-not $finalizing) -and $path.StartsWith($Payload+'\',[StringComparison]::OrdinalIgnoreCase)) -or
       $path.StartsWith($installed+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Release authority must be outside engine payloads'}
}
function Invoke-LicensedFinalization {
    $controller=Join-Path $state 'controller'
    Assert-NoLinks $controller
    $controllerAcl=Get-Acl -LiteralPath $controller
    if(-not $controllerAcl.AreAccessRulesProtected -or $controllerAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted){throw 'Unprotected controller authority'}
    foreach($rule in $controllerAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
        if($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $trusted){throw 'Unexpected controller principal'}
    }
    if((Get-FileHash -LiteralPath $Policy -Algorithm SHA256).Hash -cne $PolicySha256){throw 'Independent activation policy digest mismatch'}
    $info=[Diagnostics.ProcessStartInfo]::new()
    $info.FileName=Join-Path $installed 'gateway\GatewayCoreYarp.exe'
    $info.Arguments='--adc-controller complete-initial-install "{0}" {1}' -f $Policy,$PolicySha256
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
        if(-not $process.WaitForExit(240000)){
            $process.Kill();$process.WaitForExit()
            throw 'Licensed finalization interrupted: reviewed controller recovery required'
        }
        $process.WaitForExit()
        $null=$stdout.GetAwaiter().GetResult()
        $null=$stderr.GetAwaiter().GetResult()
        if($process.ExitCode -ne 0){throw 'Licensed finalization refused or incomplete'}
    }finally{$process.Dispose()}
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
    if(-not $finalizing){Assert-Fresh}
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
        Invoke-Verified 'verify-installed-adc' $installed 'ADC_RELEASE_PACKAGES_VERIFIED'
        Invoke-LicensedFinalization
        Invoke-Verified 'verify-installed-adc' $installed 'ADC_RELEASE_PACKAGES_VERIFIED'
    }else{
        $pinnedProvision=Join-Path $scratch 'Provision-Identities.ps1'
        Copy-Pinned $ProvisionScript $pinnedProvision $ProvisionSha256 1048576
        Invoke-Verified 'install-windows-adc' $Payload 'ADC_WINDOWS_RELEASE_INSTALLED'
        Invoke-Verified 'verify-installed-adc' $installed 'ADC_RELEASE_PACKAGES_VERIFIED'
        & $pinnedProvision
        Invoke-Verified 'verify-installed-adc' $installed 'ADC_RELEASE_PACKAGES_VERIFIED'
        foreach($name in $names){
            $service=Get-CimInstance Win32_Service -Filter "Name='$name'"
            if(-not $service -or $service.StartName -ne ('NT SERVICE\'+$name) -or
               $service.State -ne 'Stopped' -or $service.StartMode -ne 'Disabled' -or $service.ProcessId -ne 0){throw 'Commissioned service is not disabled/stopped under its dedicated identity'}
        }
    }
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
if($finalizing){Write-Output ('ADC_WINDOWS_SIGNED_INSTALL_FINALIZED '+$SourceCommit)}
else{Write-Output ('ADC_WINDOWS_SIGNED_COMMISSIONING_READY '+$SourceCommit)}
