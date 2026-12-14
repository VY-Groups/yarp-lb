#Requires -Version 5.1
#Requires -RunAsAdministrator
$ErrorActionPreference='Stop'
# The dedicated path is restricted to an explicitly approved manual test VM.
# No existing installation or service is accepted (checked below).
$dedicated=$env:RUNNER_ENVIRONMENT -ceq 'self-hosted' -and $env:GITHUB_EVENT_NAME -ceq 'workflow_dispatch' -and $env:GC_ADC_DEDICATED_VM_APPROVED -ceq 'true'
if($env:GITHUB_ACTIONS -ne 'true' -or ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -and -not $dedicated)){throw 'Disposable acceptance runner only'}
if($dedicated){
    $marker=Join-Path $env:ProgramData 'GatewayCoreAcceptance\disposable-runner.txt'
    if(-not (Test-Path -LiteralPath $marker -PathType Leaf) -or (Get-Content -LiteralPath $marker -Raw).Trim() -cne ('GatewayCore disposable acceptance VM '+$env:COMPUTERNAME)){throw 'Dedicated VM marker missing or mismatched'}
}
$install=Join-Path $env:ProgramFiles 'GatewayCore\ADC'
$root=Join-Path $env:ProgramData 'GatewayCoreADC'
$names=@('GatewayCoreYarp','GatewayCoreL4')
$targetSource=$env:GITHUB_SHA
$twoVersion=$env:GC_ADC_WINDOWS_TWO_VERSION -eq 'true'
$baselineOnly=$env:GC_ADC_WINDOWS_BASELINE_ONLY -eq 'true'
if($baselineOnly -and (-not $twoVersion -or $env:GITHUB_EVENT_NAME -ne 'workflow_dispatch')){throw 'Baseline diagnosis requires manual two-version dispatch'}
$previousSource='8e9f69c6cc3cde29053d33f75a6baf34d4778b3c'
$pairedUpgrade=$twoVersion -and $env:GC_ADC_PERSISTENCE_ROTATION -ceq 'true'
if($pairedUpgrade){
    if($dedicated -or $baselineOnly -or $env:GITHUB_EVENT_NAME -cne 'workflow_dispatch' -or
        $env:GC_ADC_PAIRED_REFUSAL -ceq 'true' -or $env:GC_ADC_PAIRED_UPGRADE_PREVIOUS_SOURCE -cnotmatch '^[0-9a-f]{40}
$previousWorktree=Join-Path $env:RUNNER_TEMP 'adc-previous-windows-source'
$fixture=Join-Path $env:RUNNER_TEMP ('adc-role-'+[Guid]::NewGuid().ToString('N'))
if((Test-Path $install) -or (Test-Path $root)){throw 'Existing fixture root'}
foreach($name in $names){if(Get-Service $name -ErrorAction SilentlyContinue){throw 'Existing service'}}
function Invoke-Dotnet([string[]]$Arguments){
    & dotnet @Arguments
    if($LASTEXITCODE -ne 0){throw 'dotnet fixture failed'}
}
function Must($ok,$message){if(-not $ok){throw $message}}
function RoleJob($role,$command,$pin,$scope,$ok){
    $parameters=@{Role=$role;Command=$command;ReleaseVerifier=$verifier;VerifierSha256=$verifierPin;ReleaseTrust=$trust;ReleaseTrustSha256=$trustPin;SourceCommit=$env:GITHUB_SHA}
    if($pin){$parameters.Pin=$pin}
    if($scope){$parameters.Scope=$scope}
    $passed=$false
    try{& .\ops\adc\Invoke-RoleLicense.ps1 @parameters;$passed=$true}catch{
        # Negative entitlement tests must reject for the role result, not
        # ACL, SCM, receipt cleanup, or any other infrastructure failure.
        if($ok -or $_.Exception.Message -ne 'Role licensing job did not confirm success'){throw}
    }
    Must ($passed -eq $ok) "Unexpected $role $command outcome"
    Must (@(Get-ChildItem -LiteralPath (Join-Path $root 'controller') -Directory -Filter 'verifier-*' -Force).Count -eq 0) 'Verifier workspace left after licensing operation'
    $name=if($role -eq 'gateway'){'GatewayCoreYarp'}else{'GatewayCoreL4'}
    $s=Get-CimInstance Win32_Service -Filter "Name='$name'"
    Must ($s.State -eq 'Stopped' -and $s.StartMode -eq 'Disabled' -and $s.ProcessId -eq 0) 'Service not restored disabled/stopped'
    Must (-not (Test-Path (Join-Path $root "$role\config\license-job.json"))) 'Job not removed after confirmed stop'
    Must (-not (Test-Path (Join-Path $root "$role\config\appsettings.json"))) 'Traffic configuration unexpectedly created'
    Must (-not (Test-Path (Join-Path $root "$role\config\l4.json"))) 'L4 configuration unexpectedly created'
}
try{
    $acl=[Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    foreach($sid in @('S-1-5-18','S-1-5-32-544')){
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
    }
    [IO.Directory]::CreateDirectory($fixture,$acl)|Out-Null
    # Detached controller and authority roots are checked individually by
    # AdcHostApproval.PrivateDirectory, not just by their private ancestor.
    function Assert-PrivateFixtureDirectory([string]$path){
        $actual=Get-Acl -LiteralPath $path
        Must $actual.AreAccessRulesProtected 'Detached fixture root DACL is not protected'
        Must ($actual.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-32-544') 'Detached fixture root owner differs'
        $rules=@($actual.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
        Must ($rules.Count -eq 2) 'Detached fixture root has unexpected ACL entries'
        foreach($rule in $rules){
            Must ($rule.IdentityReference.Value -in @('S-1-5-18','S-1-5-32-544') -and
                $rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and
                -not $rule.IsInherited -and
                $rule.FileSystemRights -eq [Security.AccessControl.FileSystemRights]::FullControl) 'Detached fixture root ACL differs'
        }
        Must (@($rules | ForEach-Object {$_.IdentityReference.Value} | Sort-Object -Unique).Count -eq 2) 'Detached fixture root principals differ'
    }
    function New-PrivateFixtureDirectory([string]$path){
        Must (-not (Test-Path -LiteralPath $path)) 'Detached fixture root already exists'
        [IO.Directory]::CreateDirectory($path,$acl)|Out-Null
        Assert-PrivateFixtureDirectory $path
    }
    $payload=Join-Path $fixture 'signed-payload'
    $issuer=Join-Path $fixture 'issuer'
    $keys=Join-Path $fixture 'entitlement'
    $release=Join-Path $fixture 'release'
    New-PrivateFixtureDirectory $release
    Invoke-Dotnet @('build','tests/OfflineLicensing/OfflineLicensing.csproj','-c','Release','-o',$issuer)
    $dll=Join-Path $issuer 'OfflineLicensing.dll'
    Invoke-Dotnet @($dll,'--ci-engine-key',$keys)
    Invoke-Dotnet @($dll,'--ci-release-key',$release)
    $verifierDir=Join-Path $fixture 'independent-verifier'
    New-PrivateFixtureDirectory $verifierDir
    Invoke-Dotnet @('publish','tools/GatewayCore.ReleasePackageVerifier/GatewayCore.ReleasePackageVerifier.csproj','-c','Release','-r','win-x64','--self-contained','true','-p:PublishSingleFile=true','-p:IncludeNativeLibrariesForSelfExtract=true','-o',$verifierDir)
    $verifier=Join-Path $verifierDir 'GatewayCore.ReleasePackageVerifier.exe'
    $verifierPin=(Get-FileHash -LiteralPath $verifier -Algorithm SHA256).Hash
    $trust=Join-Path $release 'release-trust.json'
    $trustPin=(Get-FileHash -LiteralPath $trust -Algorithm SHA256).Hash
    if($twoVersion){
        Must ($targetSource -cne $previousSource) 'Distinct source revisions required'
        & git fetch --no-tags --depth=1 origin $previousSource
        Must ($LASTEXITCODE -eq 0) 'Previous source fetch failed'
        & git worktree add --detach $previousWorktree $previousSource
        Must ($LASTEXITCODE -eq 0) 'Previous source checkout failed'
        Must ((& git -C $previousWorktree rev-parse HEAD) -ceq $previousSource) 'Previous source pin differs'
        $env:GITHUB_SHA=$previousSource
    }
    foreach($role in @('gateway','l4')){
        $project=if($role -eq 'gateway'){'control-center/GatewayCoreYarp.csproj'}else{'engines/L4/L4Proxy.csproj'}
        $package=Join-Path $payload $role
        if($twoVersion){$project=Join-Path $previousWorktree $project}
        Invoke-Dotnet @('publish',$project,'-c','Release','-o',$package,
            '-p:GatewayCoreCommercial=true',"-p:GatewayCoreTrustFile=$keys\trust.json",
            '-p:GatewayCoreReleasePackage=true',"-p:GatewayCoreReleaseTrustFile=$release\release-trust.json",
            "-p:GatewayCoreReleaseSourceCommit=$env:GITHUB_SHA")
        Invoke-Dotnet @($dll,'--ci-release-manifest',$release,$package,$env:GITHUB_SHA)
    }
    if($twoVersion){
        $targetRoot=Join-Path $fixture 'upgrade-target'
        New-PrivateFixtureDirectory $targetRoot
        $targetPayload=Join-Path $targetRoot 'payload'
        New-PrivateFixtureDirectory $targetPayload
        foreach($role in @('gateway','l4')){
            $project=if($role -eq 'gateway'){'control-center/GatewayCoreYarp.csproj'}else{'engines/L4/L4Proxy.csproj'}
            $package=Join-Path $targetPayload $role
            Invoke-Dotnet @('publish',$project,'-c','Release','-o',$package,
                '-p:GatewayCoreCommercial=true',"-p:GatewayCoreTrustFile=$keys\trust.json",
                '-p:GatewayCoreReleasePackage=true',"-p:GatewayCoreReleaseTrustFile=$release\release-trust.json",
                "-p:GatewayCoreReleaseSourceCommit=$targetSource")
            Invoke-Dotnet @($dll,'--ci-release-manifest',$release,$package,$targetSource)
        }
        Assert-PrivateFixtureDirectory $targetPayload
        Assert-PrivateFixtureDirectory $release
        Assert-PrivateFixtureDirectory $verifierDir
        Write-Output 'ADC_WINDOWS_DETACHED_PRIVATE_ROOTS_PASS'
        $targetSourceFile=Join-Path $targetRoot 'source.commit'
        [IO.File]::WriteAllText($targetSourceFile,$targetSource,[Text.UTF8Encoding]::new($false))
        [IO.File]::WriteAllText((Join-Path $targetRoot 'verifier.sha256'),$verifierPin)
        [IO.File]::WriteAllText((Join-Path $targetRoot 'release.sha256'),$trustPin)
        $env:GC_ADC_UPGRADE_TARGET_ROOT=$targetRoot
    }
    # Fixture trust pins are derived from the independently built verifier
    # and disposable issuer, not the candidate executable.
    function PublishPackage($digest,$expected){
        if((Get-FileHash -LiteralPath $verifier -Algorithm SHA256).Hash -cne $verifierPin){throw 'Verifier pin changed'}
        & $verifier install-windows-adc $payload $env:GITHUB_SHA $trust $digest
        Must ($LASTEXITCODE -eq $expected) 'Unexpected signed publication status'
    }
    function MustUncommissioned {
        Must (-not (Test-Path -LiteralPath $install)) 'Refused package published binaries'
        Must (-not (Test-Path -LiteralPath $root)) 'Refused package created state'
        foreach($name in $names){
            Must (-not (Get-Service -Name $name -ErrorAction SilentlyContinue)) 'Refused package registered a service'
        }
    }
    PublishPackage ('0'*64) 78
    MustUncommissioned
    $manifest=Join-Path $payload 'l4\gatewaycore.integrity'
    $saved=[IO.File]::ReadAllBytes($manifest)
    try{
        [IO.File]::WriteAllText($manifest,'invalid manifest')
        PublishPackage $trustPin 78
        MustUncommissioned
    }finally{[IO.File]::WriteAllBytes($manifest,$saved)}
    $provision=(Resolve-Path -LiteralPath '.\ops\adc\Provision-Identities.ps1').Path
    $provisionPin=(Get-FileHash -LiteralPath $provision -Algorithm SHA256).Hash
    function Commission($vPin,$tPin,$pPin,$expected){
        $parameters=@{Payload=$payload;SourceCommit=$env:GITHUB_SHA;ReleaseVerifier=$verifier;VerifierSha256=$vPin;ReleaseTrust=$trust;ReleaseTrustSha256=$tPin;ProvisionScript=$provision;ProvisionSha256=$pPin}
        $passed=$false
        try{
            $output=@(& .\ops\adc\Install-CommercialWindows.ps1 @parameters)
            Must ($output -ccontains ('ADC_WINDOWS_SIGNED_COMMISSIONING_READY '+$env:GITHUB_SHA)) 'Missing commissioning evidence'
            $passed=$true
        }catch{
            if(-not $expected -or $_.Exception.Message -ne $expected){throw}
        }
        Must ($passed -eq (-not $expected)) 'Unexpected installer outcome'
    }
    Write-Output 'ADC_WINDOWS_PROGRESS external-commission-negative-start'
    Commission ('0'*64) $trustPin $provisionPin 'Independent release authority digest mismatch'
    Write-Output 'ADC_WINDOWS_PROGRESS external-commission-negative-complete'
    MustUncommissioned
    Commission $verifierPin ('0'*64) $provisionPin 'Independent release authority digest mismatch'
    MustUncommissioned
    Commission $verifierPin $trustPin ('0'*64) 'Independent release authority digest mismatch'
    MustUncommissioned
    # Independently pin a disposable copy that fails only AFTER the actual
    # identity/storage provisioner has completed on the signed release.
    $originalProvision=$provision
    $provision=Join-Path $fixture 'provision-failure.ps1'
    try{
        $originalText=[IO.File]::ReadAllText($originalProvision)
        $anchor='[AdcVirtualServiceAccount]::Assign($entry.Name)'
        Must ($originalText.IndexOf($anchor,[StringComparison]::Ordinal) -ge 0 -and
            $originalText.IndexOf($anchor,[StringComparison]::Ordinal) -eq $originalText.LastIndexOf($anchor,[StringComparison]::Ordinal)) 'Provisioning fault anchor changed'
        $partial=$originalText.Replace($anchor,($anchor+[Environment]::NewLine+"        throw 'ADC disposable partial service failure'"))
        [IO.File]::WriteAllText($provision,$partial,[Text.UTF8Encoding]::new($false))
        Commission $verifierPin $trustPin (Get-FileHash -LiteralPath $provision -Algorithm SHA256).Hash 'ADC disposable partial service failure'
        MustUncommissioned
        Must (-not (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'GatewayCoreADC-fresh-transaction'))) 'Partial recovery intent not cleared'
        Write-Output 'ADC_WINDOWS_PARTIAL_SERVICE_ROLLBACK_PASS'
        [IO.File]::WriteAllText($provision,($originalText+[Environment]::NewLine+"throw 'ADC disposable provisioning failure'"+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))
        $faultPin=(Get-FileHash -LiteralPath $provision -Algorithm SHA256).Hash
        Commission $verifierPin $trustPin $faultPin 'ADC disposable provisioning failure'
        MustUncommissioned
        Must (-not (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'GatewayCoreADC-fresh-transaction'))) 'Fresh recovery intent not cleared'
    }finally{
        Remove-Item -LiteralPath $provision -Force
        $provision=$originalProvision
    }
    New-Item -ItemType Directory -Path $root|Out-Null
    $existingSentinel=Join-Path $root 'preexisting-fixture'
    [IO.File]::WriteAllText($existingSentinel,'preserve-existing')
    try{
        Commission $verifierPin $trustPin $provisionPin 'Existing installation or state: reviewed migration required'
        Must ([IO.File]::ReadAllText($existingSentinel) -ceq 'preserve-existing') 'Existing state changed during refusal'
        Must (-not (Test-Path -LiteralPath $install)) 'Existing state refusal published package'
    }finally{
        Remove-Item -LiteralPath $existingSentinel -Force
        [IO.Directory]::Delete($root,$false)
    }
    MustUncommissioned
    Write-Output 'ADC_WINDOWS_FRESH_PROVISION_FAILURE_ROLLBACK_PASS'
    try{
        [IO.File]::WriteAllText($manifest,'invalid manifest')
        Commission $verifierPin $trustPin $provisionPin 'Independent package verification failed'
        MustUncommissioned
    }finally{[IO.File]::WriteAllBytes($manifest,$saved)}
    # Build and sign the actual executable with independently supplied
    # authority. This certificate is disposable CI-only, not customer trust.
    $setupDir=Join-Path $fixture 'setup'
    $sourceFile=Join-Path $fixture 'source.commit'
    [IO.File]::WriteAllText($sourceFile,$env:GITHUB_SHA,[Text.UTF8Encoding]::new($false))
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    function New-SetupPayloadArchive([string]$Directory,[string]$Archive){
        # Windows PowerShell can emit backslashes through ZipFile.CreateFromDirectory.
        # Setup requires canonical ZIP paths, so name every entry explicitly.
        $zip=[IO.Compression.ZipFile]::Open($Archive,[IO.Compression.ZipArchiveMode]::Create)
        try{
            foreach($file in Get-ChildItem -LiteralPath $Directory -File -Recurse -Force){
                $relative=$file.FullName.Substring($Directory.Length+1).Replace('\','/')
                [IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                    $zip,$file.FullName,$relative,[IO.Compression.CompressionLevel]::Optimal)|Out-Null
            }
        }finally{$zip.Dispose()}
    }
    $archive=Join-Path $fixture 'signed-payload.zip'
    New-SetupPayloadArchive $payload $archive
    Write-Output 'ADC_WINDOWS_PROGRESS setup-publish-start'
    Invoke-Dotnet @('publish','tools/GatewayCore.CommercialSetup/GatewayCore.CommercialSetup.csproj','-c','Release','-r','win-x64','--self-contained','true','-p:PublishSingleFile=true','-p:IncludeNativeLibrariesForSelfExtract=true',"-p:IndependentVerifier=$verifier","-p:IndependentTrust=$trust","-p:ReleaseSourceFile=$sourceFile","-p:SignedPayloadArchive=$archive",'-o',$setupDir)
    Write-Output 'ADC_WINDOWS_PROGRESS setup-publish-complete'
    $setup=Join-Path $setupDir 'GatewayCore-Commercial-Setup.exe'
    $unsignedSetupPin=(Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash
    Write-Output 'ADC_WINDOWS_PROGRESS certificate-create-start'
    $signer=New-SelfSignedCertificate -Type CodeSigningCert -Subject ('CN=Disposable GatewayCore Setup '+[Guid]::NewGuid().ToString('N')) -CertStoreLocation 'Cert:\CurrentUser\My' -NotAfter (Get-Date).AddDays(1)
    Write-Output 'ADC_WINDOWS_PROGRESS certificate-create-complete'
    $signerFile=Join-Path $fixture 'setup-signer.cer'
    $signerRootPath=Join-Path 'Cert:\LocalMachine\Root' $signer.Thumbprint
    try{
        Export-Certificate -Cert $signer -FilePath $signerFile | Out-Null
        # Use the same machine-store import as the native Windows fixture.
        # The CurrentUser Root store can block on interactive confirmation.
        Write-Output 'ADC_WINDOWS_PROGRESS machine-root-import-start'
        $certutil=Join-Path $env:WINDIR 'System32\certutil.exe'
        $importInfo=[Diagnostics.ProcessStartInfo]::new()
        $importInfo.FileName=$certutil
        $importInfo.Arguments='-f -addstore Root "{0}"' -f $signerFile
        $importInfo.UseShellExecute=$false
        $importInfo.CreateNoWindow=$true
        $importInfo.RedirectStandardOutput=$true
        $importInfo.RedirectStandardError=$true
        $import=[Diagnostics.Process]::Start($importInfo)
        try{
            $output=$import.StandardOutput.ReadToEndAsync()
            $errors=$import.StandardError.ReadToEndAsync()
            if(-not $import.WaitForExit(30000)){
                if(-not $import.HasExited){$import.Kill()}
                throw 'Disposable signer machine-store import exceeded 30 seconds'
            }
            if($import.ExitCode -ne 0){
                $details=$output.GetAwaiter().GetResult()+' '+$errors.GetAwaiter().GetResult()
                throw ('Disposable signer machine-store import failed ('+$import.ExitCode+'): '+$details.Trim())
            }
        }finally{$import.Dispose()}
        Must (Test-Path -LiteralPath $signerRootPath) 'Disposable signer missing from machine Root store'
        Write-Output 'ADC_WINDOWS_PROGRESS machine-root-import-complete'
        Write-Output 'ADC_WINDOWS_PROGRESS authenticode-sign-start'
        $sig=Set-AuthenticodeSignature -FilePath $setup -Certificate $signer -HashAlgorithm SHA256
        Write-Output 'ADC_WINDOWS_PROGRESS authenticode-sign-complete'
        Must ($sig.Status -eq 'Valid' -and $sig.SignerCertificate.Thumbprint -eq $signer.Thumbprint) 'Setup signing failed'
        $verified=Get-AuthenticodeSignature -LiteralPath $setup
        Write-Output 'ADC_WINDOWS_PROGRESS setup-signature-verified'
        Must ($verified.Status -eq 'Valid' -and $verified.SignerCertificate.Thumbprint -eq $signer.Thumbprint) 'Setup signature verification failed'
        $env:GC_ADC_SIGNED_SETUP=$setup
        $env:GC_ADC_SIGNED_SETUP_SHA256=(Get-FileHash -LiteralPath $setup).Hash
        $sha=[Security.Cryptography.SHA256]::Create()
        try{$publisherPin=([BitConverter]::ToString($sha.ComputeHash($signer.RawData))).Replace('-','')}finally{$sha.Dispose()}
        function RefuseProductionSignature($digest,$publisher,$reason){
            $refused=$false
            try{& .\ops\adc\Verify-CommercialSetup.ps1 -Setup $setup -ApprovedSha256 $digest -PublisherCertificateSha256 $publisher | Out-Null}
            catch{if($_.Exception.Message -ne $reason){throw};$refused=$true}
            Must $refused 'Production signature gate incorrectly accepted disposable Setup'
        }
        RefuseProductionSignature ('0'*64) $publisherPin 'Independent Setup digest mismatch'
        RefuseProductionSignature $env:GC_ADC_SIGNED_SETUP_SHA256 ('0'*64) 'Independent publisher certificate mismatch'
        RefuseProductionSignature $env:GC_ADC_SIGNED_SETUP_SHA256 $publisherPin 'Production Setup requires trusted Authenticode timestamp'
        Write-Output 'ADC_WINDOWS_PROGRESS production-signature-refusals-complete'
        # The source-bound handoff must inspect the embedded release without
        # commissioning a host. The test-only signature MUST still fail the
        # production timestamp gate before any handoff acceptance.
        Write-Output 'ADC_WINDOWS_PROGRESS verify-release-start'
        $releaseOutput=@(& $setup verify-release)
        Write-Output 'ADC_WINDOWS_PROGRESS verify-release-complete'
        Must ($LASTEXITCODE -eq 0 -and $releaseOutput.Count -eq 1 -and $releaseOutput[0] -ceq ('ADC_SETUP_EMBEDDED_RELEASE_VERIFIED '+$env:GITHUB_SHA+' '+$verifierPin+' '+$trustPin)) 'Embedded source and release authority verification failed'
        MustUncommissioned
        $receipt=Join-Path $fixture 'disposable-signing-receipt.json'
        $receiptRow=[ordered]@{schema=1;unsignedSha256=$unsignedSetupPin;signedSha256=$env:GC_ADC_SIGNED_SETUP_SHA256;publisherCertificateSha256=$publisherPin}
        [IO.File]::WriteAllText($receipt,($receiptRow|ConvertTo-Json -Compress),[Text.UTF8Encoding]::new($false))
        $receiptPin=(Get-FileHash -LiteralPath $receipt -Algorithm SHA256).Hash
        $handoff=@{Setup=$setup;SigningReceipt=$receipt;ApprovedReceiptSha256=$receiptPin;ApprovedSource=$env:GITHUB_SHA;ApprovedUnsignedSha256=$unsignedSetupPin;ApprovedSignedSha256=$env:GC_ADC_SIGNED_SETUP_SHA256;PublisherCertificateSha256=$publisherPin;ApprovedVerifierSha256=$verifierPin;ApprovedTrustSha256=$trustPin}
        function RefuseHandoff($override,$reason){
            $inputPins=$handoff.Clone()
            foreach($name in $override.Keys){$inputPins[$name]=$override[$name]}
            $refused=$false
            try{& .\ops\adc\Verify-CommercialReleaseHandoff.ps1 @inputPins | Out-Null}
            catch{if($_.Exception.Message -ne $reason){throw};$refused=$true}
            Must $refused 'Production release handoff incorrectly accepted'
            MustUncommissioned
        }
        RefuseHandoff @{ApprovedReceiptSha256=('0'*64)} 'Independent signing receipt digest mismatch'
        RefuseHandoff @{ApprovedUnsignedSha256=('0'*64)} 'Signing receipt does not match independent approval'
        RefuseHandoff @{} 'Production Setup requires trusted Authenticode timestamp'
        Write-Output 'ADC_WINDOWS_PROGRESS handoff-refusals-complete'
        Write-Output 'ADC_SOURCE_BOUND_RELEASE_HANDOFF_REFUSALS_PASS'
        Write-Output 'ADC_PRODUCTION_SETUP_SIGNATURE_REFUSALS_PASS'
        if($twoVersion){
            $targetArchive=Join-Path $targetRoot 'signed-payload.zip'
            New-SetupPayloadArchive $targetPayload $targetArchive
            $targetSetupDir=Join-Path $targetRoot 'setup'
            Invoke-Dotnet @('publish','tools/GatewayCore.CommercialSetup/GatewayCore.CommercialSetup.csproj','-c','Release','-r','win-x64','--self-contained','true','-p:PublishSingleFile=true','-p:IncludeNativeLibrariesForSelfExtract=true',"-p:IndependentVerifier=$verifier","-p:IndependentTrust=$trust","-p:ReleaseSourceFile=$targetSourceFile","-p:SignedPayloadArchive=$targetArchive",'-o',$targetSetupDir)
            $targetSetup=Join-Path $targetSetupDir 'GatewayCore-Commercial-Setup.exe'
            $signed=Set-AuthenticodeSignature -FilePath $targetSetup -Certificate $signer -HashAlgorithm SHA256
            Must ($signed.Status -eq 'Valid' -and $signed.SignerCertificate.Thumbprint -eq $signer.Thumbprint) 'Disposable target Setup signing failed'
            $verifiedTarget=Get-AuthenticodeSignature -LiteralPath $targetSetup
            Must ($verifiedTarget.Status -eq 'Valid' -and $verifiedTarget.SignerCertificate.Thumbprint -eq $signer.Thumbprint) 'Target Setup signature verification failed'
            $env:GC_ADC_UPGRADE_SETUP=$targetSetup
            $env:GC_ADC_UPGRADE_SETUP_SHA256=(Get-FileHash -LiteralPath $targetSetup).Hash
        }
        # Move the original extraction aside: a single-file offline setup
        # must install using only its signed embedded payload inventory.
        $hidden=$payload+'-unavailable'
        Move-Item -LiteralPath $payload -Destination $hidden
        try{
            Write-Output 'ADC_WINDOWS_PROGRESS embedded-setup-commission-start'
            $output=@(& $setup commission)
            Write-Output 'ADC_WINDOWS_PROGRESS embedded-setup-commission-complete'
            Must ($LASTEXITCODE -eq 0 -and $output -ccontains ('ADC_WINDOWS_SIGNED_COMMISSIONING_READY '+$env:GITHUB_SHA)) 'Embedded signed Setup EXE commissioning failed'
        }finally{Move-Item -LiteralPath $hidden -Destination $payload}
        Write-Output 'ADC_AUTHENTICODE_SINGLE_FILE_SETUP_COMMISSION_PASS'
    }finally{
        try{
            if(Test-Path -LiteralPath $signerRootPath){
                Remove-Item -LiteralPath $signerRootPath -Confirm:$false -ErrorAction Stop
            }
        }finally{
            Remove-Item -LiteralPath ('Cert:\CurrentUser\My\'+$signer.Thumbprint) -DeleteKey -ErrorAction Stop
        }
    }
    & $verifier verify-installed-adc $install $env:GITHUB_SHA $trust $trustPin
    Must ($LASTEXITCODE -eq 0) 'Independent installed payload verification refused'
    $installedManifest=Join-Path $install 'l4\gatewaycore.integrity'
    $installedPin=(Get-FileHash -LiteralPath $installedManifest -Algorithm SHA256).Hash
    Commission $verifierPin $trustPin $provisionPin 'Existing installation or state: reviewed migration required'
    Must ((Get-FileHash -LiteralPath $installedManifest -Algorithm SHA256).Hash -eq $installedPin) 'Repeated commissioning mutated installed payload'
    foreach($name in $names){
        $service=Get-CimInstance Win32_Service -Filter "Name='$name'"
        Must ($service.StartName -eq ('NT SERVICE\'+$name) -and $service.State -eq 'Stopped' -and $service.StartMode -eq 'Disabled' -and $service.ProcessId -eq 0) 'Commissioning activated a service'
    }
    Write-Output 'ADC_WINDOWS_FRESH_PROVISION_FAILURE_RETRY_PASS'
    Write-Output 'ADC_WINDOWS_SIGNED_FRESH_PUBLICATION_PASS'
    Write-Output 'ADC_WINDOWS_SIGNED_COMMISSIONING_PASS'
    # Exercise the new signed Setup entry on the current source only. The
    # previous-release baseline is immutable and has no persistence importer.
    if(-not $twoVersion){
        $persistenceStage=Join-Path $root 'controller\persistence-import'
        New-PrivateFixtureDirectory $persistenceStage
        try{
            foreach($role in @('gateway','l4')){
                $source=Join-Path $persistenceStage ($role+'.json')
                $config=Join-Path $root ($role+'\config')
                $settings=Join-Path $config 'persistence.json'
                $pinFile=Join-Path $config 'persistence.sha256'
                [IO.File]::WriteAllText($source,('{"fixtureRole":"'+$role+'"}'),[Text.UTF8Encoding]::new($false))
                $pin=(Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
                $null=& $setup authority persistence-import $role ('0'*64)
                Must ($LASTEXITCODE -eq 78 -and -not (Test-Path $settings) -and -not (Test-Path $pinFile)) 'Wrong persistence pin mutated role files'
                $out=@(& $setup authority persistence-import $role $pin)
                Must ($LASTEXITCODE -eq 0 -and $out -ccontains ('ADC_WINDOWS_AUTHORITY_OPERATION_COMPLETE persistence-import '+$role)) 'Signed Setup persistence import refused'
                Must ((Get-FileHash -LiteralPath $settings -Algorithm SHA256).Hash -ceq $pin -and [IO.File]::ReadAllText($pinFile) -ceq $pin) 'Imported authority bytes differ'
                $null=& $setup authority persistence-import $role $pin
                Must ($LASTEXITCODE -eq 78 -and (Get-FileHash -LiteralPath $settings -Algorithm SHA256).Hash -ceq $pin) 'Duplicate persistence import changed role file'
                foreach($name in $names){
                    $service=Get-CimInstance Win32_Service -Filter "Name='$name'"
                    Must ($service.State -eq 'Stopped' -and $service.StartMode -eq 'Disabled' -and $service.ProcessId -eq 0) 'Persistence import activated a service'
                }
                # Remove only the exact disposable inputs before existing
                # activation tests, which intentionally use no authority.
                Remove-Item -LiteralPath $settings,$pinFile,$source -Force
            }
            $pairPins=@{}
            $pairOutputs=@()
            foreach($role in @('gateway','l4')){
                $source=Join-Path $persistenceStage ($role+'.json')
                [IO.File]::WriteAllText($source,('{"fixtureRole":"'+$role+'"}'),[Text.UTF8Encoding]::new($false))
                $pairPins[$role+'.json']=(Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
                $directory=Join-Path $root ($role+'\config')
                $pairOutputs+=@((Join-Path $directory 'persistence.json'),(Join-Path $directory 'persistence.sha256'))
            }
            $pairManifest=Join-Path $persistenceStage 'pair.json'
            $badPins=@{'gateway.json'=$pairPins['gateway.json'];'l4.json'=('0'*64)}
            [IO.File]::WriteAllText($pairManifest,($badPins|ConvertTo-Json -Compress),[Text.UTF8Encoding]::new($false))
            $badPin=(Get-FileHash -LiteralPath $pairManifest -Algorithm SHA256).Hash
            $null=& $setup authority persistence-import pair $badPin
            Must ($LASTEXITCODE -eq 78 -and @($pairOutputs|Where-Object {Test-Path -LiteralPath $_}).Count -eq 0) 'Invalid second role published authority'
            [IO.File]::WriteAllText($pairManifest,($pairPins|ConvertTo-Json -Compress),[Text.UTF8Encoding]::new($false))
            $pairPin=(Get-FileHash -LiteralPath $pairManifest -Algorithm SHA256).Hash
            $pairReceipt=Join-Path $root 'controller\persistence-pair-install.json'
            $pairGate=Join-Path $root 'controller\persistence-pair-install.lock'
            if($env:RUNNER_ENVIRONMENT -ceq 'github-hosted'){
                # Pause the actual importer in a disposable test-only process;
                # recover via the independently verified signed shipping Setup.
                Invoke-Dotnet @('build','control-center/tests/FleetConfigSignatureTests/FleetConfigSignatureTests.csproj','-c','Release')
                $testDll=(Resolve-Path -LiteralPath 'control-center/tests/FleetConfigSignatureTests/bin/Release/net10.0/FleetConfigSignatureTests.dll').Path
                $start=[Diagnostics.ProcessStartInfo]::new()
                $start.FileName=(Get-Command dotnet -CommandType Application).Source
                $start.Arguments='"'+$testDll+'" --disposable-interrupt-paired-import pair '+$pairPin
                $start.UseShellExecute=$false
                $start.RedirectStandardOutput=$true
                $start.RedirectStandardError=$true
                $child=[Diagnostics.Process]::Start($start)
                try{
                    $line=$child.StandardOutput.ReadLineAsync()
                    Must ($line.Wait(60000) -and $line.Result -ceq 'ADC_PAIR_PUBLICATION_INTERRUPT_READY') 'Paired importer did not reach durable interruption point'
                    $prepared=Get-Content -LiteralPath $pairReceipt -Raw | ConvertFrom-Json
                    Must ($prepared.state -ceq 'prepared' -and $prepared.manifestPin -ceq $pairPin) 'Prepared pair receipt differs'
                    Must ((Get-FileHash -LiteralPath $pairOutputs[0] -Algorithm SHA256).Hash -ceq $pairPins['gateway.json']) 'First durable role publication differs'
                    Must (@($pairOutputs[1..3]|Where-Object {Test-Path -LiteralPath $_}).Count -eq 0) 'Unexpected second publication before interruption'
                }finally{
                    if(-not $child.HasExited){$child.Kill()}
                    Must ($child.WaitForExit(15000)) 'Disposable importer failed to terminate'
                    $child.Dispose()
                }
                $null=& $setup authority persistence-import pair ('0'*64)
                Must ($LASTEXITCODE -eq 78 -and (Get-FileHash -LiteralPath $pairOutputs[0] -Algorithm SHA256).Hash -ceq $pairPins['gateway.json']) 'Wrong recovery pin changed prepared publication'
            }
            $out=@(& $setup authority persistence-import pair $pairPin)
            Must ($LASTEXITCODE -eq 0 -and $out -ccontains 'ADC_WINDOWS_AUTHORITY_OPERATION_COMPLETE persistence-import pair') 'Signed paired import refused'
            $ready=Get-Content -LiteralPath $pairReceipt -Raw | ConvertFrom-Json
            Must ($ready.state -ceq 'ready' -and $ready.manifestPin -ceq $pairPin -and $ready.gatewayPin -ceq $pairPins['gateway.json'] -and $ready.l4Pin -ceq $pairPins['l4.json']) 'Durable paired receipt differs'
            if($env:RUNNER_ENVIRONMENT -ceq 'github-hosted'){Write-Output 'ADC_WINDOWS_ACTUAL_IMPORT_PROCESS_KILL_SIGNED_RECOVERY_PASS'}
            $null=& $setup authority persistence-import pair $pairPin
            Must ($LASTEXITCODE -eq 78) 'Duplicate paired import accepted'
            foreach($role in @('gateway','l4')){
                $directory=Join-Path $root ($role+'\config')
                $settings=Join-Path $directory 'persistence.json'
                $pinFile=Join-Path $directory 'persistence.sha256'
                Must ((Get-FileHash -LiteralPath $settings -Algorithm SHA256).Hash -ceq $pairPins[$role+'.json'] -and [IO.File]::ReadAllText($pinFile) -ceq $pairPins[$role+'.json']) 'Paired authority bytes differ'
                Remove-Item -LiteralPath $settings,$pinFile,(Join-Path $persistenceStage ($role+'.json')) -Force
            }
            # Dispose only this isolated fixture transaction after proving
            # its exact completed receipt and removing its four publications.
            # Never remove a production transaction receipt in shipping code.
            Must (@($pairOutputs|Where-Object {Test-Path -LiteralPath $_}).Count -eq 0) 'Disposable pair outputs remain'
            Remove-Item -LiteralPath $pairManifest,$pairReceipt,$pairGate -Force
            Write-Output 'ADC_WINDOWS_SIGNED_PERSISTENCE_PAIR_IMPORT_PASS'
            Write-Output 'ADC_WINDOWS_SIGNED_PERSISTENCE_IMPORT_PASS'
        }finally{Remove-Item -LiteralPath $persistenceStage -Force}
    }
    $backupParent=Join-Path $fixture 'rollback-releases'
    [IO.Directory]::CreateDirectory($backupParent,$acl)|Out-Null
    $candidate=Join-Path $backupParent ('candidate-'+$env:GITHUB_SHA)
    & $verifier backup-installed-adc $install $env:GITHUB_SHA $trust ('0'*64) $backupParent
    Must ($LASTEXITCODE -eq 78 -and @(Get-ChildItem -LiteralPath $backupParent -Force).Count -eq 0) 'Wrong trust published backup'
    & $verifier backup-installed-adc $install $env:GITHUB_SHA $trust $trustPin $backupParent
    Must ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $candidate)) 'Installed release backup refused'
    & $verifier verify-adc $candidate $env:GITHUB_SHA $trust $trustPin
    Must ($LASTEXITCODE -eq 0) 'Backup inventory verification failed'
    $backupManifest=Join-Path $candidate 'l4\gatewaycore.integrity'
    Must ((Get-FileHash -LiteralPath $backupManifest).Hash -eq $installedPin) 'Backup manifest differs'
    & $verifier backup-installed-adc $install $env:GITHUB_SHA $trust $trustPin $backupParent
    Must ($LASTEXITCODE -eq 78 -and (Get-FileHash -LiteralPath $backupManifest).Hash -eq $installedPin) 'Existing backup changed'
    & $verifier verify-installed-adc $install $env:GITHUB_SHA $trust $trustPin
    Must ($LASTEXITCODE -eq 0) 'Backup changed installed inventory'
    Write-Output 'ADC_WINDOWS_SIGNED_INSTALLED_RELEASE_BACKUP_PASS'
    function RefusePackage($verifierDigest,$trustDigest,$expected){
        $refused=$false
        try{
            & .\ops\adc\Invoke-RoleLicense.ps1 -Role gateway -Command init -ReleaseVerifier $verifier -VerifierSha256 $verifierDigest -ReleaseTrust $trust -ReleaseTrustSha256 $trustDigest -SourceCommit $env:GITHUB_SHA
        }catch{
            if($_.Exception.Message -ne $expected){throw}
            $refused=$true
        }
        Must $refused 'Untrusted package accepted'
        foreach($name in $names){
            $service=Get-CimInstance Win32_Service -Filter "Name='$name'"
            Must ($service.State -eq 'Stopped' -and $service.StartMode -eq 'Disabled' -and $service.ProcessId -eq 0) 'Untrusted package changed service'
        }
        Must (-not (Test-Path (Join-Path $root 'gateway\config\license-job.json'))) 'Untrusted package published job'
        Must (-not (Test-Path (Join-Path $root 'gateway\state\ControlPlane\commercial-license\installation.key'))) 'Untrusted package created identity'
    }
    RefusePackage ('0'*64) $trustPin 'Independent verifier digest mismatch'
    RefusePackage $verifierPin ('0'*64) 'Independent installed package verification failed'
    $target=Join-Path $install 'l4\gatewaycore.integrity'
    $original=[IO.File]::ReadAllBytes($target)
    try{
        [IO.File]::WriteAllText($target,'invalid signature')
        RefusePackage $verifierPin $trustPin 'Independent installed package verification failed'
    }finally{[IO.File]::WriteAllBytes($target,$original)}
    Write-Output 'ADC_WINDOWS_INDEPENDENT_PACKAGE_HANDOFF_REFUSALS_PASS'
    $sha=[Security.Cryptography.SHA256]::Create()
    try{$scope=([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(('engine-ci','ci','ci' -join [char]10))))).Replace('-','')}finally{$sha.Dispose()}
    $licenses=@{}
    $keyHashes=@{}
    foreach($role in @('gateway','l4')){
        RoleJob $role 'init' $null $null $true
        RoleJob $role 'init' $null $null $false
        RoleJob $role 'request' $null $null $true
        RoleJob $role 'request' $null $null $false
        $base=Join-Path $root $(if($role -eq 'gateway'){'gateway\state\ControlPlane'}else{'l4\state'})
        $exchange=Join-Path $base 'license-exchange'
        $key=Join-Path $base 'commercial-license\installation.key'
        $keyHashes[$role]=(Get-FileHash -LiteralPath $key -Algorithm SHA256).Hash
        $envelope=Join-Path $fixture "$role.lic"
        Invoke-Dotnet @($dll,'--ci-adc-fleet-license',$keys,(Join-Path $exchange 'activation.gcr'),$envelope,'dc')
        $licenses[$role]=$envelope
        $pin=(Get-FileHash -LiteralPath $envelope -Algorithm SHA256).Hash
        $destination=Join-Path $exchange 'activation.lic'
        $null=& $setup stage "$role.lic" $envelope ('0'*64)
        Must ($LASTEXITCODE -eq 78 -and -not (Test-Path -LiteralPath $destination)) 'Wrong role staging digest published input'
        $stageOutput=@(& $setup stage "$role.lic" $envelope $pin)
        Must ($LASTEXITCODE -eq 0 -and $stageOutput -ccontains 'ADC_WINDOWS_AUTHORITY_OPERATION_COMPLETE stage') 'Signed Setup role staging failed'
        $stagedAcl=Get-Acl -LiteralPath $destination
        $serviceName=if($role -eq 'gateway'){'GatewayCoreYarp'}else{'GatewayCoreL4'}
        $roleSid=([Security.Principal.NTAccount]::new('NT SERVICE\'+$serviceName)).Translate([Security.Principal.SecurityIdentifier]).Value
        Must ($stagedAcl.AreAccessRulesProtected -and $stagedAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-32-544') 'Role staging DACL is not protected'
        $roleRules=@($stagedAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {$_.IdentityReference.Value -eq $roleSid})
        Must ($roleRules.Count -eq 1 -and $roleRules[0].AccessControlType -eq 'Allow' -and (($roleRules[0].FileSystemRights -band [Security.AccessControl.FileSystemRights]::Write) -eq 0)) 'Role staging input must be read-only to its service'
        foreach($rule in $stagedAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
            Must ($rule.IdentityReference.Value -in @('S-1-5-18','S-1-5-32-544',$roleSid)) 'Unexpected staging principal'
        }
        $null=& $setup stage "$role.lic" $envelope $pin
        Must ($LASTEXITCODE -eq 78 -and (Get-FileHash -LiteralPath $destination).Hash -ceq $pin) 'Repeated role staging changed input'
        RoleJob $role 'import' $pin ('F'*64) $false
        RoleJob $role 'verify' $null $scope $false
        RoleJob $role 'import' ('0'*64) $scope $false
        RoleJob $role 'import' $pin $scope $true
        RoleJob $role 'verify' $null $scope $true
        RoleJob $role 'verify' $null $scope $true
        Must ((Get-FileHash -LiteralPath $key -Algorithm SHA256).Hash -eq $keyHashes[$role]) 'DPAPI identity changed across real SCM starts'
    }
    Must ($keyHashes.gateway -ne $keyHashes.l4) 'Shared DPAPI key'
    foreach($role in @('gateway','l4')){
        $other=if($role -eq 'gateway'){'l4'}else{'gateway'}
        $base=Join-Path $root $(if($role -eq 'gateway'){'gateway\state\ControlPlane'}else{'l4\state'})
        $envelope=$licenses[$other]
        Copy-Item -LiteralPath $envelope -Destination (Join-Path $base 'license-exchange\activation.lic') -Force
        RoleJob $role 'import' ((Get-FileHash $envelope).Hash) $scope $false
        RoleJob $role 'verify' $null $scope $true
        $state=Join-Path $root "$role\state"
        $receipt=Get-ChildItem -LiteralPath $state -Filter 'license-job-*.json' | Select-Object -First 1
        $original=(Get-FileHash $receipt.FullName).Hash
        $row=Get-Content $receipt.FullName -Raw | ConvertFrom-Json
        $job=Join-Path $root "$role\config\license-job.json"
        $doc=@{command='verify';nonce=$row.nonce;pin=$null;scope=$scope}|ConvertTo-Json -Compress
        [IO.File]::WriteAllText($job,$doc,[Text.UTF8Encoding]::new($false))
        $acl=Get-Acl $job;$acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'));Set-Acl $job $acl
        $name=if($role -eq 'gateway'){'GatewayCoreYarp'}else{'GatewayCoreL4'}
        try{
            Set-Service $name -StartupType Manual
            try{Start-Service $name -ErrorAction Stop}catch{}
            (Get-Service $name).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(35))
        }finally{
            Set-Service $name -StartupType Disabled
            if((Get-Service $name).Status -ne 'Stopped'){Stop-Service $name}
        }
        Must ((Get-FileHash $receipt.FullName).Hash -eq $original) 'Replay modified prior receipt'
        Must ((Get-Service $name).Status -eq 'Stopped') 'Replay service still running'
        Remove-Item $job
    }
    # Valid role allocations do not authorize the independent controller.
    $policy=Join-Path $root 'controller\uncommissioned-policy.json'
    [IO.File]::WriteAllText($policy,'{}',[Text.UTF8Encoding]::new($false))
    $policyPin=(Get-FileHash -LiteralPath $policy -Algorithm SHA256).Hash
    function RefuseFinalization($vPin,$tPin,$pPin,$message){
        $params=@{Finalize=$true;SourceCommit=$env:GITHUB_SHA;ReleaseVerifier=$verifier;VerifierSha256=$vPin;
            ReleaseTrust=$trust;ReleaseTrustSha256=$tPin;Policy=$policy;PolicySha256=$pPin}
        $refused=$false
        try{& .\ops\adc\Install-CommercialWindows.ps1 @params}catch{
            if($_.Exception.Message -ne $message){throw}
            $refused=$true
        }
        Must $refused 'Unapproved finalization accepted'
        foreach($name in $names){
            $service=Get-CimInstance Win32_Service -Filter "Name='$name'"
            Must ($service.State -eq 'Stopped' -and $service.StartMode -eq 'Disabled' -and $service.ProcessId -eq 0) 'Refused finalization changed service'
        }
        Must (-not (Test-Path (Join-Path $root 'controller\commercial-license'))) 'Refused finalization created controller identity'
        Must (@(Get-ChildItem -LiteralPath (Join-Path $root 'controller\journal') -Force).Count -eq 0) 'Refused finalization created activation receipt'
        Must ((Get-FileHash -LiteralPath $installedManifest).Hash -eq $installedPin) 'Refused finalization modified installed manifest'
    }
    RefuseFinalization ('0'*64) $trustPin $policyPin 'Independent release authority digest mismatch'
    RefuseFinalization $verifierPin ('0'*64) $policyPin 'Independent release authority digest mismatch'
    RefuseFinalization $verifierPin $trustPin ('0'*64) 'Independent activation policy digest mismatch'
    RefuseFinalization $verifierPin $trustPin $policyPin 'Licensed finalization refused or incomplete'
    foreach($role in @('gateway','l4')){
        RoleJob $role 'verify' $null $scope $true
        $base=Join-Path $root $(if($role -eq 'gateway'){'gateway\state\ControlPlane'}else{'l4\state'})
        Must ((Get-FileHash -LiteralPath (Join-Path $base 'commercial-license\installation.key')).Hash -eq $keyHashes[$role]) 'Finalization refusal changed DPAPI identity'
    }
    Write-Output 'ADC_WINDOWS_SIGNED_FINALIZATION_REFUSALS_PASS'
    # Commission a third independent DPAPI identity under the permanent
    # elevated controller account and prove the exact signed site scope.
    $controller=Join-Path $root 'controller'
    $gatewayExe=Join-Path $install 'gateway\GatewayCoreYarp.exe'
    function Controller([string[]]$Arguments,[int]$Code,[string]$Marker){
        $observed=@(& $gatewayExe --adc-controller @Arguments)
        Must ($LASTEXITCODE -eq $Code) 'Unexpected Windows controller result'
        if($Marker){Must ($observed -ccontains $Marker) 'Missing Windows controller evidence'}
    }
    function SetupAuthority([string[]]$Arguments,[int]$Code,[string]$Marker){
        Must ((Get-FileHash -LiteralPath $setup).Hash -ceq $env:GC_ADC_SIGNED_SETUP_SHA256) 'Signed setup digest changed'
        $observed=@(& $setup authority @Arguments)
        Must ($LASTEXITCODE -eq $Code) 'Unexpected signed Setup authority result'
        if($Marker){Must ($observed -ccontains $Marker) 'Missing signed Setup authority evidence'}
    }
    SetupAuthority @('prepare') 0 'ADC_WINDOWS_AUTHORITY_OPERATION_COMPLETE prepare'
    SetupAuthority @('license-init') 0 'ADC_WINDOWS_AUTHORITY_OPERATION_COMPLETE license-init'
    SetupAuthority @('license-init') 78 $null
    SetupAuthority @('license-request') 0 'ADC_WINDOWS_AUTHORITY_OPERATION_COMPLETE license-request'
    $controllerKey=Join-Path $controller 'commercial-license\installation.key'
    $controllerHash=(Get-FileHash -LiteralPath $controllerKey).Hash
    Must ($controllerHash -ne $keyHashes.gateway -and $controllerHash -ne $keyHashes.l4) 'Controller reused role identity'
    $staging=Join-Path $controller 'authority-import'
    $allocation=Join-Path $fixture 'external-controller.lic'
    Invoke-Dotnet @($dll,'--ci-adc-fleet-license',$keys,(Join-Path $staging 'controller.gcr'),$allocation,'dc')
    $allocationPin=(Get-FileHash -LiteralPath $allocation).Hash
    $destination=Join-Path $staging 'controller.lic'
    $unprotected=Join-Path $fixture 'exposed-fixture.lic'
    Copy-Item -LiteralPath $allocation -Destination $unprotected
    $exposedAcl=Get-Acl -LiteralPath $unprotected
    $exposedAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-1-0'),'Read','Allow'))
    Set-Acl -LiteralPath $unprotected -AclObject $exposedAcl
    $null=& $setup stage controller.lic $unprotected $allocationPin
    Must ($LASTEXITCODE -eq 78 -and -not (Test-Path -LiteralPath $destination)) 'Exposed external staging file accepted'
    Remove-Item -LiteralPath $unprotected -Force
    $null=& $setup stage 'unapproved.lic' $allocation $allocationPin
    Must ($LASTEXITCODE -eq 78 -and -not (Test-Path -LiteralPath $destination)) 'Unknown staging item accepted'
    $null=& $setup stage controller.lic $allocation ('0'*64)
    Must ($LASTEXITCODE -eq 78 -and -not (Test-Path -LiteralPath $destination)) 'Wrong staging pin published license'
    $out=@(& $setup stage controller.lic $allocation $allocationPin)
    Must ($LASTEXITCODE -eq 0 -and $out -ccontains 'ADC_WINDOWS_AUTHORITY_OPERATION_COMPLETE stage') 'Protected external license staging failed'
    $null=& $setup stage controller.lic $allocation $allocationPin
    Must ($LASTEXITCODE -eq 78 -and (Get-FileHash -LiteralPath $destination).Hash -ceq $allocationPin) 'Repeated staging changed license'
    Write-Output 'ADC_WINDOWS_SIGNED_PROTECTED_EXTERNAL_STAGING_PASS'
    SetupAuthority @('license-import',('0'*64)) 78 $null
    SetupAuthority @('license-scope') 78 $null
    SetupAuthority @('license-import',$allocationPin) 0 'ADC_WINDOWS_AUTHORITY_OPERATION_COMPLETE license-import'
    SetupAuthority @('license-scope') 0 ('ADC_CONTROLLER_LICENSE_SCOPE '+$scope)
    $roleScript=(Resolve-Path -LiteralPath '.\ops\adc\Invoke-RoleLicense.ps1').Path
    $roleScriptPin=(Get-FileHash -LiteralPath $roleScript).Hash
    function BindScope($approved,$scriptPin,$message){
        $params=@{BindScope=$true;SourceCommit=$env:GITHUB_SHA;ReleaseVerifier=$verifier;VerifierSha256=$verifierPin;
            ReleaseTrust=$trust;ReleaseTrustSha256=$trustPin;ExpectedScope=$approved;RoleLicenseScript=$roleScript;RoleLicenseSha256=$scriptPin}
        $ok=$false
        try{
            $output=@(& .\ops\adc\Install-CommercialWindows.ps1 @params)
            Must ($output -ccontains ('ADC_WINDOWS_LICENSE_SCOPE_BOUND '+$scope)) 'Missing scope binding evidence'
            $ok=$true
        }catch{if(-not $message -or $_.Exception.Message -ne $message){throw}}
        Must ($ok -eq (-not $message)) 'Unexpected scope binding result'
        foreach($name in $names){
            $s=Get-CimInstance Win32_Service -Filter "Name='$name'"
            Must ($s.State -eq 'Stopped' -and $s.StartMode -eq 'Disabled' -and $s.ProcessId -eq 0) 'Scope binding activated traffic'
            $values=@((Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name" -Name Environment).Environment)
            $matches=@($values|Where-Object {$_ -like 'GATEWAYCORE_ADC_LICENSE_SCOPE=*'})
            if($ok){Must ($matches.Count -eq 1 -and $matches[0] -ceq "GATEWAYCORE_ADC_LICENSE_SCOPE=$scope") 'Exact scope binding absent'}
            else{Must ($matches.Count -eq 0) 'Refused scope binding changed service'}
        }
    }
    BindScope ('F'*64) $roleScriptPin 'Independent controller license scope mismatch'
    BindScope $scope ('0'*64) 'Independent release authority digest mismatch'
    foreach($role in @('gateway','l4')){
        $out=@(& $setup role $role verify ('F'*64))
        Must ($LASTEXITCODE -eq 78) 'Wrong scope accepted by signed Setup role verification'
        $out=@(& $setup role $role verify $scope)
        Must ($LASTEXITCODE -eq 0 -and $out -ccontains ('ADC_WINDOWS_AUTHORITY_OPERATION_COMPLETE role-verify '+$role)) 'Signed Setup role verification failed'
    }
    $out=@(& $setup bind-scope $scope)
    Must ($LASTEXITCODE -eq 0 -and $out -ccontains ('ADC_WINDOWS_LICENSE_SCOPE_BOUND '+$scope)) 'Signed Setup scope binding failed'
    BindScope $scope $roleScriptPin $null
    Must ((Get-FileHash -LiteralPath $controllerKey).Hash -eq $controllerHash) 'Controller DPAPI identity changed'
    Controller @('verify') 78 $null # still refuses without independently imported quorum
    Write-Output 'ADC_WINDOWS_THREE_INDEPENDENT_LICENSE_IDENTITIES_AND_SCOPE_PASS'
    Invoke-Dotnet @('build','control-center/tests/FleetConfigSignatureTests/FleetConfigSignatureTests.csproj','-c','Release')
    $env:GC_ADC_FINALIZER=(Resolve-Path -LiteralPath '.\ops\adc\Install-CommercialWindows.ps1').Path
    $env:GC_ADC_FINALIZER_SOURCE=$env:GITHUB_SHA
    $env:GC_ADC_FINALIZER_VERIFIER=$verifier
    $env:GC_ADC_FINALIZER_VERIFIER_PIN=$verifierPin
    $env:GC_ADC_FINALIZER_TRUST=$trust
    $env:GC_ADC_FINALIZER_TRUST_PIN=$trustPin
    [IO.File]::WriteAllText((Join-Path $fixture 'verifier.sha256'),$verifierPin)
    [IO.File]::WriteAllText((Join-Path $fixture 'release.sha256'),$trustPin)
    & python .\tests\AdcNative\windows_controller_quorum.py $fixture $scope
    Must ($LASTEXITCODE -eq 0) 'Real Windows controller quorum acceptance failed'
    if($baselineOnly){
        & $verifier verify-installed-adc $install $previousSource $trust $trustPin
        Must ($LASTEXITCODE -eq 0) 'Pinned previous inventory not verified'
        Write-Output ('ADC_SIGNED_WINDOWS_PREVIOUS_BASELINE_ACCEPTANCE_PASS '+$previousSource)
    }
    elseif(-not $twoVersion){Controller @('verify') 78 $null} # previous-source verifier must not inspect upgraded target
    else{
        & $verifier verify-installed-adc $install $targetSource $trust $trustPin
        Must ($LASTEXITCODE -eq 0) 'Final target inventory not verified'
    }
    if(-not $baselineOnly){Write-Output 'ADC_SIGNED_WINDOWS_SCM_DPAPI_ACCEPTANCE_PASS'}
 }finally{
    $env:GITHUB_SHA=$targetSource
    if($twoVersion -and (Test-Path -LiteralPath $previousWorktree)){
        & git worktree remove --force $previousWorktree
    }
    foreach($name in $names){
        if(Get-Service $name -ErrorAction SilentlyContinue){
            Set-Service $name -StartupType Disabled
            if((Get-Service $name).Status -ne 'Stopped'){Stop-Service $name}
            & sc.exe delete $name | Out-Null
            if($LASTEXITCODE -ne 0){throw 'Fixture service deletion failed'}
        }
    }
    $cleanup=@($root,$install,$fixture)
    if($twoVersion){
        $parent=Split-Path -Parent $install
        $cleanup+=@( (Join-Path $parent ('.adc-exchange-'+$targetSource)), (Join-Path $parent ('.adc-exchange-holding-'+$targetSource)) )
    }
    foreach($path in $cleanup){
        $deadline=[DateTime]::UtcNow.AddSeconds(30)
        while(Test-Path -LiteralPath $path){
            try{Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction Stop}catch{
                $cause=$_.Exception
                while($cause.InnerException){$cause=$cause.InnerException}
                if($cause -isnot [IO.IOException] -or [DateTime]::UtcNow -ge $deadline){throw}
                Start-Sleep -Milliseconds 250
            }
            if([DateTime]::UtcNow -ge $deadline -and (Test-Path -LiteralPath $path)){throw 'Fixture cleanup unconfirmed'}
        }
    }
}
){
        throw 'Explicit hosted paired upgrade and independently reviewed previous source required'
    }
    $previousSource=$env:GC_ADC_PAIRED_UPGRADE_PREVIOUS_SOURCE
}elseif($env:GC_ADC_PAIRED_UPGRADE_PREVIOUS_SOURCE){throw 'Paired previous source supplied outside combined scenario'}
$previousWorktree=Join-Path $env:RUNNER_TEMP 'adc-previous-windows-source'
$fixture=Join-Path $env:RUNNER_TEMP ('adc-role-'+[Guid]::NewGuid().ToString('N'))
if((Test-Path $install) -or (Test-Path $root)){throw 'Existing fixture root'}
foreach($name in $names){if(Get-Service $name -ErrorAction SilentlyContinue){throw 'Existing service'}}
function Invoke-Dotnet([string[]]$Arguments){
    & dotnet @Arguments
    if($LASTEXITCODE -ne 0){throw 'dotnet fixture failed'}
}
function Must($ok,$message){if(-not $ok){throw $message}}
function RoleJob($role,$command,$pin,$scope,$ok){
    $parameters=@{Role=$role;Command=$command;ReleaseVerifier=$verifier;VerifierSha256=$verifierPin;ReleaseTrust=$trust;ReleaseTrustSha256=$trustPin;SourceCommit=$env:GITHUB_SHA}
    if($pin){$parameters.Pin=$pin}
    if($scope){$parameters.Scope=$scope}
    $passed=$false
    try{& .\ops\adc\Invoke-RoleLicense.ps1 @parameters;$passed=$true}catch{
        # Negative entitlement tests must reject for the role result, not
        # ACL, SCM, receipt cleanup, or any other infrastructure failure.
        if($ok -or $_.Exception.Message -ne 'Role licensing job did not confirm success'){throw}
    }
    Must ($passed -eq $ok) "Unexpected $role $command outcome"
    Must (@(Get-ChildItem -LiteralPath (Join-Path $root 'controller') -Directory -Filter 'verifier-*' -Force).Count -eq 0) 'Verifier workspace left after licensing operation'
    $name=if($role -eq 'gateway'){'GatewayCoreYarp'}else{'GatewayCoreL4'}
    $s=Get-CimInstance Win32_Service -Filter "Name='$name'"
    Must ($s.State -eq 'Stopped' -and $s.StartMode -eq 'Disabled' -and $s.ProcessId -eq 0) 'Service not restored disabled/stopped'
    Must (-not (Test-Path (Join-Path $root "$role\config\license-job.json"))) 'Job not removed after confirmed stop'
    Must (-not (Test-Path (Join-Path $root "$role\config\appsettings.json"))) 'Traffic configuration unexpectedly created'
    Must (-not (Test-Path (Join-Path $root "$role\config\l4.json"))) 'L4 configuration unexpectedly created'
}
try{
    $acl=[Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    foreach($sid in @('S-1-5-18','S-1-5-32-544')){
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
    }
    [IO.Directory]::CreateDirectory($fixture,$acl)|Out-Null
    # Detached controller and authority roots are checked individually by
    # AdcHostApproval.PrivateDirectory, not just by their private ancestor.
    function Assert-PrivateFixtureDirectory([string]$path){
        $actual=Get-Acl -LiteralPath $path
        Must $actual.AreAccessRulesProtected 'Detached fixture root DACL is not protected'
        Must ($actual.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-32-544') 'Detached fixture root owner differs'
        $rules=@($actual.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
        Must ($rules.Count -eq 2) 'Detached fixture root has unexpected ACL entries'
        foreach($rule in $rules){
            Must ($rule.IdentityReference.Value -in @('S-1-5-18','S-1-5-32-544') -and
                $rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and
                -not $rule.IsInherited -and
                $rule.FileSystemRights -eq [Security.AccessControl.FileSystemRights]::FullControl) 'Detached fixture root ACL differs'
        }
        Must (@($rules | ForEach-Object {$_.IdentityReference.Value} | Sort-Object -Unique).Count -eq 2) 'Detached fixture root principals differ'
    }
    function New-PrivateFixtureDirectory([string]$path){
        Must (-not (Test-Path -LiteralPath $path)) 'Detached fixture root already exists'
        [IO.Directory]::CreateDirectory($path,$acl)|Out-Null
        Assert-PrivateFixtureDirectory $path
    }
    $payload=Join-Path $fixture 'signed-payload'
    $issuer=Join-Path $fixture 'issuer'
    $keys=Join-Path $fixture 'entitlement'
    $release=Join-Path $fixture 'release'
    New-PrivateFixtureDirectory $release
    Invoke-Dotnet @('build','tests/OfflineLicensing/OfflineLicensing.csproj','-c','Release','-o',$issuer)
    $dll=Join-Path $issuer 'OfflineLicensing.dll'
    Invoke-Dotnet @($dll,'--ci-engine-key',$keys)
    Invoke-Dotnet @($dll,'--ci-release-key',$release)
    $verifierDir=Join-Path $fixture 'independent-verifier'
    New-PrivateFixtureDirectory $verifierDir
    Invoke-Dotnet @('publish','tools/GatewayCore.ReleasePackageVerifier/GatewayCore.ReleasePackageVerifier.csproj','-c','Release','-r','win-x64','--self-contained','true','-p:PublishSingleFile=true','-p:IncludeNativeLibrariesForSelfExtract=true','-o',$verifierDir)
    $verifier=Join-Path $verifierDir 'GatewayCore.ReleasePackageVerifier.exe'
    $verifierPin=(Get-FileHash -LiteralPath $verifier -Algorithm SHA256).Hash
    $trust=Join-Path $release 'release-trust.json'
    $trustPin=(Get-FileHash -LiteralPath $trust -Algorithm SHA256).Hash
    if($twoVersion){
        Must ($targetSource -cne $previousSource) 'Distinct source revisions required'
        & git fetch --no-tags --depth=1 origin $previousSource
        Must ($LASTEXITCODE -eq 0) 'Previous source fetch failed'
        & git worktree add --detach $previousWorktree $previousSource
        Must ($LASTEXITCODE -eq 0) 'Previous source checkout failed'
        Must ((& git -C $previousWorktree rev-parse HEAD) -ceq $previousSource) 'Previous source pin differs'
        $env:GITHUB_SHA=$previousSource
    }
    foreach($role in @('gateway','l4')){
        $project=if($role -eq 'gateway'){'control-center/GatewayCoreYarp.csproj'}else{'engines/L4/L4Proxy.csproj'}
        $package=Join-Path $payload $role
        if($twoVersion){$project=Join-Path $previousWorktree $project}
        Invoke-Dotnet @('publish',$project,'-c','Release','-o',$package,
            '-p:GatewayCoreCommercial=true',"-p:GatewayCoreTrustFile=$keys\trust.json",
            '-p:GatewayCoreReleasePackage=true',"-p:GatewayCoreReleaseTrustFile=$release\release-trust.json",
            "-p:GatewayCoreReleaseSourceCommit=$env:GITHUB_SHA")
        Invoke-Dotnet @($dll,'--ci-release-manifest',$release,$package,$env:GITHUB_SHA)
    }
    if($twoVersion){
        $targetRoot=Join-Path $fixture 'upgrade-target'
        New-PrivateFixtureDirectory $targetRoot
        $targetPayload=Join-Path $targetRoot 'payload'
        New-PrivateFixtureDirectory $targetPayload
        foreach($role in @('gateway','l4')){
            $project=if($role -eq 'gateway'){'control-center/GatewayCoreYarp.csproj'}else{'engines/L4/L4Proxy.csproj'}
            $package=Join-Path $targetPayload $role
            Invoke-Dotnet @('publish',$project,'-c','Release','-o',$package,
                '-p:GatewayCoreCommercial=true',"-p:GatewayCoreTrustFile=$keys\trust.json",
                '-p:GatewayCoreReleasePackage=true',"-p:GatewayCoreReleaseTrustFile=$release\release-trust.json",
                "-p:GatewayCoreReleaseSourceCommit=$targetSource")
            Invoke-Dotnet @($dll,'--ci-release-manifest',$release,$package,$targetSource)
        }
        Assert-PrivateFixtureDirectory $targetPayload
        Assert-PrivateFixtureDirectory $release
        Assert-PrivateFixtureDirectory $verifierDir
        Write-Output 'ADC_WINDOWS_DETACHED_PRIVATE_ROOTS_PASS'
        $targetSourceFile=Join-Path $targetRoot 'source.commit'
        [IO.File]::WriteAllText($targetSourceFile,$targetSource,[Text.UTF8Encoding]::new($false))
        [IO.File]::WriteAllText((Join-Path $targetRoot 'verifier.sha256'),$verifierPin)
        [IO.File]::WriteAllText((Join-Path $targetRoot 'release.sha256'),$trustPin)
        $env:GC_ADC_UPGRADE_TARGET_ROOT=$targetRoot
    }
    # Fixture trust pins are derived from the independently built verifier
    # and disposable issuer, not the candidate executable.
    function PublishPackage($digest,$expected){
        if((Get-FileHash -LiteralPath $verifier -Algorithm SHA256).Hash -cne $verifierPin){throw 'Verifier pin changed'}
        & $verifier install-windows-adc $payload $env:GITHUB_SHA $trust $digest
        Must ($LASTEXITCODE -eq $expected) 'Unexpected signed publication status'
    }
    function MustUncommissioned {
        Must (-not (Test-Path -LiteralPath $install)) 'Refused package published binaries'
        Must (-not (Test-Path -LiteralPath $root)) 'Refused package created state'
        foreach($name in $names){
            Must (-not (Get-Service -Name $name -ErrorAction SilentlyContinue)) 'Refused package registered a service'
        }
    }
    PublishPackage ('0'*64) 78
    MustUncommissioned
    $manifest=Join-Path $payload 'l4\gatewaycore.integrity'
    $saved=[IO.File]::ReadAllBytes($manifest)
    try{
        [IO.File]::WriteAllText($manifest,'invalid manifest')
        PublishPackage $trustPin 78
        MustUncommissioned
    }finally{[IO.File]::WriteAllBytes($manifest,$saved)}
    $provision=(Resolve-Path -LiteralPath '.\ops\adc\Provision-Identities.ps1').Path
    $provisionPin=(Get-FileHash -LiteralPath $provision -Algorithm SHA256).Hash
    function Commission($vPin,$tPin,$pPin,$expected){
        $parameters=@{Payload=$payload;SourceCommit=$env:GITHUB_SHA;ReleaseVerifier=$verifier;VerifierSha256=$vPin;ReleaseTrust=$trust;ReleaseTrustSha256=$tPin;ProvisionScript=$provision;ProvisionSha256=$pPin}
        $passed=$false
        try{
            $output=@(& .\ops\adc\Install-CommercialWindows.ps1 @parameters)
            Must ($output -ccontains ('ADC_WINDOWS_SIGNED_COMMISSIONING_READY '+$env:GITHUB_SHA)) 'Missing commissioning evidence'
            $passed=$true
        }catch{
            if(-not $expected -or $_.Exception.Message -ne $expected){throw}
        }
        Must ($passed -eq (-not $expected)) 'Unexpected installer outcome'
    }
    Write-Output 'ADC_WINDOWS_PROGRESS external-commission-negative-start'
    Commission ('0'*64) $trustPin $provisionPin 'Independent release authority digest mismatch'
    Write-Output 'ADC_WINDOWS_PROGRESS external-commission-negative-complete'
    MustUncommissioned
    Commission $verifierPin ('0'*64) $provisionPin 'Independent release authority digest mismatch'
    MustUncommissioned
    Commission $verifierPin $trustPin ('0'*64) 'Independent release authority digest mismatch'
    MustUncommissioned
    # Independently pin a disposable copy that fails only AFTER the actual
    # identity/storage provisioner has completed on the signed release.
    $originalProvision=$provision
    $provision=Join-Path $fixture 'provision-failure.ps1'
    try{
        $originalText=[IO.File]::ReadAllText($originalProvision)
        $anchor='[AdcVirtualServiceAccount]::Assign($entry.Name)'
        Must ($originalText.IndexOf($anchor,[StringComparison]::Ordinal) -ge 0 -and
            $originalText.IndexOf($anchor,[StringComparison]::Ordinal) -eq $originalText.LastIndexOf($anchor,[StringComparison]::Ordinal)) 'Provisioning fault anchor changed'
        $partial=$originalText.Replace($anchor,($anchor+[Environment]::NewLine+"        throw 'ADC disposable partial service failure'"))
        [IO.File]::WriteAllText($provision,$partial,[Text.UTF8Encoding]::new($false))
        Commission $verifierPin $trustPin (Get-FileHash -LiteralPath $provision -Algorithm SHA256).Hash 'ADC disposable partial service failure'
        MustUncommissioned
        Must (-not (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'GatewayCoreADC-fresh-transaction'))) 'Partial recovery intent not cleared'
        Write-Output 'ADC_WINDOWS_PARTIAL_SERVICE_ROLLBACK_PASS'
        [IO.File]::WriteAllText($provision,($originalText+[Environment]::NewLine+"throw 'ADC disposable provisioning failure'"+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))
        $faultPin=(Get-FileHash -LiteralPath $provision -Algorithm SHA256).Hash
        Commission $verifierPin $trustPin $faultPin 'ADC disposable provisioning failure'
        MustUncommissioned
        Must (-not (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'GatewayCoreADC-fresh-transaction'))) 'Fresh recovery intent not cleared'
    }finally{
        Remove-Item -LiteralPath $provision -Force
        $provision=$originalProvision
    }
    New-Item -ItemType Directory -Path $root|Out-Null
    $existingSentinel=Join-Path $root 'preexisting-fixture'
    [IO.File]::WriteAllText($existingSentinel,'preserve-existing')
    try{
        Commission $verifierPin $trustPin $provisionPin 'Existing installation or state: reviewed migration required'
        Must ([IO.File]::ReadAllText($existingSentinel) -ceq 'preserve-existing') 'Existing state changed during refusal'
        Must (-not (Test-Path -LiteralPath $install)) 'Existing state refusal published package'
    }finally{
        Remove-Item -LiteralPath $existingSentinel -Force
        [IO.Directory]::Delete($root,$false)
    }
    MustUncommissioned
    Write-Output 'ADC_WINDOWS_FRESH_PROVISION_FAILURE_ROLLBACK_PASS'
    try{
        [IO.File]::WriteAllText($manifest,'invalid manifest')
        Commission $verifierPin $trustPin $provisionPin 'Independent package verification failed'
        MustUncommissioned
    }finally{[IO.File]::WriteAllBytes($manifest,$saved)}
    # Build and sign the actual executable with independently supplied
    # authority. This certificate is disposable CI-only, not customer trust.
    $setupDir=Join-Path $fixture 'setup'
    $sourceFile=Join-Path $fixture 'source.commit'
    [IO.File]::WriteAllText($sourceFile,$env:GITHUB_SHA,[Text.UTF8Encoding]::new($false))
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    function New-SetupPayloadArchive([string]$Directory,[string]$Archive){
        # Windows PowerShell can emit backslashes through ZipFile.CreateFromDirectory.
        # Setup requires canonical ZIP paths, so name every entry explicitly.
        $zip=[IO.Compression.ZipFile]::Open($Archive,[IO.Compression.ZipArchiveMode]::Create)
        try{
            foreach($file in Get-ChildItem -LiteralPath $Directory -File -Recurse -Force){
                $relative=$file.FullName.Substring($Directory.Length+1).Replace('\','/')
                [IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                    $zip,$file.FullName,$relative,[IO.Compression.CompressionLevel]::Optimal)|Out-Null
            }
        }finally{$zip.Dispose()}
    }
    $archive=Join-Path $fixture 'signed-payload.zip'
    New-SetupPayloadArchive $payload $archive
    Write-Output 'ADC_WINDOWS_PROGRESS setup-publish-start'
    Invoke-Dotnet @('publish','tools/GatewayCore.CommercialSetup/GatewayCore.CommercialSetup.csproj','-c','Release','-r','win-x64','--self-contained','true','-p:PublishSingleFile=true','-p:IncludeNativeLibrariesForSelfExtract=true',"-p:IndependentVerifier=$verifier","-p:IndependentTrust=$trust","-p:ReleaseSourceFile=$sourceFile","-p:SignedPayloadArchive=$archive",'-o',$setupDir)
    Write-Output 'ADC_WINDOWS_PROGRESS setup-publish-complete'
    $setup=Join-Path $setupDir 'GatewayCore-Commercial-Setup.exe'
    $unsignedSetupPin=(Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash
    Write-Output 'ADC_WINDOWS_PROGRESS certificate-create-start'
    $signer=New-SelfSignedCertificate -Type CodeSigningCert -Subject ('CN=Disposable GatewayCore Setup '+[Guid]::NewGuid().ToString('N')) -CertStoreLocation 'Cert:\CurrentUser\My' -NotAfter (Get-Date).AddDays(1)
    Write-Output 'ADC_WINDOWS_PROGRESS certificate-create-complete'
    $signerFile=Join-Path $fixture 'setup-signer.cer'
    $signerRootPath=Join-Path 'Cert:\LocalMachine\Root' $signer.Thumbprint
    try{
        Export-Certificate -Cert $signer -FilePath $signerFile | Out-Null
        # Use the same machine-store import as the native Windows fixture.
        # The CurrentUser Root store can block on interactive confirmation.
        Write-Output 'ADC_WINDOWS_PROGRESS machine-root-import-start'
        $certutil=Join-Path $env:WINDIR 'System32\certutil.exe'
        $importInfo=[Diagnostics.ProcessStartInfo]::new()
        $importInfo.FileName=$certutil
        $importInfo.Arguments='-f -addstore Root "{0}"' -f $signerFile
        $importInfo.UseShellExecute=$false
        $importInfo.CreateNoWindow=$true
        $importInfo.RedirectStandardOutput=$true
        $importInfo.RedirectStandardError=$true
        $import=[Diagnostics.Process]::Start($importInfo)
        try{
            $output=$import.StandardOutput.ReadToEndAsync()
            $errors=$import.StandardError.ReadToEndAsync()
            if(-not $import.WaitForExit(30000)){
                if(-not $import.HasExited){$import.Kill()}
                throw 'Disposable signer machine-store import exceeded 30 seconds'
            }
            if($import.ExitCode -ne 0){
                $details=$output.GetAwaiter().GetResult()+' '+$errors.GetAwaiter().GetResult()
                throw ('Disposable signer machine-store import failed ('+$import.ExitCode+'): '+$details.Trim())
            }
        }finally{$import.Dispose()}
        Must (Test-Path -LiteralPath $signerRootPath) 'Disposable signer missing from machine Root store'
        Write-Output 'ADC_WINDOWS_PROGRESS machine-root-import-complete'
        Write-Output 'ADC_WINDOWS_PROGRESS authenticode-sign-start'
        $sig=Set-AuthenticodeSignature -FilePath $setup -Certificate $signer -HashAlgorithm SHA256
        Write-Output 'ADC_WINDOWS_PROGRESS authenticode-sign-complete'
        Must ($sig.Status -eq 'Valid' -and $sig.SignerCertificate.Thumbprint -eq $signer.Thumbprint) 'Setup signing failed'
        $verified=Get-AuthenticodeSignature -LiteralPath $setup
        Write-Output 'ADC_WINDOWS_PROGRESS setup-signature-verified'
        Must ($verified.Status -eq 'Valid' -and $verified.SignerCertificate.Thumbprint -eq $signer.Thumbprint) 'Setup signature verification failed'
        $env:GC_ADC_SIGNED_SETUP=$setup
        $env:GC_ADC_SIGNED_SETUP_SHA256=(Get-FileHash -LiteralPath $setup).Hash
        $sha=[Security.Cryptography.SHA256]::Create()
        try{$publisherPin=([BitConverter]::ToString($sha.ComputeHash($signer.RawData))).Replace('-','')}finally{$sha.Dispose()}
        function RefuseProductionSignature($digest,$publisher,$reason){
            $refused=$false
            try{& .\ops\adc\Verify-CommercialSetup.ps1 -Setup $setup -ApprovedSha256 $digest -PublisherCertificateSha256 $publisher | Out-Null}
            catch{if($_.Exception.Message -ne $reason){throw};$refused=$true}
            Must $refused 'Production signature gate incorrectly accepted disposable Setup'
        }
        RefuseProductionSignature ('0'*64) $publisherPin 'Independent Setup digest mismatch'
        RefuseProductionSignature $env:GC_ADC_SIGNED_SETUP_SHA256 ('0'*64) 'Independent publisher certificate mismatch'
        RefuseProductionSignature $env:GC_ADC_SIGNED_SETUP_SHA256 $publisherPin 'Production Setup requires trusted Authenticode timestamp'
        Write-Output 'ADC_WINDOWS_PROGRESS production-signature-refusals-complete'
        # The source-bound handoff must inspect the embedded release without
        # commissioning a host. The test-only signature MUST still fail the
        # production timestamp gate before any handoff acceptance.
        Write-Output 'ADC_WINDOWS_PROGRESS verify-release-start'
        $releaseOutput=@(& $setup verify-release)
        Write-Output 'ADC_WINDOWS_PROGRESS verify-release-complete'
        Must ($LASTEXITCODE -eq 0 -and $releaseOutput.Count -eq 1 -and $releaseOutput[0] -ceq ('ADC_SETUP_EMBEDDED_RELEASE_VERIFIED '+$env:GITHUB_SHA+' '+$verifierPin+' '+$trustPin)) 'Embedded source and release authority verification failed'
        MustUncommissioned
        $receipt=Join-Path $fixture 'disposable-signing-receipt.json'
        $receiptRow=[ordered]@{schema=1;unsignedSha256=$unsignedSetupPin;signedSha256=$env:GC_ADC_SIGNED_SETUP_SHA256;publisherCertificateSha256=$publisherPin}
        [IO.File]::WriteAllText($receipt,($receiptRow|ConvertTo-Json -Compress),[Text.UTF8Encoding]::new($false))
        $receiptPin=(Get-FileHash -LiteralPath $receipt -Algorithm SHA256).Hash
        $handoff=@{Setup=$setup;SigningReceipt=$receipt;ApprovedReceiptSha256=$receiptPin;ApprovedSource=$env:GITHUB_SHA;ApprovedUnsignedSha256=$unsignedSetupPin;ApprovedSignedSha256=$env:GC_ADC_SIGNED_SETUP_SHA256;PublisherCertificateSha256=$publisherPin;ApprovedVerifierSha256=$verifierPin;ApprovedTrustSha256=$trustPin}
        function RefuseHandoff($override,$reason){
            $inputPins=$handoff.Clone()
            foreach($name in $override.Keys){$inputPins[$name]=$override[$name]}
            $refused=$false
            try{& .\ops\adc\Verify-CommercialReleaseHandoff.ps1 @inputPins | Out-Null}
            catch{if($_.Exception.Message -ne $reason){throw};$refused=$true}
            Must $refused 'Production release handoff incorrectly accepted'
            MustUncommissioned
        }
        RefuseHandoff @{ApprovedReceiptSha256=('0'*64)} 'Independent signing receipt digest mismatch'
        RefuseHandoff @{ApprovedUnsignedSha256=('0'*64)} 'Signing receipt does not match independent approval'
        RefuseHandoff @{} 'Production Setup requires trusted Authenticode timestamp'
        Write-Output 'ADC_WINDOWS_PROGRESS handoff-refusals-complete'
        Write-Output 'ADC_SOURCE_BOUND_RELEASE_HANDOFF_REFUSALS_PASS'
        Write-Output 'ADC_PRODUCTION_SETUP_SIGNATURE_REFUSALS_PASS'
        if($twoVersion){
            $targetArchive=Join-Path $targetRoot 'signed-payload.zip'
            New-SetupPayloadArchive $targetPayload $targetArchive
            $targetSetupDir=Join-Path $targetRoot 'setup'
            Invoke-Dotnet @('publish','tools/GatewayCore.CommercialSetup/GatewayCore.CommercialSetup.csproj','-c','Release','-r','win-x64','--self-contained','true','-p:PublishSingleFile=true','-p:IncludeNativeLibrariesForSelfExtract=true',"-p:IndependentVerifier=$verifier","-p:IndependentTrust=$trust","-p:ReleaseSourceFile=$targetSourceFile","-p:SignedPayloadArchive=$targetArchive",'-o',$targetSetupDir)
            $targetSetup=Join-Path $targetSetupDir 'GatewayCore-Commercial-Setup.exe'
            $signed=Set-AuthenticodeSignature -FilePath $targetSetup -Certificate $signer -HashAlgorithm SHA256
            Must ($signed.Status -eq 'Valid' -and $signed.SignerCertificate.Thumbprint -eq $signer.Thumbprint) 'Disposable target Setup signing failed'
            $verifiedTarget=Get-AuthenticodeSignature -LiteralPath $targetSetup
            Must ($verifiedTarget.Status -eq 'Valid' -and $verifiedTarget.SignerCertificate.Thumbprint -eq $signer.Thumbprint) 'Target Setup signature verification failed'
            $env:GC_ADC_UPGRADE_SETUP=$targetSetup
            $env:GC_ADC_UPGRADE_SETUP_SHA256=(Get-FileHash -LiteralPath $targetSetup).Hash
        }
        # Move the original extraction aside: a single-file offline setup
        # must install using only its signed embedded payload inventory.
        $hidden=$payload+'-unavailable'
        Move-Item -LiteralPath $payload -Destination $hidden
        try{
            Write-Output 'ADC_WINDOWS_PROGRESS embedded-setup-commission-start'
            $output=@(& $setup commission)
            Write-Output 'ADC_WINDOWS_PROGRESS embedded-setup-commission-complete'
            Must ($LASTEXITCODE -eq 0 -and $output -ccontains ('ADC_WINDOWS_SIGNED_COMMISSIONING_READY '+$env:GITHUB_SHA)) 'Embedded signed Setup EXE commissioning failed'
        }finally{Move-Item -LiteralPath $hidden -Destination $payload}
        Write-Output 'ADC_AUTHENTICODE_SINGLE_FILE_SETUP_COMMISSION_PASS'
    }finally{
        try{
            if(Test-Path -LiteralPath $signerRootPath){
                Remove-Item -LiteralPath $signerRootPath -Confirm:$false -ErrorAction Stop
            }
        }finally{
            Remove-Item -LiteralPath ('Cert:\CurrentUser\My\'+$signer.Thumbprint) -DeleteKey -ErrorAction Stop
        }
    }
    & $verifier verify-installed-adc $install $env:GITHUB_SHA $trust $trustPin
    Must ($LASTEXITCODE -eq 0) 'Independent installed payload verification refused'
    $installedManifest=Join-Path $install 'l4\gatewaycore.integrity'
    $installedPin=(Get-FileHash -LiteralPath $installedManifest -Algorithm SHA256).Hash
    Commission $verifierPin $trustPin $provisionPin 'Existing installation or state: reviewed migration required'
    Must ((Get-FileHash -LiteralPath $installedManifest -Algorithm SHA256).Hash -eq $installedPin) 'Repeated commissioning mutated installed payload'
    foreach($name in $names){
        $service=Get-CimInstance Win32_Service -Filter "Name='$name'"
        Must ($service.StartName -eq ('NT SERVICE\'+$name) -and $service.State -eq 'Stopped' -and $service.StartMode -eq 'Disabled' -and $service.ProcessId -eq 0) 'Commissioning activated a service'
    }
    Write-Output 'ADC_WINDOWS_FRESH_PROVISION_FAILURE_RETRY_PASS'
    Write-Output 'ADC_WINDOWS_SIGNED_FRESH_PUBLICATION_PASS'
    Write-Output 'ADC_WINDOWS_SIGNED_COMMISSIONING_PASS'
    # Exercise the new signed Setup entry on the current source only. The
    # previous-release baseline is immutable and has no persistence importer.
    if(-not $twoVersion){
        $persistenceStage=Join-Path $root 'controller\persistence-import'
        New-PrivateFixtureDirectory $persistenceStage
        try{
            foreach($role in @('gateway','l4')){
                $source=Join-Path $persistenceStage ($role+'.json')
                $config=Join-Path $root ($role+'\config')
                $settings=Join-Path $config 'persistence.json'
                $pinFile=Join-Path $config 'persistence.sha256'
                [IO.File]::WriteAllText($source,('{"fixtureRole":"'+$role+'"}'),[Text.UTF8Encoding]::new($false))
                $pin=(Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
                $null=& $setup authority persistence-import $role ('0'*64)
                Must ($LASTEXITCODE -eq 78 -and -not (Test-Path $settings) -and -not (Test-Path $pinFile)) 'Wrong persistence pin mutated role files'
                $out=@(& $setup authority persistence-import $role $pin)
                Must ($LASTEXITCODE -eq 0 -and $out -ccontains ('ADC_WINDOWS_AUTHORITY_OPERATION_COMPLETE persistence-import '+$role)) 'Signed Setup persistence import refused'
                Must ((Get-FileHash -LiteralPath $settings -Algorithm SHA256).Hash -ceq $pin -and [IO.File]::ReadAllText($pinFile) -ceq $pin) 'Imported authority bytes differ'
                $null=& $setup authority persistence-import $role $pin
                Must ($LASTEXITCODE -eq 78 -and (Get-FileHash -LiteralPath $settings -Algorithm SHA256).Hash -ceq $pin) 'Duplicate persistence import changed role file'
                foreach($name in $names){
                    $service=Get-CimInstance Win32_Service -Filter "Name='$name'"
                    Must ($service.State -eq 'Stopped' -and $service.StartMode -eq 'Disabled' -and $service.ProcessId -eq 0) 'Persistence import activated a service'
                }
                # Remove only the exact disposable inputs before existing
                # activation tests, which intentionally use no authority.
                Remove-Item -LiteralPath $settings,$pinFile,$source -Force
            }
            $pairPins=@{}
            $pairOutputs=@()
            foreach($role in @('gateway','l4')){
                $source=Join-Path $persistenceStage ($role+'.json')
                [IO.File]::WriteAllText($source,('{"fixtureRole":"'+$role+'"}'),[Text.UTF8Encoding]::new($false))
                $pairPins[$role+'.json']=(Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
                $directory=Join-Path $root ($role+'\config')
                $pairOutputs+=@((Join-Path $directory 'persistence.json'),(Join-Path $directory 'persistence.sha256'))
            }
            $pairManifest=Join-Path $persistenceStage 'pair.json'
            $badPins=@{'gateway.json'=$pairPins['gateway.json'];'l4.json'=('0'*64)}
            [IO.File]::WriteAllText($pairManifest,($badPins|ConvertTo-Json -Compress),[Text.UTF8Encoding]::new($false))
            $badPin=(Get-FileHash -LiteralPath $pairManifest -Algorithm SHA256).Hash
            $null=& $setup authority persistence-import pair $badPin
            Must ($LASTEXITCODE -eq 78 -and @($pairOutputs|Where-Object {Test-Path -LiteralPath $_}).Count -eq 0) 'Invalid second role published authority'
            [IO.File]::WriteAllText($pairManifest,($pairPins|ConvertTo-Json -Compress),[Text.UTF8Encoding]::new($false))
            $pairPin=(Get-FileHash -LiteralPath $pairManifest -Algorithm SHA256).Hash
            $pairReceipt=Join-Path $root 'controller\persistence-pair-install.json'
            $pairGate=Join-Path $root 'controller\persistence-pair-install.lock'
            if($env:RUNNER_ENVIRONMENT -ceq 'github-hosted'){
                # Pause the actual importer in a disposable test-only process;
                # recover via the independently verified signed shipping Setup.
                Invoke-Dotnet @('build','control-center/tests/FleetConfigSignatureTests/FleetConfigSignatureTests.csproj','-c','Release')
                $testDll=(Resolve-Path -LiteralPath 'control-center/tests/FleetConfigSignatureTests/bin/Release/net10.0/FleetConfigSignatureTests.dll').Path
                $start=[Diagnostics.ProcessStartInfo]::new()
                $start.FileName=(Get-Command dotnet -CommandType Application).Source
                $start.Arguments='"'+$testDll+'" --disposable-interrupt-paired-import pair '+$pairPin
                $start.UseShellExecute=$false
                $start.RedirectStandardOutput=$true
                $start.RedirectStandardError=$true
                $child=[Diagnostics.Process]::Start($start)
                try{
                    $line=$child.StandardOutput.ReadLineAsync()
                    Must ($line.Wait(60000) -and $line.Result -ceq 'ADC_PAIR_PUBLICATION_INTERRUPT_READY') 'Paired importer did not reach durable interruption point'
                    $prepared=Get-Content -LiteralPath $pairReceipt -Raw | ConvertFrom-Json
                    Must ($prepared.state -ceq 'prepared' -and $prepared.manifestPin -ceq $pairPin) 'Prepared pair receipt differs'
                    Must ((Get-FileHash -LiteralPath $pairOutputs[0] -Algorithm SHA256).Hash -ceq $pairPins['gateway.json']) 'First durable role publication differs'
                    Must (@($pairOutputs[1..3]|Where-Object {Test-Path -LiteralPath $_}).Count -eq 0) 'Unexpected second publication before interruption'
                }finally{
                    if(-not $child.HasExited){$child.Kill()}
                    Must ($child.WaitForExit(15000)) 'Disposable importer failed to terminate'
                    $child.Dispose()
                }
                $null=& $setup authority persistence-import pair ('0'*64)
                Must ($LASTEXITCODE -eq 78 -and (Get-FileHash -LiteralPath $pairOutputs[0] -Algorithm SHA256).Hash -ceq $pairPins['gateway.json']) 'Wrong recovery pin changed prepared publication'
            }
            $out=@(& $setup authority persistence-import pair $pairPin)
            Must ($LASTEXITCODE -eq 0 -and $out -ccontains 'ADC_WINDOWS_AUTHORITY_OPERATION_COMPLETE persistence-import pair') 'Signed paired import refused'
            $ready=Get-Content -LiteralPath $pairReceipt -Raw | ConvertFrom-Json
            Must ($ready.state -ceq 'ready' -and $ready.manifestPin -ceq $pairPin -and $ready.gatewayPin -ceq $pairPins['gateway.json'] -and $ready.l4Pin -ceq $pairPins['l4.json']) 'Durable paired receipt differs'
            if($env:RUNNER_ENVIRONMENT -ceq 'github-hosted'){Write-Output 'ADC_WINDOWS_ACTUAL_IMPORT_PROCESS_KILL_SIGNED_RECOVERY_PASS'}
            $null=& $setup authority persistence-import pair $pairPin
            Must ($LASTEXITCODE -eq 78) 'Duplicate paired import accepted'
            foreach($role in @('gateway','l4')){
                $directory=Join-Path $root ($role+'\config')
                $settings=Join-Path $directory 'persistence.json'
                $pinFile=Join-Path $directory 'persistence.sha256'
                Must ((Get-FileHash -LiteralPath $settings -Algorithm SHA256).Hash -ceq $pairPins[$role+'.json'] -and [IO.File]::ReadAllText($pinFile) -ceq $pairPins[$role+'.json']) 'Paired authority bytes differ'
                Remove-Item -LiteralPath $settings,$pinFile,(Join-Path $persistenceStage ($role+'.json')) -Force
            }
            # Dispose only this isolated fixture transaction after proving
            # its exact completed receipt and removing its four publications.
            # Never remove a production transaction receipt in shipping code.
            Must (@($pairOutputs|Where-Object {Test-Path -LiteralPath $_}).Count -eq 0) 'Disposable pair outputs remain'
            Remove-Item -LiteralPath $pairManifest,$pairReceipt,$pairGate -Force
            Write-Output 'ADC_WINDOWS_SIGNED_PERSISTENCE_PAIR_IMPORT_PASS'
            Write-Output 'ADC_WINDOWS_SIGNED_PERSISTENCE_IMPORT_PASS'
        }finally{Remove-Item -LiteralPath $persistenceStage -Force}
    }
    $backupParent=Join-Path $fixture 'rollback-releases'
    [IO.Directory]::CreateDirectory($backupParent,$acl)|Out-Null
    $candidate=Join-Path $backupParent ('candidate-'+$env:GITHUB_SHA)
    & $verifier backup-installed-adc $install $env:GITHUB_SHA $trust ('0'*64) $backupParent
    Must ($LASTEXITCODE -eq 78 -and @(Get-ChildItem -LiteralPath $backupParent -Force).Count -eq 0) 'Wrong trust published backup'
    & $verifier backup-installed-adc $install $env:GITHUB_SHA $trust $trustPin $backupParent
    Must ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $candidate)) 'Installed release backup refused'
    & $verifier verify-adc $candidate $env:GITHUB_SHA $trust $trustPin
    Must ($LASTEXITCODE -eq 0) 'Backup inventory verification failed'
    $backupManifest=Join-Path $candidate 'l4\gatewaycore.integrity'
    Must ((Get-FileHash -LiteralPath $backupManifest).Hash -eq $installedPin) 'Backup manifest differs'
    & $verifier backup-installed-adc $install $env:GITHUB_SHA $trust $trustPin $backupParent
    Must ($LASTEXITCODE -eq 78 -and (Get-FileHash -LiteralPath $backupManifest).Hash -eq $installedPin) 'Existing backup changed'
    & $verifier verify-installed-adc $install $env:GITHUB_SHA $trust $trustPin
    Must ($LASTEXITCODE -eq 0) 'Backup changed installed inventory'
    Write-Output 'ADC_WINDOWS_SIGNED_INSTALLED_RELEASE_BACKUP_PASS'
    function RefusePackage($verifierDigest,$trustDigest,$expected){
        $refused=$false
        try{
            & .\ops\adc\Invoke-RoleLicense.ps1 -Role gateway -Command init -ReleaseVerifier $verifier -VerifierSha256 $verifierDigest -ReleaseTrust $trust -ReleaseTrustSha256 $trustDigest -SourceCommit $env:GITHUB_SHA
        }catch{
            if($_.Exception.Message -ne $expected){throw}
            $refused=$true
        }
        Must $refused 'Untrusted package accepted'
        foreach($name in $names){
            $service=Get-CimInstance Win32_Service -Filter "Name='$name'"
            Must ($service.State -eq 'Stopped' -and $service.StartMode -eq 'Disabled' -and $service.ProcessId -eq 0) 'Untrusted package changed service'
        }
        Must (-not (Test-Path (Join-Path $root 'gateway\config\license-job.json'))) 'Untrusted package published job'
        Must (-not (Test-Path (Join-Path $root 'gateway\state\ControlPlane\commercial-license\installation.key'))) 'Untrusted package created identity'
    }
    RefusePackage ('0'*64) $trustPin 'Independent verifier digest mismatch'
    RefusePackage $verifierPin ('0'*64) 'Independent installed package verification failed'
    $target=Join-Path $install 'l4\gatewaycore.integrity'
    $original=[IO.File]::ReadAllBytes($target)
    try{
        [IO.File]::WriteAllText($target,'invalid signature')
        RefusePackage $verifierPin $trustPin 'Independent installed package verification failed'
    }finally{[IO.File]::WriteAllBytes($target,$original)}
    Write-Output 'ADC_WINDOWS_INDEPENDENT_PACKAGE_HANDOFF_REFUSALS_PASS'
    $sha=[Security.Cryptography.SHA256]::Create()
    try{$scope=([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(('engine-ci','ci','ci' -join [char]10))))).Replace('-','')}finally{$sha.Dispose()}
    $licenses=@{}
    $keyHashes=@{}
    foreach($role in @('gateway','l4')){
        RoleJob $role 'init' $null $null $true
        RoleJob $role 'init' $null $null $false
        RoleJob $role 'request' $null $null $true
        RoleJob $role 'request' $null $null $false
        $base=Join-Path $root $(if($role -eq 'gateway'){'gateway\state\ControlPlane'}else{'l4\state'})
        $exchange=Join-Path $base 'license-exchange'
        $key=Join-Path $base 'commercial-license\installation.key'
        $keyHashes[$role]=(Get-FileHash -LiteralPath $key -Algorithm SHA256).Hash
        $envelope=Join-Path $fixture "$role.lic"
        Invoke-Dotnet @($dll,'--ci-adc-fleet-license',$keys,(Join-Path $exchange 'activation.gcr'),$envelope,'dc')
        $licenses[$role]=$envelope
        $pin=(Get-FileHash -LiteralPath $envelope -Algorithm SHA256).Hash
        $destination=Join-Path $exchange 'activation.lic'
        $null=& $setup stage "$role.lic" $envelope ('0'*64)
        Must ($LASTEXITCODE -eq 78 -and -not (Test-Path -LiteralPath $destination)) 'Wrong role staging digest published input'
        $stageOutput=@(& $setup stage "$role.lic" $envelope $pin)
        Must ($LASTEXITCODE -eq 0 -and $stageOutput -ccontains 'ADC_WINDOWS_AUTHORITY_OPERATION_COMPLETE stage') 'Signed Setup role staging failed'
        $stagedAcl=Get-Acl -LiteralPath $destination
        $serviceName=if($role -eq 'gateway'){'GatewayCoreYarp'}else{'GatewayCoreL4'}
        $roleSid=([Security.Principal.NTAccount]::new('NT SERVICE\'+$serviceName)).Translate([Security.Principal.SecurityIdentifier]).Value
        Must ($stagedAcl.AreAccessRulesProtected -and $stagedAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-32-544') 'Role staging DACL is not protected'
        $roleRules=@($stagedAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {$_.IdentityReference.Value -eq $roleSid})
        Must ($roleRules.Count -eq 1 -and $roleRules[0].AccessControlType -eq 'Allow' -and (($roleRules[0].FileSystemRights -band [Security.AccessControl.FileSystemRights]::Write) -eq 0)) 'Role staging input must be read-only to its service'
        foreach($rule in $stagedAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
            Must ($rule.IdentityReference.Value -in @('S-1-5-18','S-1-5-32-544',$roleSid)) 'Unexpected staging principal'
        }
        $null=& $setup stage "$role.lic" $envelope $pin
        Must ($LASTEXITCODE -eq 78 -and (Get-FileHash -LiteralPath $destination).Hash -ceq $pin) 'Repeated role staging changed input'
        RoleJob $role 'import' $pin ('F'*64) $false
        RoleJob $role 'verify' $null $scope $false
        RoleJob $role 'import' ('0'*64) $scope $false
        RoleJob $role 'import' $pin $scope $true
        RoleJob $role 'verify' $null $scope $true
        RoleJob $role 'verify' $null $scope $true
        Must ((Get-FileHash -LiteralPath $key -Algorithm SHA256).Hash -eq $keyHashes[$role]) 'DPAPI identity changed across real SCM starts'
    }
    Must ($keyHashes.gateway -ne $keyHashes.l4) 'Shared DPAPI key'
    foreach($role in @('gateway','l4')){
        $other=if($role -eq 'gateway'){'l4'}else{'gateway'}
        $base=Join-Path $root $(if($role -eq 'gateway'){'gateway\state\ControlPlane'}else{'l4\state'})
        $envelope=$licenses[$other]
        Copy-Item -LiteralPath $envelope -Destination (Join-Path $base 'license-exchange\activation.lic') -Force
        RoleJob $role 'import' ((Get-FileHash $envelope).Hash) $scope $false
        RoleJob $role 'verify' $null $scope $true
        $state=Join-Path $root "$role\state"
        $receipt=Get-ChildItem -LiteralPath $state -Filter 'license-job-*.json' | Select-Object -First 1
        $original=(Get-FileHash $receipt.FullName).Hash
        $row=Get-Content $receipt.FullName -Raw | ConvertFrom-Json
        $job=Join-Path $root "$role\config\license-job.json"
        $doc=@{command='verify';nonce=$row.nonce;pin=$null;scope=$scope}|ConvertTo-Json -Compress
        [IO.File]::WriteAllText($job,$doc,[Text.UTF8Encoding]::new($false))
        $acl=Get-Acl $job;$acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'));Set-Acl $job $acl
        $name=if($role -eq 'gateway'){'GatewayCoreYarp'}else{'GatewayCoreL4'}
        try{
            Set-Service $name -StartupType Manual
            try{Start-Service $name -ErrorAction Stop}catch{}
            (Get-Service $name).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(35))
        }finally{
            Set-Service $name -StartupType Disabled
            if((Get-Service $name).Status -ne 'Stopped'){Stop-Service $name}
        }
        Must ((Get-FileHash $receipt.FullName).Hash -eq $original) 'Replay modified prior receipt'
        Must ((Get-Service $name).Status -eq 'Stopped') 'Replay service still running'
        Remove-Item $job
    }
    # Valid role allocations do not authorize the independent controller.
    $policy=Join-Path $root 'controller\uncommissioned-policy.json'
    [IO.File]::WriteAllText($policy,'{}',[Text.UTF8Encoding]::new($false))
    $policyPin=(Get-FileHash -LiteralPath $policy -Algorithm SHA256).Hash
    function RefuseFinalization($vPin,$tPin,$pPin,$message){
        $params=@{Finalize=$true;SourceCommit=$env:GITHUB_SHA;ReleaseVerifier=$verifier;VerifierSha256=$vPin;
            ReleaseTrust=$trust;ReleaseTrustSha256=$tPin;Policy=$policy;PolicySha256=$pPin}
        $refused=$false
        try{& .\ops\adc\Install-CommercialWindows.ps1 @params}catch{
            if($_.Exception.Message -ne $message){throw}
            $refused=$true
        }
        Must $refused 'Unapproved finalization accepted'
        foreach($name in $names){
            $service=Get-CimInstance Win32_Service -Filter "Name='$name'"
            Must ($service.State -eq 'Stopped' -and $service.StartMode -eq 'Disabled' -and $service.ProcessId -eq 0) 'Refused finalization changed service'
        }
        Must (-not (Test-Path (Join-Path $root 'controller\commercial-license'))) 'Refused finalization created controller identity'
        Must (@(Get-ChildItem -LiteralPath (Join-Path $root 'controller\journal') -Force).Count -eq 0) 'Refused finalization created activation receipt'
        Must ((Get-FileHash -LiteralPath $installedManifest).Hash -eq $installedPin) 'Refused finalization modified installed manifest'
    }
    RefuseFinalization ('0'*64) $trustPin $policyPin 'Independent release authority digest mismatch'
    RefuseFinalization $verifierPin ('0'*64) $policyPin 'Independent release authority digest mismatch'
    RefuseFinalization $verifierPin $trustPin ('0'*64) 'Independent activation policy digest mismatch'
    RefuseFinalization $verifierPin $trustPin $policyPin 'Licensed finalization refused or incomplete'
    foreach($role in @('gateway','l4')){
        RoleJob $role 'verify' $null $scope $true
        $base=Join-Path $root $(if($role -eq 'gateway'){'gateway\state\ControlPlane'}else{'l4\state'})
        Must ((Get-FileHash -LiteralPath (Join-Path $base 'commercial-license\installation.key')).Hash -eq $keyHashes[$role]) 'Finalization refusal changed DPAPI identity'
    }
    Write-Output 'ADC_WINDOWS_SIGNED_FINALIZATION_REFUSALS_PASS'
    # Commission a third independent DPAPI identity under the permanent
    # elevated controller account and prove the exact signed site scope.
    $controller=Join-Path $root 'controller'
    $gatewayExe=Join-Path $install 'gateway\GatewayCoreYarp.exe'
    function Controller([string[]]$Arguments,[int]$Code,[string]$Marker){
        $observed=@(& $gatewayExe --adc-controller @Arguments)
        Must ($LASTEXITCODE -eq $Code) 'Unexpected Windows controller result'
        if($Marker){Must ($observed -ccontains $Marker) 'Missing Windows controller evidence'}
    }
    function SetupAuthority([string[]]$Arguments,[int]$Code,[string]$Marker){
        Must ((Get-FileHash -LiteralPath $setup).Hash -ceq $env:GC_ADC_SIGNED_SETUP_SHA256) 'Signed setup digest changed'
        $observed=@(& $setup authority @Arguments)
        Must ($LASTEXITCODE -eq $Code) 'Unexpected signed Setup authority result'
        if($Marker){Must ($observed -ccontains $Marker) 'Missing signed Setup authority evidence'}
    }
    SetupAuthority @('prepare') 0 'ADC_WINDOWS_AUTHORITY_OPERATION_COMPLETE prepare'
    SetupAuthority @('license-init') 0 'ADC_WINDOWS_AUTHORITY_OPERATION_COMPLETE license-init'
    SetupAuthority @('license-init') 78 $null
    SetupAuthority @('license-request') 0 'ADC_WINDOWS_AUTHORITY_OPERATION_COMPLETE license-request'
    $controllerKey=Join-Path $controller 'commercial-license\installation.key'
    $controllerHash=(Get-FileHash -LiteralPath $controllerKey).Hash
    Must ($controllerHash -ne $keyHashes.gateway -and $controllerHash -ne $keyHashes.l4) 'Controller reused role identity'
    $staging=Join-Path $controller 'authority-import'
    $allocation=Join-Path $fixture 'external-controller.lic'
    Invoke-Dotnet @($dll,'--ci-adc-fleet-license',$keys,(Join-Path $staging 'controller.gcr'),$allocation,'dc')
    $allocationPin=(Get-FileHash -LiteralPath $allocation).Hash
    $destination=Join-Path $staging 'controller.lic'
    $unprotected=Join-Path $fixture 'exposed-fixture.lic'
    Copy-Item -LiteralPath $allocation -Destination $unprotected
    $exposedAcl=Get-Acl -LiteralPath $unprotected
    $exposedAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-1-0'),'Read','Allow'))
    Set-Acl -LiteralPath $unprotected -AclObject $exposedAcl
    $null=& $setup stage controller.lic $unprotected $allocationPin
    Must ($LASTEXITCODE -eq 78 -and -not (Test-Path -LiteralPath $destination)) 'Exposed external staging file accepted'
    Remove-Item -LiteralPath $unprotected -Force
    $null=& $setup stage 'unapproved.lic' $allocation $allocationPin
    Must ($LASTEXITCODE -eq 78 -and -not (Test-Path -LiteralPath $destination)) 'Unknown staging item accepted'
    $null=& $setup stage controller.lic $allocation ('0'*64)
    Must ($LASTEXITCODE -eq 78 -and -not (Test-Path -LiteralPath $destination)) 'Wrong staging pin published license'
    $out=@(& $setup stage controller.lic $allocation $allocationPin)
    Must ($LASTEXITCODE -eq 0 -and $out -ccontains 'ADC_WINDOWS_AUTHORITY_OPERATION_COMPLETE stage') 'Protected external license staging failed'
    $null=& $setup stage controller.lic $allocation $allocationPin
    Must ($LASTEXITCODE -eq 78 -and (Get-FileHash -LiteralPath $destination).Hash -ceq $allocationPin) 'Repeated staging changed license'
    Write-Output 'ADC_WINDOWS_SIGNED_PROTECTED_EXTERNAL_STAGING_PASS'
    SetupAuthority @('license-import',('0'*64)) 78 $null
    SetupAuthority @('license-scope') 78 $null
    SetupAuthority @('license-import',$allocationPin) 0 'ADC_WINDOWS_AUTHORITY_OPERATION_COMPLETE license-import'
    SetupAuthority @('license-scope') 0 ('ADC_CONTROLLER_LICENSE_SCOPE '+$scope)
    $roleScript=(Resolve-Path -LiteralPath '.\ops\adc\Invoke-RoleLicense.ps1').Path
    $roleScriptPin=(Get-FileHash -LiteralPath $roleScript).Hash
    function BindScope($approved,$scriptPin,$message){
        $params=@{BindScope=$true;SourceCommit=$env:GITHUB_SHA;ReleaseVerifier=$verifier;VerifierSha256=$verifierPin;
            ReleaseTrust=$trust;ReleaseTrustSha256=$trustPin;ExpectedScope=$approved;RoleLicenseScript=$roleScript;RoleLicenseSha256=$scriptPin}
        $ok=$false
        try{
            $output=@(& .\ops\adc\Install-CommercialWindows.ps1 @params)
            Must ($output -ccontains ('ADC_WINDOWS_LICENSE_SCOPE_BOUND '+$scope)) 'Missing scope binding evidence'
            $ok=$true
        }catch{if(-not $message -or $_.Exception.Message -ne $message){throw}}
        Must ($ok -eq (-not $message)) 'Unexpected scope binding result'
        foreach($name in $names){
            $s=Get-CimInstance Win32_Service -Filter "Name='$name'"
            Must ($s.State -eq 'Stopped' -and $s.StartMode -eq 'Disabled' -and $s.ProcessId -eq 0) 'Scope binding activated traffic'
            $values=@((Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name" -Name Environment).Environment)
            $matches=@($values|Where-Object {$_ -like 'GATEWAYCORE_ADC_LICENSE_SCOPE=*'})
            if($ok){Must ($matches.Count -eq 1 -and $matches[0] -ceq "GATEWAYCORE_ADC_LICENSE_SCOPE=$scope") 'Exact scope binding absent'}
            else{Must ($matches.Count -eq 0) 'Refused scope binding changed service'}
        }
    }
    BindScope ('F'*64) $roleScriptPin 'Independent controller license scope mismatch'
    BindScope $scope ('0'*64) 'Independent release authority digest mismatch'
    foreach($role in @('gateway','l4')){
        $out=@(& $setup role $role verify ('F'*64))
        Must ($LASTEXITCODE -eq 78) 'Wrong scope accepted by signed Setup role verification'
        $out=@(& $setup role $role verify $scope)
        Must ($LASTEXITCODE -eq 0 -and $out -ccontains ('ADC_WINDOWS_AUTHORITY_OPERATION_COMPLETE role-verify '+$role)) 'Signed Setup role verification failed'
    }
    $out=@(& $setup bind-scope $scope)
    Must ($LASTEXITCODE -eq 0 -and $out -ccontains ('ADC_WINDOWS_LICENSE_SCOPE_BOUND '+$scope)) 'Signed Setup scope binding failed'
    BindScope $scope $roleScriptPin $null
    Must ((Get-FileHash -LiteralPath $controllerKey).Hash -eq $controllerHash) 'Controller DPAPI identity changed'
    Controller @('verify') 78 $null # still refuses without independently imported quorum
    Write-Output 'ADC_WINDOWS_THREE_INDEPENDENT_LICENSE_IDENTITIES_AND_SCOPE_PASS'
    Invoke-Dotnet @('build','control-center/tests/FleetConfigSignatureTests/FleetConfigSignatureTests.csproj','-c','Release')
    $env:GC_ADC_FINALIZER=(Resolve-Path -LiteralPath '.\ops\adc\Install-CommercialWindows.ps1').Path
    $env:GC_ADC_FINALIZER_SOURCE=$env:GITHUB_SHA
    $env:GC_ADC_FINALIZER_VERIFIER=$verifier
    $env:GC_ADC_FINALIZER_VERIFIER_PIN=$verifierPin
    $env:GC_ADC_FINALIZER_TRUST=$trust
    $env:GC_ADC_FINALIZER_TRUST_PIN=$trustPin
    [IO.File]::WriteAllText((Join-Path $fixture 'verifier.sha256'),$verifierPin)
    [IO.File]::WriteAllText((Join-Path $fixture 'release.sha256'),$trustPin)
    & python .\tests\AdcNative\windows_controller_quorum.py $fixture $scope
    Must ($LASTEXITCODE -eq 0) 'Real Windows controller quorum acceptance failed'
    if($baselineOnly){
        & $verifier verify-installed-adc $install $previousSource $trust $trustPin
        Must ($LASTEXITCODE -eq 0) 'Pinned previous inventory not verified'
        Write-Output ('ADC_SIGNED_WINDOWS_PREVIOUS_BASELINE_ACCEPTANCE_PASS '+$previousSource)
    }
    elseif(-not $twoVersion){Controller @('verify') 78 $null} # previous-source verifier must not inspect upgraded target
    else{
        & $verifier verify-installed-adc $install $targetSource $trust $trustPin
        Must ($LASTEXITCODE -eq 0) 'Final target inventory not verified'
    }
    if(-not $baselineOnly){Write-Output 'ADC_SIGNED_WINDOWS_SCM_DPAPI_ACCEPTANCE_PASS'}
 }finally{
    $env:GITHUB_SHA=$targetSource
    if($twoVersion -and (Test-Path -LiteralPath $previousWorktree)){
        & git worktree remove --force $previousWorktree
    }
    foreach($name in $names){
        if(Get-Service $name -ErrorAction SilentlyContinue){
            Set-Service $name -StartupType Disabled
            if((Get-Service $name).Status -ne 'Stopped'){Stop-Service $name}
            & sc.exe delete $name | Out-Null
            if($LASTEXITCODE -ne 0){throw 'Fixture service deletion failed'}
        }
    }
    $cleanup=@($root,$install,$fixture)
    if($twoVersion){
        $parent=Split-Path -Parent $install
        $cleanup+=@( (Join-Path $parent ('.adc-exchange-'+$targetSource)), (Join-Path $parent ('.adc-exchange-holding-'+$targetSource)) )
    }
    foreach($path in $cleanup){
        $deadline=[DateTime]::UtcNow.AddSeconds(30)
        while(Test-Path -LiteralPath $path){
            try{Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction Stop}catch{
                $cause=$_.Exception
                while($cause.InnerException){$cause=$cause.InnerException}
                if($cause -isnot [IO.IOException] -or [DateTime]::UtcNow -ge $deadline){throw}
                Start-Sleep -Milliseconds 250
            }
            if([DateTime]::UtcNow -ge $deadline -and (Test-Path -LiteralPath $path)){throw 'Fixture cleanup unconfirmed'}
        }
    }
}
