#Requires -Version 5.1
# Run only in the separately authorized signing environment. No key import,
# PFX/password argument, CI test-key fallback, repository secret or upload.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$UnsignedSetup,
    [Parameter(Mandatory)][ValidatePattern('^[A-F0-9]{64}$')][string]$ApprovedUnsignedSha256,
    [Parameter(Mandatory)][ValidatePattern('^[A-F0-9]{64}$')][string]$PublisherCertificateSha256,
    [Parameter(Mandatory)][string]$TimestampServer,
    [Parameter(Mandatory)][string]$Output
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$uri=$null
if(-not [Uri]::TryCreate($TimestampServer,[UriKind]::Absolute,[ref]$uri) -or $uri.Scheme -ne 'https' -or $uri.UserInfo -or $uri.Fragment){throw 'Explicit authorized HTTPS timestamp server required'}
function Canonical([string]$Path,[bool]$Existing){
    $full=[IO.Path]::GetFullPath($Path)
    if($Path -notmatch '^[A-Za-z]:\\' -or $full -cne $Path -or [IO.Path]::GetExtension($full) -ine '.exe'){throw 'Canonical local EXE required'}
    if($Existing -ne [bool](Test-Path -LiteralPath $full)){throw 'Unexpected signing input or output existence'}
    for($p=$(if($Existing){$full}else{Split-Path -Parent $full});$p;){
        $item=Get-Item -LiteralPath $p -Force
        if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked signing path refused'}
        $next=Split-Path -Parent $p
        if(-not $next -or $next -eq $p){break}
        $p=$next
    }
    return $full
}
$inputPath=Canonical $UnsignedSetup $true
$outputPath=Canonical $Output $false
$parent=Split-Path -Parent $outputPath
$operator=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$trusted=@('S-1-5-18','S-1-5-32-544',$operator)
$acl=Get-Acl -LiteralPath $parent
if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted){throw 'Untrusted signing output owner'}
foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
    if($rule.AccessControlType -ne 'Allow' -or $rule.IdentityReference.Value -notin $trusted){throw 'Signing output directory must be private'}
}
$sha=[Security.Cryptography.SHA256]::Create()
try{
    $certs=@(Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Where-Object {
        $fingerprint=([BitConverter]::ToString($sha.ComputeHash($_.RawData))).Replace('-','')
        $fingerprint -ceq $PublisherCertificateSha256 -and $_.HasPrivateKey -and $_.NotBefore -le (Get-Date) -and $_.NotAfter -gt (Get-Date)
    })
}finally{$sha.Dispose()}
if($certs.Count -ne 1){throw 'Exactly one independently approved current code-signing identity required'}
if((Get-AuthenticodeSignature -LiteralPath $inputPath).Status -ne 'NotSigned'){throw 'Expected unsigned release input'}
$temp=Join-Path $parent ('.adc-sign-'+[Guid]::NewGuid().ToString('N')+'.exe')
$owned=$false
try{
    $inputFile=[IO.File]::Open($inputPath,'Open','Read','Read')
    try{
        if((Get-FileHash -InputStream $inputFile -Algorithm SHA256).Hash -cne $ApprovedUnsignedSha256){throw 'Independent unsigned Setup digest mismatch'}
        $inputFile.Position=0
        $destination=[IO.File]::Open($temp,'CreateNew','Write','None');$owned=$true
        try{$inputFile.CopyTo($destination);$destination.Flush($true)}finally{$destination.Dispose()}
    }finally{$inputFile.Dispose()}
    if((Get-FileHash -LiteralPath $temp -Algorithm SHA256).Hash -cne $ApprovedUnsignedSha256 -or
        (Get-AuthenticodeSignature -LiteralPath $temp).Status -ne 'NotSigned'){throw 'Unsigned signing candidate differs'}
    $signature=Set-AuthenticodeSignature -LiteralPath $temp -Certificate $certs[0] -HashAlgorithm SHA256 -TimestampServer $TimestampServer -IncludeChain NotRoot
    if($signature.Status -ne 'Valid' -or -not $signature.TimeStamperCertificate){throw 'Production Authenticode signing or timestamp failed'}
    $signedPin=(Get-FileHash -LiteralPath $temp -Algorithm SHA256).Hash
    & (Join-Path $PSScriptRoot 'Verify-CommercialSetup.ps1') -Setup $temp -ApprovedSha256 $signedPin -PublisherCertificateSha256 $PublisherCertificateSha256 | Out-Null
    [IO.File]::Move($temp,$outputPath);$owned=$false
    & (Join-Path $PSScriptRoot 'Verify-CommercialSetup.ps1') -Setup $outputPath -ApprovedSha256 $signedPin -PublisherCertificateSha256 $PublisherCertificateSha256 | Out-Null
    # Receipt is a handoff for independent release approval, not authorization
    # to publish or deploy, and does not contain private signing material.
    [ordered]@{schema=1;unsignedSha256=$ApprovedUnsignedSha256;signedSha256=$signedPin;publisherCertificateSha256=$PublisherCertificateSha256}|ConvertTo-Json -Compress
}finally{if($owned){Remove-Item -LiteralPath $temp -Force -ErrorAction Stop}}
