#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Setup,
    [Parameter(Mandatory)][ValidatePattern('^[A-F0-9]{64}$')][string]$ApprovedSha256,
    [Parameter(Mandatory)][ValidatePattern('^[A-F0-9]{64}$')][string]$PublisherCertificateSha256
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$path=[IO.Path]::GetFullPath($Setup)
if($Setup -notmatch '^[A-Za-z]:\\' -or $path -cne $Setup -or [IO.Path]::GetExtension($path) -ine '.exe'){throw 'Canonical local Setup EXE required'}
for($p=$path;$p;){
    $entry=Get-Item -LiteralPath $p -Force
    if($entry.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked Setup path refused'}
    $next=Split-Path -Parent $p
    if(-not $next -or $next -eq $p){break}
    $p=$next
}
# Keep a read handle denying mutation or deletion during both checks.
$handle=[IO.File]::Open($path,'Open','Read','Read')
try{
    if((Get-FileHash -InputStream $handle -Algorithm SHA256).Hash -cne $ApprovedSha256){throw 'Independent Setup digest mismatch'}
    $signature=Get-AuthenticodeSignature -LiteralPath $path
    if($signature.Status -ne 'Valid' -or -not $signature.SignerCertificate){throw 'Setup Authenticode validation refused'}
    $sha=[Security.Cryptography.SHA256]::Create()
    try{$fingerprint=([BitConverter]::ToString($sha.ComputeHash($signature.SignerCertificate.RawData))).Replace('-','')}finally{$sha.Dispose()}
    if($fingerprint -cne $PublisherCertificateSha256){throw 'Independent publisher certificate mismatch'}
    if(-not $signature.TimeStamperCertificate){throw 'Production Setup requires trusted Authenticode timestamp'}
    $handle.Position=0
    if((Get-FileHash -InputStream $handle -Algorithm SHA256).Hash -cne $ApprovedSha256){throw 'Setup bytes changed during verification'}
}finally{$handle.Dispose()}
Write-Output ('ADC_PRODUCTION_SETUP_SIGNATURE_VERIFIED '+$ApprovedSha256)
