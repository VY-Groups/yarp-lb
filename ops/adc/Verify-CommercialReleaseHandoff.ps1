#Requires -Version 5.1
#Requires -RunAsAdministrator
# Independently authenticate this script and Verify-CommercialSetup.ps1
# before running. All approved pins come from release authorization, not
# from the executable or its untrusted signing receipt.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Setup,
    [Parameter(Mandatory)][string]$SigningReceipt,
    [Parameter(Mandatory)][ValidatePattern('^[A-F0-9]{64}$')][string]$ApprovedReceiptSha256,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$')][string]$ApprovedSource,
    [Parameter(Mandatory)][ValidatePattern('^[A-F0-9]{64}$')][string]$ApprovedUnsignedSha256,
    [Parameter(Mandatory)][ValidatePattern('^[A-F0-9]{64}$')][string]$ApprovedSignedSha256,
    [Parameter(Mandatory)][ValidatePattern('^[A-F0-9]{64}$')][string]$PublisherCertificateSha256,
    [Parameter(Mandatory)][ValidatePattern('^[A-F0-9]{64}$')][string]$ApprovedVerifierSha256,
    [Parameter(Mandatory)][ValidatePattern('^[A-F0-9]{64}$')][string]$ApprovedTrustSha256
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
# Validate literal canonical local files before opening them. No private key,
# service startup, commissioning, deployment, or production publishing.
function LocalFile([string]$Path,[string]$Extension){
    $full=[IO.Path]::GetFullPath($Path)
    if($Path -notmatch '^[A-Za-z]:\\' -or $full -cne $Path -or [IO.Path]::GetExtension($full) -ine $Extension){throw 'Canonical local release handoff file required'}
    for($p=$full;$p;){
        $item=Get-Item -LiteralPath $p -Force
        if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked release handoff path refused'}
        $next=Split-Path -Parent $p
        if(-not $next -or $next -eq $p){break}
        $p=$next
    }
    return $full
}
$receiptPath=LocalFile $SigningReceipt '.json'
$setupPath=LocalFile $Setup '.exe'
$receiptFile=[IO.File]::Open($receiptPath,'Open','Read','Read')
try{
    if($receiptFile.Length -lt 1 -or $receiptFile.Length -gt 8192){throw 'Signing receipt size refused'}
    if((Get-FileHash -InputStream $receiptFile -Algorithm SHA256).Hash -cne $ApprovedReceiptSha256){throw 'Independent signing receipt digest mismatch'}
    $receiptFile.Position=0
    $reader=[IO.StreamReader]::new($receiptFile,[Text.UTF8Encoding]::new($false,$true),$true,1024,$true)
    try{$row=$reader.ReadToEnd()|ConvertFrom-Json}finally{$reader.Dispose()}
    if($null -eq $row -or $row -is [array] -or
        @($row.PSObject.Properties.Name).Count -ne 4 -or
        @($row.PSObject.Properties.Name|Where-Object{$_ -cnotin @('schema','unsignedSha256','signedSha256','publisherCertificateSha256')}).Count -ne 0 -or
        $row.schema -ne 1 -or
        $row.unsignedSha256 -cne $ApprovedUnsignedSha256 -or
        $row.signedSha256 -cne $ApprovedSignedSha256 -or
        $row.publisherCertificateSha256 -cne $PublisherCertificateSha256){throw 'Signing receipt does not match independent approval'}
    # A read handle denies byte replacement during signature inspection
    # and the non-installing embedded signed payload verification.
    $exe=[IO.File]::Open($setupPath,'Open','Read','Read')
    try{
        $verified=@(& (Join-Path $PSScriptRoot 'Verify-CommercialSetup.ps1') -Setup $setupPath -ApprovedSha256 $ApprovedSignedSha256 -PublisherCertificateSha256 $PublisherCertificateSha256)
        if($verified.Count -ne 1 -or $verified[0] -cne ('ADC_PRODUCTION_SETUP_SIGNATURE_VERIFIED '+$ApprovedSignedSha256)){throw 'Exact production signature evidence absent'}
        $output=@(& $setupPath verify-release)
        $expected='ADC_SETUP_EMBEDDED_RELEASE_VERIFIED '+$ApprovedSource+' '+$ApprovedVerifierSha256+' '+$ApprovedTrustSha256
        if($LASTEXITCODE -ne 0 -or $output.Count -ne 1 -or $output[0] -cne $expected){throw 'Embedded signed source or release authority differs from independent approval'}
        $exe.Position=0
        if((Get-FileHash -InputStream $exe -Algorithm SHA256).Hash -cne $ApprovedSignedSha256){throw 'Signed Setup bytes changed'}
        $receiptFile.Position=0
        if((Get-FileHash -InputStream $receiptFile -Algorithm SHA256).Hash -cne $ApprovedReceiptSha256){throw 'Signing receipt bytes changed'}
    }finally{$exe.Dispose()}
}finally{$receiptFile.Dispose()}
# Digest-only evidence. This is not an approval, upload or deployment.
[ordered]@{schema=1;source=$ApprovedSource;unsignedSha256=$ApprovedUnsignedSha256;signedSha256=$ApprovedSignedSha256;publisherCertificateSha256=$PublisherCertificateSha256;verifierSha256=$ApprovedVerifierSha256;trustSha256=$ApprovedTrustSha256;signingReceiptSha256=$ApprovedReceiptSha256}|ConvertTo-Json -Compress
