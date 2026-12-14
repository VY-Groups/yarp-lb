#Requires -Version 5.1
$ErrorActionPreference='Stop'
# Parse without executing or mutating any service or protected state.
if($PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1){
    throw 'Windows PowerShell 5.1 required for installer syntax acceptance'
}
$repo=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$files=@(Get-ChildItem -LiteralPath (Join-Path $repo 'ops\adc') -Filter '*.ps1' -File -Recurse)
$files+=@(Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.ps1' -File -Recurse)
if($files.Count -eq 0){throw 'No Windows installer scripts found'}
foreach($file in $files){
    $tokens=$null
    $errors=$null
    $null=[System.Management.Automation.Language.Parser]::ParseFile($file.FullName,[ref]$tokens,[ref]$errors)
    if($errors.Count -gt 0){
        foreach($problem in $errors){
            Write-Host ($file.Name+':'+$problem.Extent.StartLineNumber+': '+$problem.Message)
        }
        throw 'Windows PowerShell installer syntax acceptance failed'
    }
}
Write-Output 'ADC_WINDOWS_POWERSHELL_51_SYNTAX_PASS'
