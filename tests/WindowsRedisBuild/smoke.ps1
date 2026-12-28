# Native Windows parent for the staged MSYS2 Redis source-build smoke.
# The caller generates disposable TLS material and an ACL in a private work directory.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string] $Stage,
    [Parameter(Mandatory)][string] $Work,
    [Parameter(Mandatory)][string] $VersionEvidence
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$credential = $env:REDIS_BUILD_PROBE_CREDENTIAL
if ($credential -notmatch '^[0-9a-f]{48}$') { throw 'Missing disposable probe credential' }
Remove-Item Env:REDIS_BUILD_PROBE_CREDENTIAL
$server = $null
$serverOut = $null
$serverErr = $null

function Start-ProbeProcess {
    param([string] $Executable, [string[]] $Arguments, [string] $Password)
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = Join-Path $Stage $Executable
    # All arguments are fixed literals or native file paths; Windows filenames
    # cannot contain a double quote. None of these arguments ends in a slash.
    foreach ($argument in $Arguments) {
        if ($argument.Contains('"') -or $argument.EndsWith('\')) {
            throw 'Unexpected native argument format'
        }
    }
    $info.Arguments = (($Arguments | ForEach-Object { '"' + $_ + '"' }) -join ' ')
    $info.WorkingDirectory = $Work
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.CreateNoWindow = $true
    # Prevent an unstaged toolchain DLL from silently satisfying an import.
    $info.EnvironmentVariables['PATH'] = "$Stage;$env:SystemRoot\System32;$env:SystemRoot"
    $info.EnvironmentVariables.Remove('REDISCLI_AUTH')
    if ($Password) { $info.EnvironmentVariables['REDISCLI_AUTH'] = $Password }
    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $info
    if (-not $process.Start()) { throw "Could not start $Executable" }
    return $process
}

function Invoke-ProbeProcess {
    param([string] $Executable, [string[]] $Arguments, [string] $Password)
    $process = Start-ProbeProcess -Executable $Executable -Arguments $Arguments -Password $Password
    try {
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        $timedOut = -not $process.WaitForExit(5000)
        if ($timedOut) {
            $process.Kill()
            if (-not $process.WaitForExit(5000)) { throw "Could not stop $Executable" }
        }
        return [pscustomobject]@{
            Code = $process.ExitCode
            TimedOut = $timedOut
            Out = $stdout.GetAwaiter().GetResult().Trim()
            Err = $stderr.GetAwaiter().GetResult().Trim()
        }
    } finally {
        if (-not $process.HasExited) { $process.Kill() }
        $process.Dispose()
    }
}

function Assert-Response {
    param($Result, [string] $Expected, [string] $Label)
    if ($Result.TimedOut -or $Result.Code -ne 0 -or $Result.Out -cne $Expected) {
        throw "$Label failed (native exit code $($Result.Code), timeout $($Result.TimedOut))"
    }
}

try {
    # Check the Windows loader before creating the server. Exit codes such as
    # STATUS_DLL_NOT_FOUND and STATUS_ENTRYPOINT_NOT_FOUND remain distinguishable.
    $version = Invoke-ProbeProcess -Executable 'redis-server.exe' -Arguments @('--version')
    if ($version.TimedOut -or $version.Code -ne 0 -or $version.Out -notmatch '^Redis server v=7\.2\.17\b') {
        throw "Staged redis-server version probe failed (native exit code $($version.Code), timeout $($version.TimedOut))"
    }
    $clientVersion = Invoke-ProbeProcess -Executable 'redis-cli.exe' -Arguments @('--version')
    if ($clientVersion.TimedOut -or $clientVersion.Code -ne 0 -or $clientVersion.Out -notmatch '^redis-cli 7\.2\.17\b') {
        throw "Staged redis-cli version probe failed (native exit code $($clientVersion.Code), timeout $($clientVersion.TimedOut))"
    }
    Set-Content -LiteralPath $VersionEvidence -Value $version.Out -Encoding ASCII
    # The process starts in $Work. Redis is an MSYS/POSIX binary: a native
    # drive path is not recognized by its absolute-path resolver. Relative
    # paths also avoid reliance on the relocated runtime's mount table.
    $server = Start-ProbeProcess -Executable 'redis-server.exe' -Arguments @('redis.conf')
    $serverOut = $server.StandardOutput.ReadToEndAsync()
    $serverErr = $server.StandardError.ReadToEndAsync()
    $tls = @('--tls', '--cacert', 'ca.crt', '-h', '127.0.0.1', '-p', '16379', '--user', 'fixture', '--raw')
    $ready = $false
    $deadline = [DateTime]::UtcNow.AddSeconds(40)
    while ([DateTime]::UtcNow -lt $deadline) {
        if ($server.HasExited) { throw "Redis exited before TLS readiness (native exit code $($server.ExitCode))" }
        $pong = Invoke-ProbeProcess -Executable 'redis-cli.exe' -Arguments ($tls + 'PING') -Password $credential
        if (-not $pong.TimedOut -and $pong.Code -eq 0 -and $pong.Out -ceq 'PONG') {
            $ready = $true
            break
        }
        Start-Sleep -Seconds 1
    }
    if (-not $ready) { throw 'Redis TLS readiness timed out' }
    Assert-Response (Invoke-ProbeProcess -Executable 'redis-cli.exe' -Arguments ($tls + @('SET', 'build-probe', 'verified')) -Password $credential) 'OK' 'TLS SET'
    Assert-Response (Invoke-ProbeProcess -Executable 'redis-cli.exe' -Arguments ($tls + @('GET', 'build-probe')) -Password $credential) 'verified' 'TLS GET'
    $wrong = Invoke-ProbeProcess -Executable 'redis-cli.exe' -Arguments ($tls + 'PING') -Password 'wrong-fixture-password'
    if ($wrong.TimedOut -or ($wrong.Out + $wrong.Err) -notmatch 'WRONGPASS|NOAUTH') {
        throw 'Missing authenticated refusal evidence'
    }
    $plain = Invoke-ProbeProcess -Executable 'redis-cli.exe' -Arguments @('-h', '127.0.0.1', '-p', '16379', '--raw', 'PING')
    if ($plain.Out -ceq 'PONG') { throw 'Plaintext Redis unexpectedly responded' }
    if ($server.HasExited) { throw 'Redis exited during TLS acceptance' }
} catch {
    if ($server -and -not $server.HasExited) {
        $server.Kill()
        [void] $server.WaitForExit(5000)
    }
    if ($server -and $server.HasExited -and $serverOut -and $serverErr) {
        # Only bounded, redacted startup output; never print the ACL secret.
        $diagnostics = ($serverOut.GetAwaiter().GetResult() + "`n" + $serverErr.GetAwaiter().GetResult()) -replace [regex]::Escape($credential), '[REDACTED]'
        ($diagnostics -split "`r?`n" | Select-Object -Last 30) | ForEach-Object { Write-Host $_ }
    }
    throw
} finally {
    if ($server) {
        if (-not $server.HasExited) {
            $server.Kill()
            if (-not $server.WaitForExit(5000)) { throw 'Could not stop disposable Redis process' }
        }
        $server.Dispose()
    }
}
