# Fresh offline ADC virtual service accounts; no service activation.
# Run only after independently verifying and installing the engine payloads.
#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [ValidatePattern('^[a-f0-9]{40}$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramData 'GatewayCoreADC'
$install = Join-Path $env:ProgramFiles 'GatewayCore\ADC'
$gateway = Join-Path $install 'gateway\GatewayCoreYarp.exe'
$l4 = Join-Path $install 'l4\L4Proxy.exe'
$names = @('GatewayCoreYarp','GatewayCoreL4')
$adminSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$systemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$sc = Join-Path $env:SystemRoot 'System32\sc.exe'
function Assert-Ordinary([string]$Path) {
    $current = $Path
    while ($current) {
        $item = Get-Item -LiteralPath $current -Force -ErrorAction SilentlyContinue
        if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Reparse-point path refused'
        }
        $parent = Split-Path -Parent $current
        if (-not $parent -or $parent -eq $current) { break }
        $current = $parent
    }
}
function Invoke-ServiceCommand([string[]]$Arguments) {
    $output = & $sc @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) { throw "Native service operation $($Arguments[0]) failed (exit $LASTEXITCODE): $output" }
}
if (-not ('AdcVirtualServiceAccount' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class AdcVirtualServiceAccount {
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    private static extern IntPtr OpenSCManager(string machine,string database,uint access);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    private static extern IntPtr OpenService(IntPtr manager,string name,uint access);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    private static extern bool ChangeServiceConfig(IntPtr service,uint type,uint start,uint error,
        string binary,string group,IntPtr tag,string dependencies,string account,IntPtr password,string display);
    [DllImport("advapi32.dll", SetLastError=true)]
    private static extern bool CloseServiceHandle(IntPtr handle);
    public static void Assign(string name) {
        if(name!="GatewayCoreYarp" && name!="GatewayCoreL4") throw new ArgumentException("Unexpected service");
        IntPtr manager=OpenSCManager(null,null,1);
        if(manager==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        try {
            IntPtr service=OpenService(manager,name,2);
            if(service==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            try {
                if(!ChangeServiceConfig(service,0xffffffff,0xffffffff,0xffffffff,null,null,IntPtr.Zero,
                    null,@"NT SERVICE\"+name,IntPtr.Zero,null))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
            } finally { CloseServiceHandle(service); }
        } finally { CloseServiceHandle(manager); }
    }
}
'@
}
function New-ProtectedDirectory([string]$Path, [hashtable[]]$Readers = @()) {
    Assert-Ordinary $Path
    if (Test-Path -LiteralPath $Path) { throw 'Existing ADC directory refused' }
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    $acl.SetOwner($adminSid)
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
    foreach ($sid in @($adminSid,$systemSid)) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $sid,'FullControl',$inherit,'None','Allow'))
    }
    foreach ($entry in $Readers) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $entry.Sid,$entry.Rights,$entry.Inherit,'None','Allow'))
    }
    # Windows PowerShell/.NET Framework creates the directory with its DACL.
    [IO.Directory]::CreateDirectory($Path,$acl) | Out-Null
    Assert-Ordinary $Path
    $actual = Get-Acl -LiteralPath $Path
    if (-not $actual.AreAccessRulesProtected) { throw 'ADC DACL not protected' }
    $expected = $acl.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Access)
    $observed = $actual.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Access)
    if ($expected -ne $observed) { throw 'ADC DACL readback differs' }
}
foreach ($path in @($root,$gateway,$l4)) { Assert-Ordinary $path }
if (Test-Path -LiteralPath $root) { throw 'Existing ADC state: reviewed migration required' }
# Elevated fresh-install preflight: do not create a second identity store
# alongside any existing product-family ControlPlane directory.
foreach ($old in Get-ChildItem -LiteralPath $env:ProgramData -Directory -Force) {
    if ($old.Name.EndsWith('Yarp',[StringComparison]::OrdinalIgnoreCase)) {
        Assert-Ordinary $old.FullName
        $oldState=Join-Path $old.FullName 'ControlPlane'
        Assert-Ordinary $oldState
        if (Test-Path -LiteralPath $oldState) { throw 'Existing Gateway state: reviewed migration required' }
    }
}
foreach ($name in $names) {
    if (Get-Service -Name $name -ErrorAction SilentlyContinue) { throw 'Existing service: reviewed migration required' }
}
foreach ($file in @($gateway,$l4)) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw 'Verified engine payload must already be installed' }
}
# Commercial orchestration must supply the independently approved release source.
# Verify both already authenticated/staged payloads before registering services
# or creating ADC state. The ordinary hosted lab path remains separate.
if ($PSBoundParameters.ContainsKey('CommercialSourceCommit')) {
    if ($CommercialSourceCommit -cnotmatch '^[a-f0-9]{40}try {
    # Virtual service accounts are distinct OS SIDs, with no supplied password.
    $config = Join-Path $root 'l4\config\l4.json'
    foreach ($entry in @(
        @{Name=$names[0]; Binary=('"{0}"' -f $gateway)},
        @{Name=$names[1]; Binary=('"{0}" "{1}"' -f $l4,$config)}
    )) {
        # Register disabled first: the virtual account SID is associated
        # with the installed service name. Use the native API-backed cmdlet
        # for the image path so legacy PowerShell quoting cannot strip it.
        New-Service -Name $entry.Name -BinaryPathName $entry.Binary -StartupType Disabled | Out-Null
        $created += $entry.Name
        Invoke-ServiceCommand @('sidtype',$entry.Name,'unrestricted')
        # Virtual accounts have no password. Pass a native NULL pointer,
        # not a shell-encoded empty password (SCM returned ERROR_INVALID_SERVICE_ACCOUNT).
        [AdcVirtualServiceAccount]::Assign($entry.Name)

    }
    $ids = @{}
    foreach ($name in $names) {
        $service = Get-CimInstance Win32_Service -Filter "Name='$name'"
        if ($service.StartName -ne ('NT SERVICE\'+$name) -or $service.StartMode -ne 'Disabled' -or $service.State -ne 'Stopped') {
            throw 'Unexpected registered account or startup state'
        }
        $ids[$name] = ([Security.Principal.NTAccount]::new('NT SERVICE\'+$name)).Translate([Security.Principal.SecurityIdentifier])
    }
    if ($ids[$names[0]].Value -eq $ids[$names[1]].Value) { throw 'Service SID collision' }
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
    $none = [Security.AccessControl.InheritanceFlags]::None
    $g = $ids[$names[0]]; $l = $ids[$names[1]]
    New-ProtectedDirectory $root @(@{Sid=$g;Rights='ReadAndExecute';Inherit=$none},@{Sid=$l;Rights='ReadAndExecute';Inherit=$none})
    New-ProtectedDirectory (Join-Path $root 'controller')
    foreach ($dir in @('journal','backup','candidate','secrets','import')) { New-ProtectedDirectory (Join-Path $root "controller\$dir") }
    New-ProtectedDirectory (Join-Path $root 'shared') @(@{Sid=$g;Rights='ReadAndExecute';Inherit=$inherit},@{Sid=$l;Rights='ReadAndExecute';Inherit=$inherit})
    foreach ($row in @(@{Name='gateway';Sid=$g},@{Name='l4';Sid=$l})) {
        $base = Join-Path $root $row.Name
        New-ProtectedDirectory $base @(@{Sid=$row.Sid;Rights='ReadAndExecute';Inherit=$none})
        New-ProtectedDirectory (Join-Path $base 'config') @(@{Sid=$row.Sid;Rights='ReadAndExecute';Inherit=$inherit})
        New-ProtectedDirectory (Join-Path $base 'secrets') @(@{Sid=$row.Sid;Rights='ReadAndExecute';Inherit=$inherit})
        New-ProtectedDirectory (Join-Path $base 'state') @(@{Sid=$row.Sid;Rights='Modify';Inherit=$inherit})
    }
    # Only fixed service environment; leave both disabled. No credentials
    # are passed in environment variables or on a command line.
    $common=@("GATEWAYCORE_ADC_LISTENER_PLAN_FILE=$(Join-Path $root 'shared\manifest.json')")
    $gatewayEnvironment=$common+@(
        'ASPNETCORE_ENVIRONMENT=Production',
        'GATEWAYCORE_ADC_MANAGED_RUNTIME=1',
        "YARP_CONTROL_PLANE_DIR=$(Join-Path $root 'gateway\state\ControlPlane')",
        "YARP_RUNTIME_CONFIG_PATH=$(Join-Path $root 'gateway\config\appsettings.json')",
        "YARP_LISTENERS_CONFIG_FILE=$(Join-Path $root 'gateway\config\listeners.json')")
    $l4Environment=$common+@(
        'GATEWAYCORE_ADC_MANAGED_RUNTIME=1',
        "GATEWAYCORE_ENGINE_LICENSE_DIR=$(Join-Path $root 'l4\state\commercial-license')")
    foreach ($row in @(@{Name=$names[0];Values=$gatewayEnvironment},@{Name=$names[1];Values=$l4Environment})) {
        $key="HKLM:\SYSTEM\CurrentControlSet\Services\$($row.Name)"
        New-ItemProperty -LiteralPath $key -Name Environment -PropertyType MultiString -Value ([string[]]$row.Values) -Force | Out-Null
        $actual=@((Get-ItemProperty -LiteralPath $key -Name Environment).Environment)
        if (@(Compare-Object $row.Values $actual -SyncWindow 0).Count) { throw 'SCM environment readback differs' }
    }
    Write-Output 'ADC_IDENTITY_STORAGE_PROVISIONED: services registered disabled; no startup'
} catch {
    # Remove only registrations created by this attempt; preserve protected
    # state for review rather than recursively deleting customer data.
    foreach ($name in $created) {
        & $sc delete $name | Out-Null
        if ($LASTEXITCODE -ne 0) { Write-Warning 'Service registration cleanup incomplete' }
    }
    throw
}
)][string]$CommercialSourceCommit
)
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramData 'GatewayCoreADC'
$install = Join-Path $env:ProgramFiles 'GatewayCore\ADC'
$gateway = Join-Path $install 'gateway\GatewayCoreYarp.exe'
$l4 = Join-Path $install 'l4\L4Proxy.exe'
$names = @('GatewayCoreYarp','GatewayCoreL4')
$adminSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$systemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$sc = Join-Path $env:SystemRoot 'System32\sc.exe'
function Assert-Ordinary([string]$Path) {
    $current = $Path
    while ($current) {
        $item = Get-Item -LiteralPath $current -Force -ErrorAction SilentlyContinue
        if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Reparse-point path refused'
        }
        $parent = Split-Path -Parent $current
        if (-not $parent -or $parent -eq $current) { break }
        $current = $parent
    }
}
function Invoke-ServiceCommand([string[]]$Arguments) {
    $output = & $sc @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) { throw "Native service operation $($Arguments[0]) failed (exit $LASTEXITCODE): $output" }
}
if (-not ('AdcVirtualServiceAccount' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class AdcVirtualServiceAccount {
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    private static extern IntPtr OpenSCManager(string machine,string database,uint access);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    private static extern IntPtr OpenService(IntPtr manager,string name,uint access);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    private static extern bool ChangeServiceConfig(IntPtr service,uint type,uint start,uint error,
        string binary,string group,IntPtr tag,string dependencies,string account,IntPtr password,string display);
    [DllImport("advapi32.dll", SetLastError=true)]
    private static extern bool CloseServiceHandle(IntPtr handle);
    public static void Assign(string name) {
        if(name!="GatewayCoreYarp" && name!="GatewayCoreL4") throw new ArgumentException("Unexpected service");
        IntPtr manager=OpenSCManager(null,null,1);
        if(manager==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        try {
            IntPtr service=OpenService(manager,name,2);
            if(service==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            try {
                if(!ChangeServiceConfig(service,0xffffffff,0xffffffff,0xffffffff,null,null,IntPtr.Zero,
                    null,@"NT SERVICE\"+name,IntPtr.Zero,null))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
            } finally { CloseServiceHandle(service); }
        } finally { CloseServiceHandle(manager); }
    }
}
'@
}
function New-ProtectedDirectory([string]$Path, [hashtable[]]$Readers = @()) {
    Assert-Ordinary $Path
    if (Test-Path -LiteralPath $Path) { throw 'Existing ADC directory refused' }
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    $acl.SetOwner($adminSid)
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
    foreach ($sid in @($adminSid,$systemSid)) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $sid,'FullControl',$inherit,'None','Allow'))
    }
    foreach ($entry in $Readers) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $entry.Sid,$entry.Rights,$entry.Inherit,'None','Allow'))
    }
    # Windows PowerShell/.NET Framework creates the directory with its DACL.
    [IO.Directory]::CreateDirectory($Path,$acl) | Out-Null
    Assert-Ordinary $Path
    $actual = Get-Acl -LiteralPath $Path
    if (-not $actual.AreAccessRulesProtected) { throw 'ADC DACL not protected' }
    $expected = $acl.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Access)
    $observed = $actual.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Access)
    if ($expected -ne $observed) { throw 'ADC DACL readback differs' }
}
foreach ($path in @($root,$gateway,$l4)) { Assert-Ordinary $path }
if (Test-Path -LiteralPath $root) { throw 'Existing ADC state: reviewed migration required' }
# Elevated fresh-install preflight: do not create a second identity store
# alongside any existing product-family ControlPlane directory.
foreach ($old in Get-ChildItem -LiteralPath $env:ProgramData -Directory -Force) {
    if ($old.Name.EndsWith('Yarp',[StringComparison]::OrdinalIgnoreCase)) {
        Assert-Ordinary $old.FullName
        $oldState=Join-Path $old.FullName 'ControlPlane'
        Assert-Ordinary $oldState
        if (Test-Path -LiteralPath $oldState) { throw 'Existing Gateway state: reviewed migration required' }
    }
}
foreach ($name in $names) {
    if (Get-Service -Name $name -ErrorAction SilentlyContinue) { throw 'Existing service: reviewed migration required' }
}
foreach ($file in @($gateway,$l4)) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw 'Verified engine payload must already be installed' }
}
$created = @()
try {
    # Virtual service accounts are distinct OS SIDs, with no supplied password.
    $config = Join-Path $root 'l4\config\l4.json'
    foreach ($entry in @(
        @{Name=$names[0]; Binary=('"{0}"' -f $gateway)},
        @{Name=$names[1]; Binary=('"{0}" "{1}"' -f $l4,$config)}
    )) {
        # Register disabled first: the virtual account SID is associated
        # with the installed service name. Use the native API-backed cmdlet
        # for the image path so legacy PowerShell quoting cannot strip it.
        New-Service -Name $entry.Name -BinaryPathName $entry.Binary -StartupType Disabled | Out-Null
        $created += $entry.Name
        Invoke-ServiceCommand @('sidtype',$entry.Name,'unrestricted')
        # Virtual accounts have no password. Pass a native NULL pointer,
        # not a shell-encoded empty password (SCM returned ERROR_INVALID_SERVICE_ACCOUNT).
        [AdcVirtualServiceAccount]::Assign($entry.Name)

    }
    $ids = @{}
    foreach ($name in $names) {
        $service = Get-CimInstance Win32_Service -Filter "Name='$name'"
        if ($service.StartName -ne ('NT SERVICE\'+$name) -or $service.StartMode -ne 'Disabled' -or $service.State -ne 'Stopped') {
            throw 'Unexpected registered account or startup state'
        }
        $ids[$name] = ([Security.Principal.NTAccount]::new('NT SERVICE\'+$name)).Translate([Security.Principal.SecurityIdentifier])
    }
    if ($ids[$names[0]].Value -eq $ids[$names[1]].Value) { throw 'Service SID collision' }
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
    $none = [Security.AccessControl.InheritanceFlags]::None
    $g = $ids[$names[0]]; $l = $ids[$names[1]]
    New-ProtectedDirectory $root @(@{Sid=$g;Rights='ReadAndExecute';Inherit=$none},@{Sid=$l;Rights='ReadAndExecute';Inherit=$none})
    New-ProtectedDirectory (Join-Path $root 'controller')
    foreach ($dir in @('journal','backup','candidate','secrets','import')) { New-ProtectedDirectory (Join-Path $root "controller\$dir") }
    New-ProtectedDirectory (Join-Path $root 'shared') @(@{Sid=$g;Rights='ReadAndExecute';Inherit=$inherit},@{Sid=$l;Rights='ReadAndExecute';Inherit=$inherit})
    foreach ($row in @(@{Name='gateway';Sid=$g},@{Name='l4';Sid=$l})) {
        $base = Join-Path $root $row.Name
        New-ProtectedDirectory $base @(@{Sid=$row.Sid;Rights='ReadAndExecute';Inherit=$none})
        New-ProtectedDirectory (Join-Path $base 'config') @(@{Sid=$row.Sid;Rights='ReadAndExecute';Inherit=$inherit})
        New-ProtectedDirectory (Join-Path $base 'secrets') @(@{Sid=$row.Sid;Rights='ReadAndExecute';Inherit=$inherit})
        New-ProtectedDirectory (Join-Path $base 'state') @(@{Sid=$row.Sid;Rights='Modify';Inherit=$inherit})
    }
    # Only fixed service environment; leave both disabled. No credentials
    # are passed in environment variables or on a command line.
    $common=@("GATEWAYCORE_ADC_LISTENER_PLAN_FILE=$(Join-Path $root 'shared\manifest.json')")
    $gatewayEnvironment=$common+@(
        'ASPNETCORE_ENVIRONMENT=Production',
        'GATEWAYCORE_ADC_MANAGED_RUNTIME=1',
        "YARP_CONTROL_PLANE_DIR=$(Join-Path $root 'gateway\state\ControlPlane')",
        "YARP_RUNTIME_CONFIG_PATH=$(Join-Path $root 'gateway\config\appsettings.json')",
        "YARP_LISTENERS_CONFIG_FILE=$(Join-Path $root 'gateway\config\listeners.json')")
    $l4Environment=$common+@(
        'GATEWAYCORE_ADC_MANAGED_RUNTIME=1',
        "GATEWAYCORE_ENGINE_LICENSE_DIR=$(Join-Path $root 'l4\state\commercial-license')")
    foreach ($row in @(@{Name=$names[0];Values=$gatewayEnvironment},@{Name=$names[1];Values=$l4Environment})) {
        $key="HKLM:\SYSTEM\CurrentControlSet\Services\$($row.Name)"
        New-ItemProperty -LiteralPath $key -Name Environment -PropertyType MultiString -Value ([string[]]$row.Values) -Force | Out-Null
        $actual=@((Get-ItemProperty -LiteralPath $key -Name Environment).Environment)
        if (@(Compare-Object $row.Values $actual -SyncWindow 0).Count) { throw 'SCM environment readback differs' }
    }
    Write-Output 'ADC_IDENTITY_STORAGE_PROVISIONED: services registered disabled; no startup'
} catch {
    # Remove only registrations created by this attempt; preserve protected
    # state for review rather than recursively deleting customer data.
    foreach ($name in $created) {
        & $sc delete $name | Out-Null
        if ($LASTEXITCODE -ne 0) { Write-Warning 'Service registration cleanup incomplete' }
    }
    throw
}
) { throw 'Invalid approved commercial source' }
    $expected = "COMMERCIAL_RELEASE_INTEGRITY_PASS $CommercialSourceCommit"
    foreach ($file in @($gateway,$l4)) {
        $result = @(& $file --verify-release)
        $code = $LASTEXITCODE
        if ($code -ne 0 -or $result.Count -ne 1 -or ([string]$result[0]).Trim() -cne $expected) {
            throw 'Commercial engine package verification or approved source mismatch'
        }
    }
}
$created = @()
try {
    # Virtual service accounts are distinct OS SIDs, with no supplied password.
    $config = Join-Path $root 'l4\config\l4.json'
    foreach ($entry in @(
        @{Name=$names[0]; Binary=('"{0}"' -f $gateway)},
        @{Name=$names[1]; Binary=('"{0}" "{1}"' -f $l4,$config)}
    )) {
        # Register disabled first: the virtual account SID is associated
        # with the installed service name. Use the native API-backed cmdlet
        # for the image path so legacy PowerShell quoting cannot strip it.
        New-Service -Name $entry.Name -BinaryPathName $entry.Binary -StartupType Disabled | Out-Null
        $created += $entry.Name
        Invoke-ServiceCommand @('sidtype',$entry.Name,'unrestricted')
        # Virtual accounts have no password. Pass a native NULL pointer,
        # not a shell-encoded empty password (SCM returned ERROR_INVALID_SERVICE_ACCOUNT).
        [AdcVirtualServiceAccount]::Assign($entry.Name)

    }
    $ids = @{}
    foreach ($name in $names) {
        $service = Get-CimInstance Win32_Service -Filter "Name='$name'"
        if ($service.StartName -ne ('NT SERVICE\'+$name) -or $service.StartMode -ne 'Disabled' -or $service.State -ne 'Stopped') {
            throw 'Unexpected registered account or startup state'
        }
        $ids[$name] = ([Security.Principal.NTAccount]::new('NT SERVICE\'+$name)).Translate([Security.Principal.SecurityIdentifier])
    }
    if ($ids[$names[0]].Value -eq $ids[$names[1]].Value) { throw 'Service SID collision' }
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
    $none = [Security.AccessControl.InheritanceFlags]::None
    $g = $ids[$names[0]]; $l = $ids[$names[1]]
    New-ProtectedDirectory $root @(@{Sid=$g;Rights='ReadAndExecute';Inherit=$none},@{Sid=$l;Rights='ReadAndExecute';Inherit=$none})
    New-ProtectedDirectory (Join-Path $root 'controller')
    foreach ($dir in @('journal','backup','candidate','secrets','import')) { New-ProtectedDirectory (Join-Path $root "controller\$dir") }
    New-ProtectedDirectory (Join-Path $root 'shared') @(@{Sid=$g;Rights='ReadAndExecute';Inherit=$inherit},@{Sid=$l;Rights='ReadAndExecute';Inherit=$inherit})
    foreach ($row in @(@{Name='gateway';Sid=$g},@{Name='l4';Sid=$l})) {
        $base = Join-Path $root $row.Name
        New-ProtectedDirectory $base @(@{Sid=$row.Sid;Rights='ReadAndExecute';Inherit=$none})
        New-ProtectedDirectory (Join-Path $base 'config') @(@{Sid=$row.Sid;Rights='ReadAndExecute';Inherit=$inherit})
        New-ProtectedDirectory (Join-Path $base 'secrets') @(@{Sid=$row.Sid;Rights='ReadAndExecute';Inherit=$inherit})
        New-ProtectedDirectory (Join-Path $base 'state') @(@{Sid=$row.Sid;Rights='Modify';Inherit=$inherit})
    }
    # Only fixed service environment; leave both disabled. No credentials
    # are passed in environment variables or on a command line.
    $common=@("GATEWAYCORE_ADC_LISTENER_PLAN_FILE=$(Join-Path $root 'shared\manifest.json')")
    $gatewayEnvironment=$common+@(
        'ASPNETCORE_ENVIRONMENT=Production',
        'GATEWAYCORE_ADC_MANAGED_RUNTIME=1',
        "YARP_CONTROL_PLANE_DIR=$(Join-Path $root 'gateway\state\ControlPlane')",
        "YARP_RUNTIME_CONFIG_PATH=$(Join-Path $root 'gateway\config\appsettings.json')",
        "YARP_LISTENERS_CONFIG_FILE=$(Join-Path $root 'gateway\config\listeners.json')")
    $l4Environment=$common+@(
        'GATEWAYCORE_ADC_MANAGED_RUNTIME=1',
        "GATEWAYCORE_ENGINE_LICENSE_DIR=$(Join-Path $root 'l4\state\commercial-license')")
    foreach ($row in @(@{Name=$names[0];Values=$gatewayEnvironment},@{Name=$names[1];Values=$l4Environment})) {
        $key="HKLM:\SYSTEM\CurrentControlSet\Services\$($row.Name)"
        New-ItemProperty -LiteralPath $key -Name Environment -PropertyType MultiString -Value ([string[]]$row.Values) -Force | Out-Null
        $actual=@((Get-ItemProperty -LiteralPath $key -Name Environment).Environment)
        if (@(Compare-Object $row.Values $actual -SyncWindow 0).Count) { throw 'SCM environment readback differs' }
    }
    Write-Output 'ADC_IDENTITY_STORAGE_PROVISIONED: services registered disabled; no startup'
} catch {
    # Remove only registrations created by this attempt; preserve protected
    # state for review rather than recursively deleting customer data.
    foreach ($name in $created) {
        & $sc delete $name | Out-Null
        if ($LASTEXITCODE -ne 0) { Write-Warning 'Service registration cleanup incomplete' }
    }
    throw
}
)][string]$CommercialSourceCommit
)
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramData 'GatewayCoreADC'
$install = Join-Path $env:ProgramFiles 'GatewayCore\ADC'
$gateway = Join-Path $install 'gateway\GatewayCoreYarp.exe'
$l4 = Join-Path $install 'l4\L4Proxy.exe'
$names = @('GatewayCoreYarp','GatewayCoreL4')
$adminSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$systemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$sc = Join-Path $env:SystemRoot 'System32\sc.exe'
function Assert-Ordinary([string]$Path) {
    $current = $Path
    while ($current) {
        $item = Get-Item -LiteralPath $current -Force -ErrorAction SilentlyContinue
        if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Reparse-point path refused'
        }
        $parent = Split-Path -Parent $current
        if (-not $parent -or $parent -eq $current) { break }
        $current = $parent
    }
}
function Invoke-ServiceCommand([string[]]$Arguments) {
    $output = & $sc @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) { throw "Native service operation $($Arguments[0]) failed (exit $LASTEXITCODE): $output" }
}
if (-not ('AdcVirtualServiceAccount' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class AdcVirtualServiceAccount {
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    private static extern IntPtr OpenSCManager(string machine,string database,uint access);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    private static extern IntPtr OpenService(IntPtr manager,string name,uint access);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    private static extern bool ChangeServiceConfig(IntPtr service,uint type,uint start,uint error,
        string binary,string group,IntPtr tag,string dependencies,string account,IntPtr password,string display);
    [DllImport("advapi32.dll", SetLastError=true)]
    private static extern bool CloseServiceHandle(IntPtr handle);
    public static void Assign(string name) {
        if(name!="GatewayCoreYarp" && name!="GatewayCoreL4") throw new ArgumentException("Unexpected service");
        IntPtr manager=OpenSCManager(null,null,1);
        if(manager==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        try {
            IntPtr service=OpenService(manager,name,2);
            if(service==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            try {
                if(!ChangeServiceConfig(service,0xffffffff,0xffffffff,0xffffffff,null,null,IntPtr.Zero,
                    null,@"NT SERVICE\"+name,IntPtr.Zero,null))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
            } finally { CloseServiceHandle(service); }
        } finally { CloseServiceHandle(manager); }
    }
}
'@
}
function New-ProtectedDirectory([string]$Path, [hashtable[]]$Readers = @()) {
    Assert-Ordinary $Path
    if (Test-Path -LiteralPath $Path) { throw 'Existing ADC directory refused' }
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    $acl.SetOwner($adminSid)
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
    foreach ($sid in @($adminSid,$systemSid)) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $sid,'FullControl',$inherit,'None','Allow'))
    }
    foreach ($entry in $Readers) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $entry.Sid,$entry.Rights,$entry.Inherit,'None','Allow'))
    }
    # Windows PowerShell/.NET Framework creates the directory with its DACL.
    [IO.Directory]::CreateDirectory($Path,$acl) | Out-Null
    Assert-Ordinary $Path
    $actual = Get-Acl -LiteralPath $Path
    if (-not $actual.AreAccessRulesProtected) { throw 'ADC DACL not protected' }
    $expected = $acl.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Access)
    $observed = $actual.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Access)
    if ($expected -ne $observed) { throw 'ADC DACL readback differs' }
}
foreach ($path in @($root,$gateway,$l4)) { Assert-Ordinary $path }
if (Test-Path -LiteralPath $root) { throw 'Existing ADC state: reviewed migration required' }
# Elevated fresh-install preflight: do not create a second identity store
# alongside any existing product-family ControlPlane directory.
foreach ($old in Get-ChildItem -LiteralPath $env:ProgramData -Directory -Force) {
    if ($old.Name.EndsWith('Yarp',[StringComparison]::OrdinalIgnoreCase)) {
        Assert-Ordinary $old.FullName
        $oldState=Join-Path $old.FullName 'ControlPlane'
        Assert-Ordinary $oldState
        if (Test-Path -LiteralPath $oldState) { throw 'Existing Gateway state: reviewed migration required' }
    }
}
foreach ($name in $names) {
    if (Get-Service -Name $name -ErrorAction SilentlyContinue) { throw 'Existing service: reviewed migration required' }
}
foreach ($file in @($gateway,$l4)) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw 'Verified engine payload must already be installed' }
}
$created = @()
try {
    # Virtual service accounts are distinct OS SIDs, with no supplied password.
    $config = Join-Path $root 'l4\config\l4.json'
    foreach ($entry in @(
        @{Name=$names[0]; Binary=('"{0}"' -f $gateway)},
        @{Name=$names[1]; Binary=('"{0}" "{1}"' -f $l4,$config)}
    )) {
        # Register disabled first: the virtual account SID is associated
        # with the installed service name. Use the native API-backed cmdlet
        # for the image path so legacy PowerShell quoting cannot strip it.
        New-Service -Name $entry.Name -BinaryPathName $entry.Binary -StartupType Disabled | Out-Null
        $created += $entry.Name
        Invoke-ServiceCommand @('sidtype',$entry.Name,'unrestricted')
        # Virtual accounts have no password. Pass a native NULL pointer,
        # not a shell-encoded empty password (SCM returned ERROR_INVALID_SERVICE_ACCOUNT).
        [AdcVirtualServiceAccount]::Assign($entry.Name)

    }
    $ids = @{}
    foreach ($name in $names) {
        $service = Get-CimInstance Win32_Service -Filter "Name='$name'"
        if ($service.StartName -ne ('NT SERVICE\'+$name) -or $service.StartMode -ne 'Disabled' -or $service.State -ne 'Stopped') {
            throw 'Unexpected registered account or startup state'
        }
        $ids[$name] = ([Security.Principal.NTAccount]::new('NT SERVICE\'+$name)).Translate([Security.Principal.SecurityIdentifier])
    }
    if ($ids[$names[0]].Value -eq $ids[$names[1]].Value) { throw 'Service SID collision' }
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
    $none = [Security.AccessControl.InheritanceFlags]::None
    $g = $ids[$names[0]]; $l = $ids[$names[1]]
    New-ProtectedDirectory $root @(@{Sid=$g;Rights='ReadAndExecute';Inherit=$none},@{Sid=$l;Rights='ReadAndExecute';Inherit=$none})
    New-ProtectedDirectory (Join-Path $root 'controller')
    foreach ($dir in @('journal','backup','candidate','secrets','import')) { New-ProtectedDirectory (Join-Path $root "controller\$dir") }
    New-ProtectedDirectory (Join-Path $root 'shared') @(@{Sid=$g;Rights='ReadAndExecute';Inherit=$inherit},@{Sid=$l;Rights='ReadAndExecute';Inherit=$inherit})
    foreach ($row in @(@{Name='gateway';Sid=$g},@{Name='l4';Sid=$l})) {
        $base = Join-Path $root $row.Name
        New-ProtectedDirectory $base @(@{Sid=$row.Sid;Rights='ReadAndExecute';Inherit=$none})
        New-ProtectedDirectory (Join-Path $base 'config') @(@{Sid=$row.Sid;Rights='ReadAndExecute';Inherit=$inherit})
        New-ProtectedDirectory (Join-Path $base 'secrets') @(@{Sid=$row.Sid;Rights='ReadAndExecute';Inherit=$inherit})
        New-ProtectedDirectory (Join-Path $base 'state') @(@{Sid=$row.Sid;Rights='Modify';Inherit=$inherit})
    }
    # Only fixed service environment; leave both disabled. No credentials
    # are passed in environment variables or on a command line.
    $common=@("GATEWAYCORE_ADC_LISTENER_PLAN_FILE=$(Join-Path $root 'shared\manifest.json')")
    $gatewayEnvironment=$common+@(
        'ASPNETCORE_ENVIRONMENT=Production',
        'GATEWAYCORE_ADC_MANAGED_RUNTIME=1',
        "YARP_CONTROL_PLANE_DIR=$(Join-Path $root 'gateway\state\ControlPlane')",
        "YARP_RUNTIME_CONFIG_PATH=$(Join-Path $root 'gateway\config\appsettings.json')",
        "YARP_LISTENERS_CONFIG_FILE=$(Join-Path $root 'gateway\config\listeners.json')")
    $l4Environment=$common+@(
        'GATEWAYCORE_ADC_MANAGED_RUNTIME=1',
        "GATEWAYCORE_ENGINE_LICENSE_DIR=$(Join-Path $root 'l4\state\commercial-license')")
    foreach ($row in @(@{Name=$names[0];Values=$gatewayEnvironment},@{Name=$names[1];Values=$l4Environment})) {
        $key="HKLM:\SYSTEM\CurrentControlSet\Services\$($row.Name)"
        New-ItemProperty -LiteralPath $key -Name Environment -PropertyType MultiString -Value ([string[]]$row.Values) -Force | Out-Null
        $actual=@((Get-ItemProperty -LiteralPath $key -Name Environment).Environment)
        if (@(Compare-Object $row.Values $actual -SyncWindow 0).Count) { throw 'SCM environment readback differs' }
    }
    Write-Output 'ADC_IDENTITY_STORAGE_PROVISIONED: services registered disabled; no startup'
} catch {
    # Remove only registrations created by this attempt; preserve protected
    # state for review rather than recursively deleting customer data.
    foreach ($name in $created) {
        & $sc delete $name | Out-Null
        if ($LASTEXITCODE -ne 0) { Write-Warning 'Service registration cleanup incomplete' }
    }
    throw
}
