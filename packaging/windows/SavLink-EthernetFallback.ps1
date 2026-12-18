[CmdletBinding()]
param(
    [ValidateSet('Inspect','Apply','Restore','Recover','Cleanup')]
    [string]$Action = 'Inspect',
    [uint32]$InterfaceIndex = 0,
    [ValidateSet('Primary','Secondary')]
    [string]$Role
)

$ErrorActionPreference = 'Stop'
$ProductName = 'SavLink'
$ProductRoot = Join-Path $env:ProgramData 'SavLink'
$JournalRoot = Join-Path $ProductRoot 'EthernetRecovery'
$HelperRoot = Join-Path $ProductRoot 'Tools'
$StableRecoveryScript = Join-Path $HelperRoot 'SavLink-EthernetFallback.ps1'
$TaskName = 'SavLink Ethernet Configuration Recovery'
$RecoveryScript = $StableRecoveryScript
$PrefixLength = 24
$PrimaryAddress = '192.168.254.1'
$SecondaryAddress = '192.168.254.2'

if (-not ('SavLink.IpHelper' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Net;
using System.Runtime.InteropServices;

namespace SavLink {
    public static class IpHelper {
        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        public static extern uint AddIPAddress(uint address, uint mask, uint interfaceIndex,
            out uint context, out uint instance);

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        public static extern uint DeleteIPAddress(uint context);

        public static uint ToIpAddress(string value) {
            return BitConverter.ToUInt32(IPAddress.Parse(value).GetAddressBytes(), 0);
        }

        public static uint ToMask(byte prefixLength) {
            byte[] bytes = new byte[] { 0, 0, 0, 0 };
            for (int bit = 0; bit < prefixLength; bit++)
                bytes[bit / 8] |= (byte)(1 << (7 - (bit % 8)));
            return BitConverter.ToUInt32(bytes, 0);
        }
    }
}
'@
}

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Administrator permission is required for Ethernet fallback changes.'
    }
}

function Get-PhysicalEthernet {
    param([uint32]$Index)
    $adapter = Get-NetAdapter -IncludeHidden:$false -ErrorAction Stop |
        Where-Object { $_.ifIndex -eq $Index } | Select-Object -First 1
    if (-not $adapter) { throw "Ethernet adapter index $Index was not found." }
    if ($adapter.Status -ne 'Up') { throw "Adapter '$($adapter.Name)' is not link-up." }
    if ($adapter.HardwareInterface -ne $true) { throw "Adapter '$($adapter.Name)' is not confirmed as physical hardware." }
    if ($adapter.NdisPhysicalMedium -ne 14) {
        throw "Adapter '$($adapter.Name)' is not a supported wired Ethernet medium."
    }
    if ($adapter.InterfaceDescription -match 'Bluetooth|Wi-Fi|Wireless|Virtual|VMware|Hyper-V|VirtualBox|TAP|TUN') {
        throw "Adapter '$($adapter.Name)' appears to be virtual or wireless; refusing to modify it."
    }
    return $adapter
}

function Get-JournalPath([uint32]$Index) {
    Join-Path $JournalRoot ("adapter-{0}.clixml" -f $Index)
}

function Write-DurableJournal([object]$Journal, [string]$Path) {
    $temp = "$Path.tmp"
    $Journal | Export-Clixml -LiteralPath $temp -Depth 5
    $stream = [IO.File]::Open($temp, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    try { $stream.Flush($true) } finally { $stream.Dispose() }
    if (Test-Path -LiteralPath $Path) { [IO.File]::Replace($temp, $Path, $null, $true) }
    else { [IO.File]::Move($temp, $Path) }
}

function Protect-JournalDirectory {
    if (-not (Test-Path -LiteralPath $JournalRoot)) {
        New-Item -ItemType Directory -Path $JournalRoot -Force | Out-Null
    }
    $acl = Get-Acl -LiteralPath $JournalRoot
    $acl.SetAccessRuleProtection($true, $false)
    $acl.Access | ForEach-Object { $acl.RemoveAccessRuleAll($_) | Out-Null }
    $system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    $admins = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    foreach ($sid in @($system,$admins)) {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $JournalRoot -AclObject $acl
}

function Install-BootRecovery {
    if (-not $PSCommandPath -or -not (Test-Path -LiteralPath $PSCommandPath)) {
        throw 'Cannot install recovery task because the helper script path is unavailable.'
    }
    if (-not (Test-Path -LiteralPath $HelperRoot)) {
        New-Item -ItemType Directory -Path $HelperRoot -Force | Out-Null
    }
    $acl = Get-Acl -LiteralPath $HelperRoot
    $acl.SetAccessRuleProtection($true, $false)
    $acl.Access | ForEach-Object { $acl.RemoveAccessRuleAll($_) | Out-Null }
    foreach ($sid in @(
        [Security.Principal.SecurityIdentifier]::new('S-1-5-18'),
        [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    )) {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $HelperRoot -AclObject $acl
    Copy-Item -LiteralPath $PSCommandPath -Destination $StableRecoveryScript -Force
    $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $StableRecoveryScript + '" -Action Recover'
    $action = New-ScheduledTaskAction -Execute $powershell -Argument $arguments
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
}

function Get-CurrentAddressSet([uint32]$Index) {
    @(Get-NetIPAddress -InterfaceIndex $Index -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notlike '127.*' } |
        ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" } | Sort-Object)
}

function Test-AddressConflict([string]$Address, [uint32]$Index) {
    $candidate = [Net.IPAddress]::Parse($Address).GetAddressBytes()
    $candidateNumber = ([uint64]$candidate[0] -shl 24) -bor
        ([uint64]$candidate[1] -shl 16) -bor ([uint64]$candidate[2] -shl 8) -bor [uint64]$candidate[3]

    foreach ($route in (Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue)) {
        if ($route.State -eq 'Invalid') { continue }
        $parts = $route.DestinationPrefix.Split('/')
        if ($parts.Count -ne 2) { continue }
        $prefix = [int]$parts[1]
        if ($prefix -le 0 -or $prefix -gt 32) { continue }
        $networkBytes = [Net.IPAddress]::Parse($parts[0]).GetAddressBytes()
        $networkNumber = ([uint64]$networkBytes[0] -shl 24) -bor
            ([uint64]$networkBytes[1] -shl 16) -bor ([uint64]$networkBytes[2] -shl 8) -bor [uint64]$networkBytes[3]
        $mask = ([uint64]0xFFFFFFFF -shl (32 - $prefix)) -band [uint64]0xFFFFFFFF
        if (($candidateNumber -band $mask) -eq ($networkNumber -band $mask)) { return $true }
    }

    $existing = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.InterfaceIndex -ne $Index -and $_.AddressState -eq 'Preferred' }
    foreach ($item in $existing) {
        $bytes = ([Net.IPAddress]::Parse($item.IPAddress)).GetAddressBytes()
        $number = ([uint64]$bytes[0] -shl 24) -bor
            ([uint64]$bytes[1] -shl 16) -bor ([uint64]$bytes[2] -shl 8) -bor [uint64]$bytes[3]
        $prefix = [int]$item.PrefixLength
        if ($prefix -le 0 -or $prefix -gt 32) { continue }
        $mask = ([uint64]0xFFFFFFFF -shl (32 - $prefix)) -band [uint64]0xFFFFFFFF
        if (($candidateNumber -band $mask) -eq ($number -band $mask)) { return $true }
    }

    # A ping response is a conflict signal, never proof that an address is free.
    $ping = [Net.NetworkInformation.Ping]::new()
    try {
        $reply = $ping.Send($Address, 350)
        if ($reply.Status -eq [Net.NetworkInformation.IPStatus]::Success) { return $true }
    } catch { }
    return $false
}

function Restore-Journal([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return 'No recovery journal.' }
    $journal = Import-Clixml -LiteralPath $Path
    $adapter = Get-NetAdapter -IncludeHidden:$false -ErrorAction SilentlyContinue |
        Where-Object { $_.ifIndex -eq [uint32]$journal.InterfaceIndex } | Select-Object -First 1
    if (-not $adapter -or $adapter.InterfaceGuid.ToString() -ne [string]$journal.InterfaceGuid) {
        throw 'Recovery skipped: the original physical adapter identity no longer matches.'
    }

    $temporary = Get-NetIPAddress -InterfaceIndex $journal.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -eq $journal.TemporaryAddress -and $_.PrefixLength -eq $journal.PrefixLength } |
        Select-Object -First 1
    if (-not $temporary) {
        Remove-Item -LiteralPath $Path -Force
        return 'Temporary address was already absent; recovery journal cleared.'
    }

    if ($adapter.HardwareInterface -ne $true -or $adapter.NdisPhysicalMedium -ne 14) {
        throw 'Recovery skipped: adapter is no longer confirmed as physical Ethernet.'
    }
    if ([uint32]$journal.NTEContext -eq 0) {
        throw 'Recovery retained: the temporary address exists but its IP Helper removal context was not saved.'
    }

    $deleteResult = [SavLink.IpHelper]::DeleteIPAddress([uint32]$journal.NTEContext)
    if ($deleteResult -ne 0) {
        throw "DeleteIPAddress failed with Windows error $deleteResult; recovery journal retained."
    }
    Remove-Item -LiteralPath $Path -Force
    return "Restored adapter '$($adapter.Name)' by deleting only SavLink address $($journal.TemporaryAddress)."
}

switch ($Action) {
    'Inspect' {
        Get-NetAdapter -IncludeHidden:$false |
            Where-Object { $_.HardwareInterface -eq $true -and $_.NdisPhysicalMedium -eq 14 } |
            Select-Object Name, InterfaceDescription, ifIndex, Status, HardwareInterface, NdisPhysicalMedium
        break
    }
    'Apply' {
        Assert-Administrator
        if (-not $InterfaceIndex -or -not $Role) { throw 'Apply requires -InterfaceIndex and -Role Primary|Secondary.' }
        $adapter = Get-PhysicalEthernet -Index $InterfaceIndex
        $journalPath = Get-JournalPath -Index $InterfaceIndex
        if (Test-Path -LiteralPath $journalPath) {
            throw 'An unrecovered SavLink Ethernet journal already exists for this adapter. Restore it before applying another fallback.'
        }
        $address = if ($Role -eq 'Primary') { $PrimaryAddress } else { $SecondaryAddress }
        if (Test-AddressConflict -Address $address -Index $InterfaceIndex) {
            throw "Fallback address $address appears to conflict with an existing address, route, or responding host. No changes were made."
        }
        Protect-JournalDirectory
        Install-BootRecovery

        $journal = [pscustomobject]@{
            SchemaVersion = 1
            CreatedUtc = [DateTime]::UtcNow.ToString('o')
            InterfaceIndex = [uint32]$adapter.ifIndex
            InterfaceGuid = $adapter.InterfaceGuid.ToString()
            InterfaceAlias = [string]$adapter.Name
            Role = $Role
            TemporaryAddress = $address
            PrefixLength = $PrefixLength
            OriginalAddresses = @(Get-CurrentAddressSet -Index $InterfaceIndex)
            State = 'Prepared'
            NTEContext = [uint32]0
            NTEInstance = [uint32]0
        }
        Write-DurableJournal -Journal $journal -Path $journalPath
        try {
            [uint32]$nteContext = 0
            [uint32]$nteInstance = 0
            $ipValue = [SavLink.IpHelper]::ToIpAddress($address)
            $maskValue = [SavLink.IpHelper]::ToMask([byte]$PrefixLength)
            $addResult = [SavLink.IpHelper]::AddIPAddress(
                $ipValue, $maskValue, [uint32]$InterfaceIndex,
                [ref]$nteContext, [ref]$nteInstance)
            if ($addResult -ne 0) {
                throw "AddIPAddress failed with Windows error $addResult."
            }

            # Persist the deletion handle immediately so normal shutdown can remove exactly this NTE.
            $journal.NTEContext = $nteContext
            $journal.NTEInstance = $nteInstance
            $journal.State = 'AddressAdded'
            Write-DurableJournal -Journal $journal -Path $journalPath

            $deadline = [DateTime]::UtcNow.AddSeconds(8)
            $assigned = $null
            do {
                Start-Sleep -Milliseconds 250
                $assigned = Get-NetIPAddress -InterfaceIndex $InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                    Where-Object { $_.IPAddress -eq $address -and $_.PrefixLength -eq $PrefixLength } |
                    Select-Object -First 1
                if ($assigned -and $assigned.AddressState -eq 'Duplicate') {
                    throw "Windows duplicate-address detection reported a conflict for $address."
                }
            } while ((-not $assigned -or $assigned.AddressState -ne 'Preferred') -and [DateTime]::UtcNow -lt $deadline)
            if (-not $assigned -or $assigned.AddressState -ne 'Preferred') {
                throw "Windows did not confirm fallback address $address as usable."
            }
            $journal.State = 'Applied'
            Write-DurableJournal -Journal $journal -Path $journalPath
            Write-Output "SavLink temporary fallback address $address/$PrefixLength added to physical adapter '$($adapter.Name)'. The existing DHCP mode, addresses, gateway, DNS and routes are preserved."
        } catch {
            if ($nteContext -ne 0) {
                $deleteResult = [SavLink.IpHelper]::DeleteIPAddress($nteContext)
                if ($deleteResult -eq 0) {
                    Remove-Item -LiteralPath $journalPath -Force -ErrorAction SilentlyContinue
                } else {
                    Write-Warning "The temporary address could not be rolled back immediately (Windows error $deleteResult); the recovery journal was retained."
                }
            } else {
                Remove-Item -LiteralPath $journalPath -Force -ErrorAction SilentlyContinue
            }
            throw
        }
        break
    }
    'Restore' {
        Assert-Administrator
        if (-not $InterfaceIndex) { throw 'Restore requires -InterfaceIndex.' }
        $result = Restore-Journal -Path (Get-JournalPath -Index $InterfaceIndex)
        Write-Output $result
        break
    }
    'Recover' {
        Assert-Administrator
        if (-not (Test-Path -LiteralPath $JournalRoot)) { break }
        Get-ChildItem -LiteralPath $JournalRoot -Filter 'adapter-*.clixml' -File | ForEach-Object {
            try {
                $result = Restore-Journal -Path $_.FullName
                Write-Output $result
            } catch {
                Write-Warning "Recovery retained journal '$($_.Name)': $($_.Exception.Message)"
            }
        }
        break
    }
    'Cleanup' {
        Assert-Administrator
        if (Test-Path -LiteralPath $JournalRoot) {
            Get-ChildItem -LiteralPath $JournalRoot -Filter 'adapter-*.clixml' -File | ForEach-Object {
                $result = Restore-Journal -Path $_.FullName
                Write-Output $result
            }
            $remaining = @(Get-ChildItem -LiteralPath $JournalRoot -Filter 'adapter-*.clixml' -File -ErrorAction SilentlyContinue)
            if ($remaining.Count -gt 0) {
                throw 'SavLink still has an unrecovered Ethernet journal. The recovery task and helper files were retained.'
            }
        }
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $ProductRoot) {
            Remove-Item -LiteralPath $ProductRoot -Recurse -Force
        }
        Write-Output 'SavLink Ethernet recovery task and helper data were safely removed.'
        break
    }
}
