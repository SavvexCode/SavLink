param([Parameter(Mandatory=$true)][string]$HelperPath)
$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $HelperPath)) { throw "Fallback helper not found: $HelperPath" }
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    $HelperPath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -gt 0) {
    $parseErrors | ForEach-Object { Write-Error $_.Message }
    throw 'Fallback helper has PowerShell syntax errors.'
}

$source = Get-Content -LiteralPath $HelperPath -Raw
if ($source.Contains('New-NetIPAddress')) {
    throw 'The fallback helper must not use New-NetIPAddress because it disables interface DHCP.'
}
$required = @(
    'Assert-Administrator',
    'HardwareInterface -ne $true',
    'NdisPhysicalMedium -ne 14',
    'Test-AddressConflict',
    'route.InterfaceIndex -eq $Index',
    'Write-DurableJournal',
    '$NetworkPrefix = ''192.168.100.''',
    '$FirstHost = 1',
    '$LastHost = 254',
    'RandomNumberGenerator]::Create()',
    'AddIPAddress(',
    'DeleteIPAddress(',
    'AddressState -eq ''Duplicate''',
    'InterfaceGuid.ToString() -ne',
    'NTEContext = [uint32]0',
    'New-ScheduledTaskPrincipal -UserId ''SYSTEM''',
    'DeleteIPAddress([uint32]$journal.NTEContext)',
    "'Cleanup' {",
    'Unregister-ScheduledTask -TaskName $TaskName',
    'recovery task and helper files were retained'
)
foreach ($needle in $required) {
    if (-not $source.Contains($needle)) {
        throw "Required fallback safety guard is missing: $needle"
    }
}

$journalWrite = $source.IndexOf('Write-DurableJournal -Journal $journal -Path $journalPath')
$addressApply = $source.IndexOf('[SavLink.IpHelper]::AddIPAddress(')
if ($journalWrite -lt 0 -or $addressApply -lt 0 -or $journalWrite -gt $addressApply) {
    throw 'The recovery journal must be durably written before the temporary address is applied.'
}

# Inspect is the only operation exercised here; it must not require elevation or change adapter state.
$output = & $HelperPath -Action Inspect 2>&1
if (-not $?) { throw "Read-only adapter inspection failed: $($output -join [Environment]::NewLine)" }
Write-Output 'Ethernet fallback safety contract: PASS'
Write-Output 'PowerShell syntax: PASS'
Write-Output 'Read-only adapter inspection: PASS'
