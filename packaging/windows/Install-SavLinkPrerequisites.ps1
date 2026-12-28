param([Parameter(Mandatory=$true)][string]$MsiPath,[switch]$RemoveFirewall)
$ErrorActionPreference = 'Stop'
$rules = @(
    @{ Name = 'SavLink Discovery'; Protocol = 'UDP'; Port = '45821' },
    @{ Name = 'SavLink Pairing'; Protocol = 'TCP'; Port = '45823' },
    @{ Name = 'SavLink Sharing'; Protocol = 'TCP'; Port = '45825' }
)
if ($RemoveFirewall) {
    foreach ($rule in $rules) { Get-NetFirewallRule -DisplayName $rule.Name -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue }
    Get-NetFirewallRule -DisplayName 'SavLink Node Discovery and Sharing' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    exit 0
}
$expected = '36CE01F9EEDBBE6842B7FB4BEDC79D7D4F71983E8ACEB6877B46A07B331C7E19'
$actual = (Get-FileHash -LiteralPath $MsiPath -Algorithm SHA256).Hash
if ($actual -ne $expected) { throw 'The WinFsp installer checksum does not match the official release.' }
$programFilesX86 = [Environment]::GetFolderPath('ProgramFilesX86')
$winFspDll = Join-Path $programFilesX86 'WinFsp\bin\winfsp-x64.dll'
$winFspTool = Join-Path $programFilesX86 'WinFsp\bin\fsptool-x64.exe'
if (!(Test-Path $winFspDll) -or !(Test-Path $winFspTool)) {
    $msiArgs = '/i "' + $MsiPath + '" /qn /norestart'
    $install = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\msiexec.exe') -ArgumentList $msiArgs -Wait -PassThru
    if ($install.ExitCode -notin @(0, 3010)) { throw "WinFsp installation failed with Windows Installer exit code $($install.ExitCode)." }
    if ($install.ExitCode -eq 3010) { Write-Output 'WinFsp requested a restart to complete installation.' }
}
if (!(Test-Path $winFspDll) -or !(Test-Path $winFspTool)) { throw 'WinFsp installation could not be verified after setup.' }
foreach ($rule in $rules) {
    $existing = Get-NetFirewallRule -DisplayName $rule.Name -ErrorAction SilentlyContinue
    if (!$existing) { New-NetFirewallRule -DisplayName $rule.Name -Direction Inbound -Action Allow -Protocol $rule.Protocol -LocalPort $rule.Port -RemoteAddress LocalSubnet -Profile Any | Out-Null }
}
$nodePath = Join-Path $PSScriptRoot 'bin\savlink-node.exe'
$programRule = Get-NetFirewallRule -DisplayName 'SavLink Node Discovery and Sharing' -ErrorAction SilentlyContinue
if (!$programRule -and (Test-Path -LiteralPath $nodePath)) {
    New-NetFirewallRule -DisplayName 'SavLink Node Discovery and Sharing' -Direction Inbound -Action Allow -Program $nodePath -Protocol Any -RemoteAddress Any -Profile Any | Out-Null
}
Write-Output 'WinFsp and SavLink local-network firewall rules are ready.'