$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$build = Join-Path $repo 'build-ethernet-test-gcc1310'
$recovery = Join-Path $repo 'dist\windows\ethernet-test'
$payload = Join-Path $recovery 'payload'
$bin = Join-Path $payload 'bin'
$readmePath = Join-Path $recovery 'README-INSTALL.txt'
$outFile = Join-Path $recovery 'SavLink-Windows-Setup-0.5.8-Ethernet-Test.exe'
$windeploy = 'C:\Users\user\Qt\6.8.3\mingw_64\bin\windeployqt.exe'
$isccCandidates = @(
  "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
  'C:\Program Files (x86)\Inno Setup 6\ISCC.exe',
  'C:\Program Files\Inno Setup 6\ISCC.exe'
)
$iscc = $isccCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
$winFspMsi = Join-Path $PSScriptRoot 'prerequisites\winfsp-2.2.26323.msi'
$expectedWinFspHash = '36CE01F9EEDBBE6842B7FB4BEDC79D7D4F71983E8ACEB6877B46A07B331C7E19'

if (!(Test-Path (Join-Path $build 'savlink-desktop.exe')) -or
    !(Test-Path (Join-Path $build 'savlink-node.exe'))) {
  throw "Verified recovery build is incomplete: $build"
}
if (!(Test-Path $windeploy)) { throw "windeployqt not found: $windeploy" }
if (!$iscc) { throw 'Inno Setup 6 compiler (ISCC.exe) is not installed.' }
if (!(Test-Path $winFspMsi)) { throw "WinFsp MSI prerequisite missing: $winFspMsi" }
if ((Get-FileHash $winFspMsi -Algorithm SHA256).Hash -ne $expectedWinFspHash) {
  throw 'WinFsp MSI checksum is invalid.'
}

# Only the dedicated recovery staging directory is cleared.
if (Test-Path $recovery) { Remove-Item $recovery -Recurse -Force }
New-Item -ItemType Directory -Path $bin -Force | Out-Null

$required = @(
  'savlink-desktop.exe','savlink-node.exe','Qt6Core.dll','Qt6Gui.dll',
  'Qt6Network.dll','Qt6Svg.dll','Qt6Widgets.dll','D3Dcompiler_47.dll',
  'opengl32sw.dll','libgcc_s_seh-1.dll','libstdc++-6.dll',
  'libwinpthread-1.dll','winfsp-x64.dll'
)
foreach ($name in $required) {
  $source = Join-Path $build $name
  if (!(Test-Path $source)) { throw "Required recovery runtime file missing: $source" }
  Copy-Item $source $bin
}

$plugins = @('generic','iconengines','imageformats','networkinformation','platforms','styles','tls')
foreach ($name in $plugins) {
  $source = Join-Path $build $name
  if (Test-Path $source) { Copy-Item $source $bin -Recurse }
}

$logoSource = Join-Path $repo 'apps\windows\assets'
if (!(Test-Path (Join-Path $logoSource 'savlink.svg'))) { throw 'SavLink logo asset is missing.' }
Copy-Item $logoSource (Join-Path $bin 'assets') -Recurse
Copy-Item (Join-Path $PSScriptRoot 'SavLink-EthernetFallback.ps1') $payload
Copy-Item (Join-Path $PSScriptRoot 'Install-SavLinkPrerequisites.ps1') $payload

& $windeploy --release --no-translations --compiler-runtime (Join-Path $bin 'savlink-desktop.exe')
if ($LASTEXITCODE -ne 0) { throw 'Qt runtime deployment failed.' }

$readme = @'
SavLink for Windows 0.5.8 Ethernet Test Build
========================================

This is a separately staged Ethernet test build compiled from the current SavLink source tree. It includes experimental automatic direct-Ethernet IPv4 setup and is intended for testing on both PCs.

Install
-------
Run SavLink-Windows-Setup-0.5.8-Ethernet-Test.exe. SavLink is installed per user; Windows requests administrator approval only for WinFsp system components and local-network firewall rules.

Prerequisites
-------------
The installer checks for WinFsp and installs the verified official WinFsp MSI when needed. SavLink itself remains a per-user application.

Network
-------
For a direct Ethernet cable without a router, use Devices > Pair another PC / Listen for pairing > Configure direct Ethernet. On each PC, select the physical Ethernet adapter and approve the temporary address. SavLink chooses a random unused 192.168.100.1-254 address per PC. The existing adapter configuration is preserved; restore the temporary address from the Devices page when finished.

Security and privacy
--------------------
SavLink shares folders read-only by default and uses trusted-device authentication. Device identity and trusted-device records are stored in the current Windows user's local application data.

Third-party notices
-------------------
WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos.
WinFsp project: https://github.com/winfsp/winfsp

Uninstall
---------
Use Windows Settings > Apps > Installed apps > SavLink. Device identity and trusted-device records are kept separately from program files.
'@
Set-Content -Path $readmePath -Value $readme -Encoding UTF8

& $iscc (Join-Path $PSScriptRoot 'SavLink-Ethernet-Test.iss')
if ($LASTEXITCODE -ne 0) { throw 'Inno Setup compilation failed.' }
if (!(Test-Path $outFile)) { throw "Installer output was not created: $outFile" }

Write-Host "Recovery installer created: $outFile"
Write-Host "SHA256: $((Get-FileHash $outFile -Algorithm SHA256).Hash)"
Write-Host "Size: $((Get-Item $outFile).Length) bytes"

