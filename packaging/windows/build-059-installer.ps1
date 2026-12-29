$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$build = Join-Path $repo 'build-ethernet-qt1310'
$staging = Join-Path $repo 'dist\windows\test-0511'
$payload = Join-Path $staging 'payload'
$bin = Join-Path $payload 'bin'
$readmePath = Join-Path $staging 'README-INSTALL.txt'
$outFile = Join-Path $staging 'SavLink-Windows-Setup-0.5.11-WinFsp-Diagnostics.exe'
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
  throw "Configured Ethernet diagnostics build is incomplete: $build"
}
if (!(Test-Path $windeploy)) { throw "windeployqt not found: $windeploy" }
if (!$iscc) { throw 'Inno Setup 6 compiler (ISCC.exe) is not installed.' }
if (!(Test-Path $winFspMsi)) { throw "WinFsp MSI prerequisite missing: $winFspMsi" }
if ((Get-FileHash $winFspMsi -Algorithm SHA256).Hash -ne $expectedWinFspHash) {
  throw 'WinFsp MSI checksum is invalid.'
}

# Always package freshly compiled binaries from the active Ethernet Qt Release build.
cmake --build $build --target savlink-node savlink-desktop --config Release --parallel 4
if ($LASTEXITCODE -ne 0) { throw 'SavLink Release build failed; installer packaging was stopped.' }

# Only this generated staging directory is cleared; INSTALL and user data are preserved.
if (Test-Path $staging) { Remove-Item $staging -Recurse -Force }
New-Item -ItemType Directory -Path $bin -Force | Out-Null

$required = @('savlink-desktop.exe','savlink-node.exe','winfsp-x64.dll')
foreach ($name in $required) {
  $source = Join-Path $build $name
  if (!(Test-Path $source)) { throw "Required installer runtime file missing: $source" }
  Copy-Item $source $bin
}

$logoSource = Join-Path $repo 'apps\windows\assets'
if (!(Test-Path (Join-Path $logoSource 'savlink.svg'))) { throw 'SavLink logo asset is missing.' }
New-Item -ItemType Directory -Path (Join-Path $bin 'assets') -Force | Out-Null
Copy-Item (Join-Path $logoSource 'savlink.svg') (Join-Path $bin 'assets\savlink.svg')
Copy-Item (Join-Path $PSScriptRoot 'Install-SavLinkPrerequisites.ps1') $payload

& $windeploy --release --no-translations --compiler-runtime (Join-Path $bin 'savlink-desktop.exe')
if ($LASTEXITCODE -ne 0) { throw 'Qt runtime deployment failed.' }
$deployedRuntime = @(
  'Qt6Core.dll','Qt6Gui.dll','Qt6Network.dll','Qt6Svg.dll','Qt6Widgets.dll',
  'D3Dcompiler_47.dll','opengl32sw.dll','libgcc_s_seh-1.dll',
  'libstdc++-6.dll','libwinpthread-1.dll','winfsp-x64.dll'
)
foreach ($name in $deployedRuntime) {
  if (!(Test-Path (Join-Path $bin $name))) { throw "Required deployed runtime file missing: $name" }
}

$readme = @'
SavLink for Windows 0.5.11 WinFsp Diagnostics Test Build
========================================

This is a separately staged Windows test build compiled from the current SavLink source tree. Gaming Mode uses 4 MiB read/cache blocks and a 512 MiB cache; Normal Mode retains its 512 KiB blocks and 64 MiB cache. The Gaming Mode preference is selected on the remote PC and applies to newly created mounts. Install this same build on both PCs.

Install
-------
Run SavLink-Windows-Setup-0.5.11-WinFsp-Diagnostics.exe. SavLink is installed per user; Windows requests administrator approval only for WinFsp system components and local-network firewall rules.

Prerequisites
-------------
The installer checks for WinFsp and installs the verified official WinFsp MSI when needed. SavLink itself remains a per-user application.

Network
-------
For a direct Ethernet cable without a router, use Devices > Pair with a PC / Listen for PC pairing. If needed, configure the physical Ethernet adapter on each PC. SavLink independently chooses a random unused 192.168.100.1-254 address per PC. The existing adapter configuration is preserved; restore the temporary address from the Devices page when finished.

Diagnostics
-----------
SavLink records timestamped connection diagnostics on each PC. For this Ethernet test build, logs are stored at:
%LOCALAPPDATA%\SavLink\SavLink-Ethernet-Test\Logs\connection.log
connection.log includes TCP connection attempts, TLS 1.3 handshake progress, peer authentication results, session generations, resets, and transport errors. pairing.log records pairing listener/client attempts, cryptographic identity-proof outcomes, approval decisions, and pairing results. The mount worker log (savlink-S.log) now includes [WinFspStartup] milestones for WinFsp loading, MountState construction, filesystem creation, mount-point setup, dispatcher startup, exact NTSTATUS values, exceptions, and the final FspServiceRunEx exit code in decimal and hexadecimal. These startup messages are emitted even when SAVLINK_DEBUG is not enabled. Neither diagnostic log records private keys, authentication secrets, or file contents. Each connection/pairing log rotates at approximately 5 MB; collect the current logs and any .1 rotated copies from BOTH PCs after a test.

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

& $iscc (Join-Path $PSScriptRoot 'SavLink-059.iss')
if ($LASTEXITCODE -ne 0) { throw 'Inno Setup compilation failed.' }
if (!(Test-Path $outFile)) { throw "Installer output was not created: $outFile" }

$installDir = Join-Path $repo 'INSTALL'
New-Item -ItemType Directory -Path $installDir -Force | Out-Null
$installCopy = Join-Path $installDir (Split-Path $outFile -Leaf)
Copy-Item $outFile $installCopy -Force

Write-Host "WinFsp Diagnostics installer created: $installCopy"
Write-Host "SHA256: $((Get-FileHash $installCopy -Algorithm SHA256).Hash)"
Write-Host "Size: $((Get-Item $installCopy).Length) bytes"
