$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$build = Join-Path $repo 'build-ethernet-qt1310'
$payload = Join-Path $repo 'dist\windows\payload'
$bin = Join-Path $payload 'bin'
$out = Join-Path $repo 'dist\windows'
$windeploy = 'C:\Users\user\Qt\6.8.3\mingw_64\bin\windeployqt.exe'
$isccCandidates = @(
  "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
  'C:\Program Files (x86)\Inno Setup 6\ISCC.exe',
  'C:\Program Files\Inno Setup 6\ISCC.exe'
)
$iscc = $isccCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
$winFspMsi = Join-Path $PSScriptRoot 'prerequisites\winfsp-2.2.26323.msi'
if (!(Test-Path $winFspMsi)) {
  New-Item -ItemType Directory -Path (Split-Path $winFspMsi -Parent) -Force | Out-Null
  Invoke-WebRequest -Uri 'https://github.com/winfsp/winfsp/releases/download/v2.2/winfsp-2.2.26323.msi' -OutFile $winFspMsi
}
$expectedWinFspHash = '36CE01F9EEDBBE6842B7FB4BEDC79D7D4F71983E8ACEB6877B46A07B331C7E19'
if (!(Test-Path $winFspMsi)) { throw 'The official WinFsp MSI prerequisite is missing.' }
if ((Get-FileHash $winFspMsi -Algorithm SHA256).Hash -ne $expectedWinFspHash) { throw 'The WinFsp MSI checksum is invalid.' }
if (!(Test-Path $windeploy)) { throw "windeployqt not found: $windeploy" }
if (!$iscc) { throw 'Inno Setup 6 compiler (ISCC.exe) is not installed.' }

cmake --build $build --target savlink-desktop savlink-node -j 4
if ($LASTEXITCODE -ne 0) { throw 'SavLink build failed.' }

if (Test-Path $payload) { Remove-Item $payload -Recurse -Force }
New-Item -ItemType Directory -Path $bin -Force | Out-Null
$required = @(
  'savlink-desktop.exe','savlink-node.exe','Qt6Core.dll','Qt6Gui.dll',
  'Qt6Network.dll','Qt6Svg.dll','Qt6Widgets.dll','D3Dcompiler_47.dll',
  'opengl32sw.dll','libgcc_s_seh-1.dll','libstdc++-6.dll',
  'libwinpthread-1.dll','winfsp-x64.dll'
)
foreach ($name in $required) {
  $source = Join-Path $build $name
  if (!(Test-Path $source)) { throw "Required runtime file missing: $source" }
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
& $windeploy --release --no-translations --compiler-runtime (Join-Path $bin 'savlink-desktop.exe')
if ($LASTEXITCODE -ne 0) { throw 'Qt runtime deployment failed.' }

$readme = @'
SavLink for Windows 0.5.3
=========================

Install
-------
Run SavLink-Windows-Setup-0.5.3.exe. SavLink is installed per user; Windows requests administrator approval only for WinFsp system components and local-network firewall rules.

Prerequisites
-------------
The installer checks for WinFsp and installs the official signed WinFsp MSI when needed. Windows requests administrator approval for the system driver and local-network firewall rules. SavLink itself remains a per-user application.

Network
-------
Both computers must be connected to the same local network. Direct Ethernet connections use automatic link-local addressing when no DHCP server is present. SavLink configures local-subnet-only firewall access for discovery, pairing and sharing.

Security and privacy
--------------------
SavLink shares folders read-only by default and uses trusted-device authentication. Device identity and trusted-device records are stored in the current Windows user's local application data and are preserved across application updates. Only pair devices you control and verify the displayed fingerprint before approving.

Third-party notices
-------------------
WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos.
WinFsp project: https://github.com/winfsp/winfsp
WinFsp is distributed under GPLv3 with a special exception for FLOSS software. Its official unmodified installer is included.

Uninstall
---------
Use Windows Settings > Apps > Installed apps > SavLink. The uninstaller removes SavLink's local-network firewall rules. Your device identity and trusted-device records are kept separately from the program files.
'@
Set-Content -Path (Join-Path $out 'README-INSTALL.txt') -Value $readme -Encoding UTF8
& $iscc (Join-Path $PSScriptRoot 'SavLink.iss')
if ($LASTEXITCODE -ne 0) { throw 'Inno Setup compilation failed.' }
Write-Host "Installer created: $(Join-Path $out 'SavLink-Windows-Setup-0.5.3.exe')"
