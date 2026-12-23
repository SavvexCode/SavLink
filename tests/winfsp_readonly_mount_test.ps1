param([Parameter(Mandatory=$true)][string]$ExePath)
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:TEMP ("savlink-winfsp-read-" + [guid]::NewGuid().ToString("N"))
$deviceA = Join-Path $root "device-a"
$deviceB = Join-Path $root "device-b"
$share = Join-Path $deviceA "share"
$nested = Join-Path $share "nested"
$approval = Join-Path $root "approve.txt"
$pairServer = $null
$pairClient = $null
$shareServer = $null
$mount = $null
$mountLetter = @("Z:", "Y:", "X:", "W:", "V:", "U:", "T:", "S:", "R:") | Where-Object { $null -eq (Get-PSDrive -Name $_.Substring(0, 1) -ErrorAction SilentlyContinue) } | Select-Object -First 1
if (-not $mountLetter) { throw "No free drive letter is available for the WinFsp integration test" }
$mountDrive = "$mountLetter\"
function Stop-TestProcess($process) {
    if ($null -eq $process) { return }
    try {
        if (-not $process.HasExited) { $process.Kill(); $process.WaitForExit(5000) | Out-Null }
    } catch {}
}
function Get-FreePort {
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $listener.Start()
    $port = ([Net.IPEndPoint]$listener.LocalEndpoint).Port
    $listener.Stop()
    return $port
}
try {
    New-Item -ItemType Directory -Force $deviceA, $deviceB, $nested | Out-Null
    [IO.File]::WriteAllText((Join-Path $share "root.txt"), "SavLink root read verified")
    [IO.File]::WriteAllText((Join-Path $nested "nested.txt"), "SavLink nested read verified")
    [byte[]]$payload = New-Object byte[] (3MB + 77)
    for ($i = 0; $i -lt $payload.Length; $i++) { $payload[$i] = [byte](($i * 31) % 251) }
    [IO.File]::WriteAllBytes((Join-Path $nested "large.bin"), $payload)
    [IO.File]::WriteAllText($approval, "YES" + [char]13 + [char]10, [Text.Encoding]::ASCII)

    foreach ($device in @($deviceA, $deviceB)) {
        New-Item -ItemType Directory -Force -Path (Join-Path $device ".savlink") | Out-Null
        $init = Start-Process -FilePath $ExePath -ArgumentList @("--crypto-self-test") -WorkingDirectory $device -PassThru -Wait -NoNewWindow
        if ($init.ExitCode -ne 0) { throw "Device identity initialization failed in $device" }
    }

    $pairPort = Get-FreePort
    $pairServer = Start-Process -FilePath $ExePath -ArgumentList @("--pair-listen", "$pairPort") -WorkingDirectory $deviceA -PassThru -WindowStyle Hidden -RedirectStandardInput $approval -RedirectStandardOutput (Join-Path $root "pair-server.out") -RedirectStandardError (Join-Path $root "pair-server.err")
    Start-Sleep -Milliseconds 500
    $pairClient = Start-Process -FilePath $ExePath -ArgumentList @("--pair-connect", "127.0.0.1", "$pairPort") -WorkingDirectory $deviceB -PassThru -Wait -WindowStyle Hidden -RedirectStandardInput $approval -RedirectStandardOutput (Join-Path $root "pair-client.out") -RedirectStandardError (Join-Path $root "pair-client.err")
    if ($pairClient.ExitCode -ne 0) { throw "Pairing client failed: $(Get-Content (Join-Path $root 'pair-client.err') -Raw)" }
    if (-not $pairServer.WaitForExit(15000)) { throw "Pairing listener did not finish after approval" }
    $pairOutput = Get-Content (Join-Path $root "pair-server.out") -Raw
    if ($pairOutput -notmatch "Pairing completed") { throw "Pairing was not confirmed: $pairOutput" }

    $sharePort = Get-FreePort
    $shareServer = Start-Process -FilePath $ExePath -ArgumentList @("--share-listen", $share, "$sharePort") -WorkingDirectory $deviceA -PassThru -WindowStyle Hidden -RedirectStandardOutput (Join-Path $root "share.out") -RedirectStandardError (Join-Path $root "share.err")
    $deadline = (Get-Date).AddSeconds(10)
    $connected = $false
    while ((Get-Date) -lt $deadline) {
        try {
            $tcp = [Net.Sockets.TcpClient]::new()
            $tcp.Connect("127.0.0.1", $sharePort)
            $tcp.Close()
            $connected = $true
            break
        } catch { Start-Sleep -Milliseconds 200 }
    }
    if (-not $connected) { throw "Share server did not start listening" }

    $psi = [Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $ExePath
    $psi.Arguments = "--mount-readonly 127.0.0.1 $sharePort $mountLetter"
    $psi.WorkingDirectory = $deviceB
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $mount = [Diagnostics.Process]::Start($psi)

    $deadline = (Get-Date).AddSeconds(15)
    $mounted = $false
    while ((Get-Date) -lt $deadline) {
        if ($mount.HasExited) {
            $err = $mount.StandardError.ReadToEnd()
            throw "WinFsp mount exited early (code $($mount.ExitCode)): $err"
        }
        if ([IO.Directory]::Exists($mountDrive)) { $mounted = $true; break }
        Start-Sleep -Milliseconds 250
    }
    if (-not $mounted) { throw "Timed out waiting for S: mount" }

    # WinFsp exposes the drive letter before the first remote directory
    # enumeration has necessarily completed. Retry transient startup/cancelled
    # requests rather than treating that brief mount warm-up as a product failure.
    $rootEntries = @()
    $rootDeadline = (Get-Date).AddSeconds(10)
    $rootListed = $false
    while ((Get-Date) -lt $rootDeadline) {
        try {
            $rootEntries = @(Get-ChildItem -LiteralPath $mountDrive -ErrorAction Stop)
            if ($rootEntries.Name -contains "root.txt" -and $rootEntries.Name -contains "nested") {
                $rootListed = $true
                break
            }
        } catch {
            Start-Sleep -Milliseconds 250
            continue
        }
        Start-Sleep -Milliseconds 250
    }
    if (-not $rootListed) {
        throw "WinFsp root directory enumeration did not become ready: $($rootEntries.Name -join ', ')"
    }
    if ($rootEntries.Name -notcontains "root.txt" -or $rootEntries.Name -notcontains "nested") {
        throw "Root directory enumeration did not return expected entries: $($rootEntries.Name -join ', ')"
    }
    # Use .NET path combination for WinFsp drive paths; Join-Path may reject
    # a mounted filesystem before PowerShell has registered it as a PSDrive.
    $nestedPath = [IO.Path]::Combine($mountDrive, "nested")
    $rootFile = [IO.Path]::Combine($mountDrive, "root.txt")
    $nestedFile = [IO.Path]::Combine($nestedPath, "nested.txt")
    $largeFile = [IO.Path]::Combine($nestedPath, "large.bin")
    for ($i = 0; $i -lt 3; $i++) {
        $nestedEntries = @(Get-ChildItem -LiteralPath $nestedPath)
        if ($nestedEntries.Name -notcontains "nested.txt" -or $nestedEntries.Name -notcontains "large.bin") {
            throw "Nested directory enumeration failed on pass $i"
        }
    }
    $rootText = [IO.File]::ReadAllText($rootFile)
    $nestedText = [IO.File]::ReadAllText($nestedFile)
    if ($rootText -ne "SavLink root read verified" -or $nestedText -ne "SavLink nested read verified") {
        throw "Mounted drive text content mismatch"
    }
    $remotePayload = [IO.File]::ReadAllBytes($largeFile)
    $sha = [Security.Cryptography.SHA256]::Create()
    $sourceHash = [Convert]::ToBase64String($sha.ComputeHash($payload))
    $sha.Dispose()
    $sha = [Security.Cryptography.SHA256]::Create()
    $remoteHash = [Convert]::ToBase64String($sha.ComputeHash($remotePayload))
    $sha.Dispose()
    if ($remotePayload.Length -ne $payload.Length -or $remoteHash -ne $sourceHash) {
        throw "Mounted drive large-file read/hash mismatch"
    }

    $writeRejected = $false
    try { [IO.File]::WriteAllText([IO.Path]::Combine($mountDrive, "must-not-exist.txt"), "no") }
    catch { $writeRejected = $true }
    if (-not $writeRejected) { throw "Read-only mount unexpectedly accepted a write" }
    if (Test-Path (Join-Path $share "must-not-exist.txt")) { throw "Read-only test unexpectedly modified the share" }

    Write-Output "Temporary device identity and approved pairing: PASS"
    Write-Output "WinFsp root directory enumeration: PASS"
    Write-Output "WinFsp nested directory enumeration (3 repeated passes): PASS"
    Write-Output "WinFsp root and nested file reads: PASS"
    Write-Output "WinFsp multi-chunk 3 MiB file read and SHA-256 comparison: PASS"
    Write-Output "WinFsp read-only write rejection: PASS"
}
finally {
    if ($null -ne $mount) {
        try {
            if (-not $mount.HasExited) {
                try { $mount.StandardInput.WriteLine(); $mount.StandardInput.Flush() } catch {}
                if (-not $mount.WaitForExit(5000)) { $mount.Kill(); $mount.WaitForExit(5000) | Out-Null }
            }
        } catch { Stop-TestProcess $mount }
    }
    Stop-TestProcess $shareServer
    Stop-TestProcess $pairServer
    Stop-TestProcess $pairClient
    if (Test-Path $root) {
        if ($env:SAVLINK_KEEP_TEST_ARTIFACTS -eq "1") { Write-Output "Coverage artifacts retained at: $root" }
        else { Remove-Item $root -Recurse -Force -ErrorAction SilentlyContinue }
    }
}