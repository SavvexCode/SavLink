param([Parameter(Mandatory=$true)][string]$ExePath)
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:TEMP ("savlink-winfsp-write-" + [guid]::NewGuid().ToString("N"))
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
    $shareServer = Start-Process -FilePath $ExePath -ArgumentList @("--share-listen-write", $share, "$sharePort") -WorkingDirectory $deviceA -PassThru -WindowStyle Hidden -RedirectStandardOutput (Join-Path $root "share.out") -RedirectStandardError (Join-Path $root "share.err")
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
    $psi.Arguments = "--mount-writable 127.0.0.1 $sharePort $mountLetter"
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

    $rootEntries = @(Get-ChildItem -LiteralPath $mountDrive)
    if ($rootEntries.Name -notcontains "root.txt" -or $rootEntries.Name -notcontains "nested") {
        throw "Root directory enumeration did not return expected entries: $($rootEntries.Name -join ', ')"
    }
    for ($i = 0; $i -lt 3; $i++) {
        $nestedEntries = @(Get-ChildItem -LiteralPath (Join-Path $mountDrive "nested"))
        if ($nestedEntries.Name -notcontains "nested.txt" -or $nestedEntries.Name -notcontains "large.bin") {
            throw "Nested directory enumeration failed on pass $i"
        }
    }
    $rootText = [IO.File]::ReadAllText((Join-Path $mountDrive "root.txt"))
    $nestedText = [IO.File]::ReadAllText((Join-Path $mountDrive "nested\nested.txt"))
    if ($rootText -ne "SavLink root read verified" -or $nestedText -ne "SavLink nested read verified") {
        throw "Mounted drive text content mismatch"
    }
    $remotePayload = [IO.File]::ReadAllBytes((Join-Path $mountDrive "nested\large.bin"))
    $sha = [Security.Cryptography.SHA256]::Create()
    $sourceHash = [Convert]::ToBase64String($sha.ComputeHash($payload))
    $sha.Dispose()
    $sha = [Security.Cryptography.SHA256]::Create()
    $remoteHash = [Convert]::ToBase64String($sha.ComputeHash($remotePayload))
    $sha.Dispose()
    if ($remotePayload.Length -ne $payload.Length -or $remoteHash -ne $sourceHash) {
        throw "Mounted drive large-file read/hash mismatch"
    }

    $uploadPath = Join-Path $mountDrive "windows-upload.txt"
    [IO.File]::WriteAllText($uploadPath, "SavLink Windows-to-peer write verified")
    if ([IO.File]::ReadAllText((Join-Path $share "windows-upload.txt")) -ne "SavLink Windows-to-peer write verified") { throw "Windows-to-peer upload content mismatch" }
    $downloadPath = Join-Path $root "downloaded-from-share.txt"
    [IO.File]::Copy((Join-Path $mountDrive "root.txt"), $downloadPath)
    if ([IO.File]::ReadAllText($downloadPath) -ne "SavLink root read verified") { throw "Peer-to-Windows download mismatch" }
    $newDir = Join-Path $mountDrive "created-folder"
    New-Item -ItemType Directory -Path $newDir | Out-Null
    [IO.File]::WriteAllText((Join-Path $newDir "inside.txt"), "directory write")
    Rename-Item -LiteralPath (Join-Path $newDir "inside.txt") -NewName "renamed.txt"
    if (-not (Test-Path (Join-Path $share "created-folder\renamed.txt"))) { throw "Remote rename failed" }
    Remove-Item -LiteralPath (Join-Path $newDir "renamed.txt")
    if (Test-Path (Join-Path $share "created-folder\renamed.txt")) { throw "Remote delete failed" }
    Remove-Item -LiteralPath $newDir
    Write-Output "Temporary device identity and approved pairing: PASS"
    Write-Output "WinFsp root and nested enumeration and reads: PASS"
    Write-Output "WinFsp multi-chunk 3 MiB read and SHA-256 comparison: PASS"
    Write-Output "Windows-to-peer file write and peer-to-Windows file copy: PASS"
    Write-Output "Remote directory creation, rename and delete: PASS"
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
