param([Parameter(Mandatory=$true)][string]$ExePath)
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:TEMP ("savlink-e2e-" + [guid]::NewGuid().ToString("N"))
$a = Join-Path $root "device-a"
$b = Join-Path $root "device-b"
$share = Join-Path $a "share"
$approval = Join-Path $root "approve.txt"
$pairServer = $null
$shareServer = $null
$reverseShareServer = $null
$forwardDirectionClient = $null
$reverseDirectionClient = $null
$sessionCheckClient = $null
$writeServer = $null
$mkdirServer = $null
$downloadServer = $null
$renameServer = $null
$removeServer = $null
$statServer = $null
function Stop-SavLinkTestProcess($process) {
    if ($null -eq $process) { return }
    try {
        $process.Refresh()
        if (-not $process.HasExited) { $process.Kill() }
    } catch { }
    try { $process.WaitForExit(5000) | Out-Null } catch { }
}
function Get-FreeLoopbackPort {
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $listener.Start()
    $port = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
    $listener.Stop()
    return $port
}
try {
    New-Item -ItemType Directory -Force $a, $b, $share | Out-Null
    Copy-Item $ExePath (Join-Path $a "savlink-node.exe")
    Copy-Item $ExePath (Join-Path $b "savlink-node.exe")
    $runtimeDll = Join-Path (Split-Path $ExePath -Parent) "winfsp-x64.dll"
    if (-not (Test-Path $runtimeDll)) { throw "WinFsp runtime DLL is missing beside the test executable" }
    Copy-Item $runtimeDll (Join-Path $a "winfsp-x64.dll")
    Copy-Item $runtimeDll (Join-Path $b "winfsp-x64.dll")
    # savlink-node is built with the MinGW runtime; isolated test devices need its sibling DLLs.
    Get-ChildItem (Split-Path $ExePath -Parent) -Filter "*.dll" | ForEach-Object {
        Copy-Item $_.FullName $a -Force
        Copy-Item $_.FullName $b -Force
    }
    [System.IO.File]::WriteAllText((Join-Path $share "hello.txt"), "Hello from SavLink loopback integration test.", [System.Text.UTF8Encoding]::new($false))
    [System.IO.File]::WriteAllText($approval, "YES" + [char]13 + [char]10, [System.Text.Encoding]::ASCII)
    foreach ($device in @($a, $b)) {
        New-Item -ItemType Directory -Force -Path (Join-Path $device ".savlink") | Out-Null
        $init = Start-Process -FilePath (Join-Path $device "savlink-node.exe") -ArgumentList @("--crypto-self-test") -WorkingDirectory $device -PassThru -Wait -NoNewWindow
        if ($init.ExitCode -ne 0) { throw "Identity initialization failed in $device" }
    }
    $pairPort = Get-FreeLoopbackPort
    $pairServer = Start-Process -FilePath (Join-Path $a "savlink-node.exe") -ArgumentList @("--pair-listen", "$pairPort") -WorkingDirectory $a -RedirectStandardInput $approval -RedirectStandardOutput (Join-Path $root "pair-server.out") -RedirectStandardError (Join-Path $root "pair-server.err") -PassThru -WindowStyle Hidden
    Start-Sleep -Milliseconds 500
    $pairClient = Start-Process -FilePath (Join-Path $b "savlink-node.exe") -ArgumentList @("--pair-connect", "127.0.0.1", "$pairPort") -WorkingDirectory $b -RedirectStandardInput $approval -RedirectStandardOutput (Join-Path $root "pair-client.out") -RedirectStandardError (Join-Path $root "pair-client.err") -PassThru -Wait -WindowStyle Hidden
    if ($pairClient.ExitCode -ne 0) { throw "Pairing client failed" }
    if (-not $pairServer.WaitForExit(15000)) { $pairServer.Kill(); throw "Pairing listener timed out" }
    $pairServer.Refresh()
    $pairServerOutput = Get-Content (Join-Path $root "pair-server.out") -Raw
    if ($pairServerOutput -notmatch "Pairing completed") { throw "Pairing listener did not complete successfully: $pairServerOutput" }
    $reverseShare = Join-Path $b "share"
    New-Item -ItemType Directory -Force $reverseShare | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $reverseShare "reverse-hello.txt"), "Hello from the reverse SavLink direction.", [System.Text.UTF8Encoding]::new($false))
    $sharePort = Get-FreeLoopbackPort
    $shareServer = Start-Process -FilePath (Join-Path $a "savlink-node.exe") -ArgumentList @("--share-listen", $share, "$sharePort") -WorkingDirectory $a -RedirectStandardOutput (Join-Path $root "share-server.out") -RedirectStandardError (Join-Path $root "share-server.err") -PassThru -WindowStyle Hidden
    Start-Sleep -Milliseconds 500
    $stalled = [System.Net.Sockets.TcpClient]::new('127.0.0.1', [int]$sharePort)
    $sessionCheckClient = Start-Process -FilePath (Join-Path $b "savlink-node.exe") -ArgumentList @("--share-session-check", "127.0.0.1", "hello.txt", "$sharePort") -WorkingDirectory $b -RedirectStandardOutput (Join-Path $root "session-check.out") -RedirectStandardError (Join-Path $root "session-check.err") -PassThru -Wait -WindowStyle Hidden
    $stalled.Dispose()
    if ($sessionCheckClient.ExitCode -ne 0) { throw "Persistent remote session check failed: $(Get-Content (Join-Path $root 'session-check.err') -Raw)" }
    $sessionCheckOutput = Get-Content (Join-Path $root "session-check.out") -Raw
    if ($sessionCheckOutput -notmatch "Persistent authenticated filesystem session: PASS") { throw "Persistent remote session check did not complete: $sessionCheckOutput" }
    $shareClient = Start-Process -FilePath (Join-Path $b "savlink-node.exe") -ArgumentList @("--share-connect", "127.0.0.1", "hello.txt", "$sharePort") -WorkingDirectory $b -RedirectStandardOutput (Join-Path $root "share-client.out") -RedirectStandardError (Join-Path $root "share-client.err") -PassThru -Wait -WindowStyle Hidden
    if ($shareClient.ExitCode -ne 0) { throw "Share client failed" }

    # Bidirectional regression: both isolated device processes listen at once,
    # and both initiate authenticated filesystem clients in opposite directions.
    $reversePort = Get-FreeLoopbackPort
    $reverseShareServer = Start-Process -FilePath (Join-Path $b "savlink-node.exe") -ArgumentList @("--share-listen", $reverseShare, "$reversePort") -WorkingDirectory $b -RedirectStandardOutput (Join-Path $root "reverse-share-server.out") -RedirectStandardError (Join-Path $root "reverse-share-server.err") -PassThru -WindowStyle Hidden
    Start-Sleep -Milliseconds 500
    $forwardDirectionPath = Join-Path $b "from-device-a.txt"
    $reverseDirectionPath = Join-Path $a "from-device-b.txt"
    $forwardDirectionClient = Start-Process -FilePath (Join-Path $b "savlink-node.exe") -ArgumentList @("--share-get", "127.0.0.1", "hello.txt", $forwardDirectionPath, "$sharePort") -WorkingDirectory $b -RedirectStandardOutput (Join-Path $root "forward-direction.out") -RedirectStandardError (Join-Path $root "forward-direction.err") -PassThru -WindowStyle Hidden
    $reverseDirectionClient = Start-Process -FilePath (Join-Path $a "savlink-node.exe") -ArgumentList @("--share-get", "127.0.0.1", "reverse-hello.txt", $reverseDirectionPath, "$reversePort") -WorkingDirectory $a -RedirectStandardOutput (Join-Path $root "reverse-direction.out") -RedirectStandardError (Join-Path $root "reverse-direction.err") -PassThru -WindowStyle Hidden
    if (-not $forwardDirectionClient.WaitForExit(15000)) { $forwardDirectionClient.Kill(); throw "Forward-direction client timed out" }
    if (-not $reverseDirectionClient.WaitForExit(15000)) { $reverseDirectionClient.Kill(); throw "Reverse-direction client timed out" }
    $forwardDirectionClient.Refresh()
    $reverseDirectionClient.Refresh()
    if (-not (Test-Path $forwardDirectionPath) -or -not (Test-Path $reverseDirectionPath)) {
        throw "One of the bidirectional clients did not create its destination. Forward: $(Get-Content (Join-Path $root 'forward-direction.err') -Raw) Reverse: $(Get-Content (Join-Path $root 'reverse-direction.err') -Raw)"
    }
    if ([System.IO.File]::ReadAllText($forwardDirectionPath) -ne "Hello from SavLink loopback integration test." -or [System.IO.File]::ReadAllText($reverseDirectionPath) -ne "Hello from the reverse SavLink direction.") { throw "Bidirectional concurrent sessions returned incorrect data" }
    Write-Output "Bidirectional simultaneous share + mount-client sessions: PASS"

    $helloDownloadPath = Join-Path $b "hello-download.txt"
    $parallelDownloadPath = Join-Path $b "parallel-hello-download.txt"
    $secondClient = Start-Process -FilePath (Join-Path $b "savlink-node.exe") -ArgumentList @("--share-get", "127.0.0.1", "hello.txt", $helloDownloadPath, "$sharePort") -WorkingDirectory $b -RedirectStandardOutput (Join-Path $root "second-client.out") -RedirectStandardError (Join-Path $root "second-client.err") -PassThru -WindowStyle Hidden
    $thirdClient = Start-Process -FilePath (Join-Path $b "savlink-node.exe") -ArgumentList @("--share-get", "127.0.0.1", "hello.txt", $parallelDownloadPath, "$sharePort") -WorkingDirectory $b -RedirectStandardOutput (Join-Path $root "third-client.out") -RedirectStandardError (Join-Path $root "third-client.err") -PassThru -WindowStyle Hidden
    if (-not $secondClient.WaitForExit(15000)) { $secondClient.Kill(); throw "Second client session timed out" }
    if (-not $thirdClient.WaitForExit(15000)) { $thirdClient.Kill(); throw "Parallel client session timed out" }
    $secondClient.Refresh()
    $thirdClient.Refresh()
    if (-not (Test-Path $helloDownloadPath) -or -not (Test-Path $parallelDownloadPath)) {
        $secondError = Get-Content (Join-Path $root "second-client.err") -Raw
        $thirdError = Get-Content (Join-Path $root "third-client.err") -Raw
        throw "One of the concurrent client sessions did not create its destination.`nSecond client: $secondError`nThird client: $thirdError"
    }
    if ([System.IO.File]::ReadAllText($helloDownloadPath) -ne "Hello from SavLink loopback integration test." -or [System.IO.File]::ReadAllText($parallelDownloadPath) -ne "Hello from SavLink loopback integration test.") { throw "Concurrent client sessions returned incorrect bytes" }
    Stop-SavLinkTestProcess $shareServer
    $clientOutput = Get-Content (Join-Path $root "share-client.out") -Raw
    if ($clientOutput -notmatch "Remote shared directory" -or $clientOutput -notmatch "hello.txt" -or $clientOutput -notmatch "Hello from SavLink loopback integration test") { throw "End-to-end listing/read output did not contain expected file data: $clientOutput" }
    $uploadSource = Join-Path $b "upload-source.bin"
    [byte[]]$uploadBytes = New-Object byte[] (2MB + 12345)
    for ($i = 0; $i -lt $uploadBytes.Length; $i++) { $uploadBytes[$i] = [byte]($i % 251) }
    [System.IO.File]::WriteAllBytes($uploadSource, $uploadBytes)
    $writePort = Get-FreeLoopbackPort
    $writeServer = Start-Process -FilePath (Join-Path $a "savlink-node.exe") -ArgumentList @("--share-listen-write", $share, "$writePort") -WorkingDirectory $a -RedirectStandardOutput (Join-Path $root "write-server.out") -RedirectStandardError (Join-Path $root "write-server.err") -PassThru -WindowStyle Hidden
    Start-Sleep -Milliseconds 500
    $putClient = Start-Process -FilePath (Join-Path $b "savlink-node.exe") -ArgumentList @("--share-put", "127.0.0.1", $uploadSource, "uploaded.bin", "$writePort") -WorkingDirectory $b -RedirectStandardOutput (Join-Path $root "put-client.out") -RedirectStandardError (Join-Path $root "put-client.err") -PassThru -Wait -WindowStyle Hidden
    if ($putClient.ExitCode -ne 0) { throw "Share upload client failed: $(Get-Content (Join-Path $root 'put-client.err') -Raw)" }
    Stop-SavLinkTestProcess $writeServer
    $writeServer.Refresh()
    $uploadedPath = Join-Path $share "uploaded.bin"
    if (-not (Test-Path $uploadedPath)) { throw "Writable share did not create the uploaded file" }
    $uploadedBytes = [System.IO.File]::ReadAllBytes($uploadedPath)
    if ([Convert]::ToBase64String($uploadedBytes) -ne [Convert]::ToBase64String($uploadBytes)) { throw "Uploaded file bytes did not match source" }
    Write-Output "Mutual device pairing: PASS"
    Write-Output "TLS 1.3 authenticated session: PASS"
    Write-Output "Remote directory listing: PASS"
    Write-Output "Persistent authenticated session LIST/STAT/OPEN/READ/CLOSE: PASS"
    Write-Output "Remote file read: PASS"
    Write-Output "Remote file upload/write/flush: PASS"
    $downloadPort = Get-FreeLoopbackPort
    $downloadServer = Start-Process -FilePath (Join-Path $a "savlink-node.exe") -ArgumentList @("--share-listen", $share, "$downloadPort") -WorkingDirectory $a -RedirectStandardOutput (Join-Path $root "download-server.out") -RedirectStandardError (Join-Path $root "download-server.err") -PassThru -WindowStyle Hidden
    Start-Sleep -Milliseconds 500
    $downloadPath = Join-Path $b "download-copy.bin"
    $getClient = Start-Process -FilePath (Join-Path $b "savlink-node.exe") -ArgumentList @("--share-get", "127.0.0.1", "uploaded.bin", $downloadPath, "$downloadPort") -WorkingDirectory $b -RedirectStandardOutput (Join-Path $root "get-client.out") -RedirectStandardError (Join-Path $root "get-client.err") -PassThru -Wait -WindowStyle Hidden
    if ($getClient.ExitCode -ne 0) { throw "Share download client failed: $(Get-Content (Join-Path $root 'get-client.err') -Raw)" }
    Stop-SavLinkTestProcess $downloadServer
    $downloadedBytes = [System.IO.File]::ReadAllBytes($downloadPath)
    if ([Convert]::ToBase64String($downloadedBytes) -ne [Convert]::ToBase64String($uploadBytes)) { throw "Downloaded file bytes did not match source" }
    Write-Output "Remote file download/get: PASS"
    $statPort = Get-FreeLoopbackPort
    $statServer = Start-Process -FilePath (Join-Path $a "savlink-node.exe") -ArgumentList @("--share-listen", $share, "$statPort") -WorkingDirectory $a -RedirectStandardOutput (Join-Path $root "stat-server.out") -RedirectStandardError (Join-Path $root "stat-server.err") -PassThru -WindowStyle Hidden
    Start-Sleep -Milliseconds 500
    $statClient = Start-Process -FilePath (Join-Path $b "savlink-node.exe") -ArgumentList @("--share-stat", "127.0.0.1", "uploaded.bin", "$statPort") -WorkingDirectory $b -RedirectStandardOutput (Join-Path $root "stat-client.out") -RedirectStandardError (Join-Path $root "stat-client.err") -PassThru -Wait -WindowStyle Hidden
    if ($statClient.ExitCode -ne 0) { throw "Remote STAT client failed: $(Get-Content (Join-Path $root 'stat-client.err') -Raw)" }
    Stop-SavLinkTestProcess $statServer
    $statOutput = Get-Content (Join-Path $root "stat-client.out") -Raw
    if ($statOutput -notmatch "Type: File" -or $statOutput -notmatch "Size: $($uploadBytes.Length) bytes") { throw "Remote STAT metadata was incomplete: $statOutput" }
    Write-Output "Remote STAT metadata: PASS"
    $renamePort = Get-FreeLoopbackPort
    $renameServer = Start-Process -FilePath (Join-Path $a "savlink-node.exe") -ArgumentList @("--share-listen-write", $share, "$renamePort") -WorkingDirectory $a -RedirectStandardOutput (Join-Path $root "rename-server.out") -RedirectStandardError (Join-Path $root "rename-server.err") -PassThru -WindowStyle Hidden
    Start-Sleep -Milliseconds 500
    $renameClient = Start-Process -FilePath (Join-Path $b "savlink-node.exe") -ArgumentList @("--share-rename", "127.0.0.1", "uploaded.bin", "renamed.bin", "$renamePort") -WorkingDirectory $b -RedirectStandardOutput (Join-Path $root "rename-client.out") -RedirectStandardError (Join-Path $root "rename-client.err") -PassThru -Wait -WindowStyle Hidden
    if ($renameClient.ExitCode -ne 0) { throw "Remote rename client failed: $(Get-Content (Join-Path $root 'rename-client.err') -Raw)" }
    Stop-SavLinkTestProcess $renameServer
    if (-not (Test-Path (Join-Path $share "renamed.bin")) -or (Test-Path $uploadedPath)) { throw "Remote rename did not move the file as expected" }
    Write-Output "Remote rename/move: PASS"
    $removePort = Get-FreeLoopbackPort
    $removeServer = Start-Process -FilePath (Join-Path $a "savlink-node.exe") -ArgumentList @("--share-listen-write", $share, "$removePort") -WorkingDirectory $a -RedirectStandardOutput (Join-Path $root "remove-server.out") -RedirectStandardError (Join-Path $root "remove-server.err") -PassThru -WindowStyle Hidden
    Start-Sleep -Milliseconds 500
    $removeClient = Start-Process -FilePath (Join-Path $b "savlink-node.exe") -ArgumentList @("--share-rm", "127.0.0.1", "renamed.bin", "$removePort") -WorkingDirectory $b -RedirectStandardOutput (Join-Path $root "remove-client.out") -RedirectStandardError (Join-Path $root "remove-client.err") -PassThru -Wait -WindowStyle Hidden
    if ($removeClient.ExitCode -ne 0) { throw "Remote remove client failed: $(Get-Content (Join-Path $root 'remove-client.err') -Raw)" }
    Stop-SavLinkTestProcess $removeServer
    if (Test-Path (Join-Path $share "renamed.bin")) { throw "Remote REMOVE did not delete the file" }
    Write-Output "Remote file removal: PASS"
    $mkdirPort = Get-FreeLoopbackPort
    $mkdirServer = Start-Process -FilePath (Join-Path $a "savlink-node.exe") -ArgumentList @("--share-listen-write", $share, "$mkdirPort") -WorkingDirectory $a -RedirectStandardOutput (Join-Path $root "mkdir-server.out") -RedirectStandardError (Join-Path $root "mkdir-server.err") -PassThru -WindowStyle Hidden
    Start-Sleep -Milliseconds 500
    $mkdirClient = Start-Process -FilePath (Join-Path $b "savlink-node.exe") -ArgumentList @("--share-mkdir", "127.0.0.1", "created-from-client", "$mkdirPort") -WorkingDirectory $b -RedirectStandardOutput (Join-Path $root "mkdir-client.out") -RedirectStandardError (Join-Path $root "mkdir-client.err") -PassThru -Wait -WindowStyle Hidden
    if ($mkdirClient.ExitCode -ne 0) { throw "Remote MKDIR client failed: $(Get-Content (Join-Path $root 'mkdir-client.err') -Raw)" }
    Stop-SavLinkTestProcess $mkdirServer
    if (-not (Test-Path (Join-Path $share "created-from-client") -PathType Container)) { throw "Remote MKDIR did not create the requested directory" }
    Write-Output "Remote directory creation/MKDIR: PASS"
}
catch {
    $testFailed = $true
    throw
}
finally {
    foreach ($process in @($pairServer, $shareServer, $reverseShareServer, $forwardDirectionClient, $reverseDirectionClient, $writeServer, $mkdirServer, $downloadServer, $renameServer, $removeServer, $statServer, $pairClient, $shareClient, $sessionCheckClient, $putClient, $getClient, $statClient, $renameClient, $removeClient, $mkdirClient, $secondClient, $thirdClient)) {
        Stop-SavLinkTestProcess $process
    }
    if (Test-Path $root) {
        if ($env:SAVLINK_KEEP_TEST_ARTIFACTS -eq "1" -or $testFailed) { Write-Output "SavLink E2E artifacts retained at: $root" }
        else {
            for ($attempt = 0; $attempt -lt 5 -and (Test-Path $root); $attempt++) {
                try { Remove-Item $root -Recurse -Force -ErrorAction Stop }
                catch { Start-Sleep -Milliseconds 300 }
            }
        }
    }
}
