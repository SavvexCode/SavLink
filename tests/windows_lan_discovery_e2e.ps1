param([Parameter(Mandatory=$true)][string]$ExePath)
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:TEMP ("savlink-lan-e2e-" + [guid]::NewGuid().ToString("N"))
$a = Join-Path $root "device-a"
$b = Join-Path $root "device-b"
$share = Join-Path $a "share"
$approval = Join-Path $root "approve.txt"
$pairServer = $null
$pairClient = $null
$shareServer = $null
$discoveryClient = $null
$sessionClient = $null

function Stop-TestProcess($process) {
    if ($null -eq $process) { return }
    try {
        $process.Refresh()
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
function Get-LocalIPv4 {
    foreach ($nic in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ($nic.OperationalStatus -ne [Net.NetworkInformation.OperationalStatus]::Up) { continue }
        foreach ($unicast in $nic.GetIPProperties().UnicastAddresses) {
            if ($unicast.Address.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) { continue }
            $ip = $unicast.Address.IPAddressToString
            if ($ip -ne "127.0.0.1") { return $ip }
        }
    }
    throw "No active non-loopback IPv4 address is available for the LAN listener test"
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
    [IO.File]::WriteAllText((Join-Path $share "root.txt"), "SavLink LAN discovery and share endpoint verified")
    [IO.File]::WriteAllText($approval, "YES" + [char]13 + [char]10, [Text.Encoding]::ASCII)

    foreach ($device in @($a, $b)) {
        New-Item -ItemType Directory -Force -Path (Join-Path $device ".savlink") | Out-Null
        $init = Start-Process -FilePath (Join-Path $device "savlink-node.exe") -ArgumentList @("--crypto-self-test") -WorkingDirectory $device -PassThru -Wait -NoNewWindow
        if ($init.ExitCode -ne 0) { throw "Identity initialization failed in $device" }
    }

    $pairPort = Get-FreePort
    $pairServer = Start-Process -FilePath (Join-Path $a "savlink-node.exe") -ArgumentList @("--pair-listen-lan", "$pairPort") -WorkingDirectory $a -PassThru -WindowStyle Hidden -RedirectStandardInput $approval -RedirectStandardOutput (Join-Path $root "pair-server.out") -RedirectStandardError (Join-Path $root "pair-server.err")
    Start-Sleep -Milliseconds 500
    $serverId = (Get-Content (Join-Path $a ".savlink\device-id") -Raw).Trim()
    $pairClient = Start-Process -FilePath (Join-Path $b "savlink-node.exe") -ArgumentList @("--pair-connect-auto", $serverId) -WorkingDirectory $b -PassThru -Wait -WindowStyle Hidden -RedirectStandardInput $approval -RedirectStandardOutput (Join-Path $root "pair-client.out") -RedirectStandardError (Join-Path $root "pair-client.err")
    if ($pairClient.ExitCode -ne 0) { throw "Pairing client failed: $(Get-Content (Join-Path $root 'pair-client.err') -Raw)" }
    if (-not $pairServer.WaitForExit(15000)) { throw "Pairing listener did not finish after approval" }
    $pairOutput = Get-Content (Join-Path $root "pair-server.out") -Raw
    if ($pairOutput -notmatch "Pairing completed") { throw "Pairing was not confirmed: $pairOutput" }

    $localIp = Get-LocalIPv4
    $sharePort = Get-FreePort
    $shareServer = Start-Process -FilePath (Join-Path $a "savlink-node.exe") -ArgumentList @("--share-listen-lan", $share, "$sharePort") -WorkingDirectory $a -PassThru -WindowStyle Hidden -RedirectStandardOutput (Join-Path $root "share-server.out") -RedirectStandardError (Join-Path $root "share-server.err")

    $deadline = (Get-Date).AddSeconds(10)
    $listening = $false
    while ((Get-Date) -lt $deadline) {
        try {
            $tcp = [Net.Sockets.TcpClient]::new()
            $tcp.Connect($localIp, $sharePort)
            $tcp.Close()
            $listening = $true
            break
        } catch { Start-Sleep -Milliseconds 200 }
    }
    if (-not $listening) { throw ("LAN share listener did not accept TCP on " + $localIp + ":" + $sharePort) }

    $discoveryClient = Start-Process -FilePath (Join-Path $b "savlink-node.exe") -ArgumentList @("--discover", "6") -WorkingDirectory $b -PassThru -Wait -WindowStyle Hidden -RedirectStandardOutput (Join-Path $root "discovery.out") -RedirectStandardError (Join-Path $root "discovery.err")
    if ($discoveryClient.ExitCode -ne 0) { throw "Discovery client failed: $(Get-Content (Join-Path $root 'discovery.err') -Raw)" }
    $discoveryOutput = Get-Content (Join-Path $root "discovery.out") -Raw
    $expectedPort = ":" + $sharePort
    if ($discoveryOutput -notmatch "Peer discovered:" -or
        $discoveryOutput -notmatch [regex]::Escape($expectedPort)) {
        throw ("Discovery did not report the live share TCP port " + $sharePort + ". Output: " + $discoveryOutput)
    }

    $sessionClient = Start-Process -FilePath (Join-Path $b "savlink-node.exe") -ArgumentList @("--share-session-check", $localIp, "root.txt", "$sharePort") -WorkingDirectory $b -PassThru -Wait -WindowStyle Hidden -RedirectStandardOutput (Join-Path $root "session.out") -RedirectStandardError (Join-Path $root "session.err")
    if ($sessionClient.ExitCode -ne 0) { throw "Authenticated LAN share session failed: $(Get-Content (Join-Path $root 'session.err') -Raw)" }
    $sessionOutput = Get-Content (Join-Path $root "session.out") -Raw
    if ($sessionOutput -notmatch "Persistent authenticated filesystem session: PASS") { throw "LAN filesystem session did not complete: $sessionOutput" }

    Write-Output "Temporary device identity and approved pairing: PASS"
    Write-Output "LAN listener bound on a non-loopback IPv4 address: PASS"
    Write-Output "Share server multicast announcement: PASS"
    Write-Output "Advertised TCP port matches the live share listener: PASS"
    Write-Output "Authenticated filesystem session over the LAN address: PASS"
}
finally {
    foreach ($process in @($pairServer, $pairClient, $shareServer, $discoveryClient, $sessionClient)) {
        Stop-TestProcess $process
    }
    if (Test-Path $root) {
        if ($env:SAVLINK_KEEP_TEST_ARTIFACTS -eq "1") { Write-Output "LAN test artifacts retained at: $root" }
        else { Remove-Item $root -Recurse -Force -ErrorAction SilentlyContinue }
    }
}
