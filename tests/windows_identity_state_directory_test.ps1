param(
    [Parameter(Mandatory=$true)][string]$ExePath
)
$ErrorActionPreference = "Stop"
$root = Join-Path $env:TEMP ("SavLink-identity-test-" + [guid]::NewGuid().ToString("N"))
$state = Join-Path $root "state"
$work = Join-Path $root "unrelated-working-directory"
New-Item -ItemType Directory -Force -Path $state, $work | Out-Null
$previousHome = $env:SAVLINK_HOME
try {
    $env:SAVLINK_HOME = $state
    Push-Location $work
    try {
        & $ExePath --crypto-self-test
        if ($LASTEXITCODE -ne 0) { throw "First identity/signature self-test failed ($LASTEXITCODE)." }
        $idPath = Join-Path $state "device-id"
        $keyPath = Join-Path $state "signing-key"
        if (!(Test-Path $idPath) -or !(Test-Path $keyPath)) {
            throw "Identity files were not created in SAVLINK_HOME."
        }
        $firstId = [IO.File]::ReadAllBytes($idPath)
        $firstKey = [IO.File]::ReadAllBytes($keyPath)
        if (Test-Path (Join-Path $work ".savlink")) {
            throw "Identity was incorrectly created relative to the working directory."
        }
        & $ExePath --crypto-self-test
        if ($LASTEXITCODE -ne 0) { throw "Second identity/signature self-test failed ($LASTEXITCODE)." }
        if ([Convert]::ToBase64String($firstId) -ne [Convert]::ToBase64String([IO.File]::ReadAllBytes($idPath))) {
            throw "Device identity changed across process restarts."
        }
        if ([Convert]::ToBase64String($firstKey) -ne [Convert]::ToBase64String([IO.File]::ReadAllBytes($keyPath))) {
            throw "Signing key changed across process restarts."
        }
        Write-Host "Identity state-directory isolation and persistence: PASS"
    } finally {
        Pop-Location
    }
} finally {
    $env:SAVLINK_HOME = $previousHome
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
