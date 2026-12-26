param(
    [string]$Server = "https://vpn.sdu.edu.cn",
    [switch]$ListResources,
    [switch]$Insecure,
    [switch]$KeepSession,
    [string]$Socks5 = "127.0.0.1:1080"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    # The WebView helper may run with a restricted TEMP directory; keep the
    # short-lived session file under the project's writable target directory.
    $tmpDir = Join-Path $root "target"
    New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
    $tmp = Join-Path $tmpDir ("cas-session-" + [guid]::NewGuid().ToString("N") + ".json")
    $smsCodeFile = Join-Path $tmpDir "sdu-sms-code.txt"
    Remove-Item $smsCodeFile -ErrorAction SilentlyContinue
    $webArgs = @(
        "run", "--quiet", "--features", "webview", "--bin", "sdu-connect-webview",
        "--", "--server", $Server, "--output", $tmp
    )
    if ($Insecure) { $webArgs += "--insecure" }

    Write-Host "Opening CAS login WebView..."
    $webExit = 1
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        & cargo @webArgs
        $webExit = $LASTEXITCODE
        if ($webExit -eq 0) { break }
        if ($webExit -eq 2) { throw "WebView window closed before login completed" }
        if ($attempt -lt 3) {
            Write-Host "WebView failed (exit $webExit), retrying in 2 seconds..."
            Start-Sleep -Seconds 2
        }
    }
    if ($webExit -ne 0) { throw "webview exited with code $webExit" }
    if (-not (Test-Path $tmp)) { throw "WebView did not produce a CAS session file" }
    $sessionSize = (Get-Item $tmp).Length
    if ($sessionSize -le 0) { throw "captured CAS session file is empty" }
    $cleanup = $true

    $cliArgs = @(
        "run", "--quiet", "--bin", "sdu-connect", "--",
        "--server", $Server, "--username", "cas", "--cas-webview-session", $tmp,
        "--sms-code-file", $smsCodeFile
    )
    if (-not $Insecure) { $cliArgs += "--verify-tls" }
    if ($ListResources) {
        $cliArgs += "--list-resources"
    } else {
    Write-Host "CAS login captured. Starting SOCKS5 on $Socks5 ..."
        $cliArgs += @("--socks5", $Socks5)
    }

    Write-Host "If SMS verification is requested, write the code to: $smsCodeFile"
    & cargo @cliArgs
    $code = $LASTEXITCODE
    if ($code -eq 0) {
        if ($KeepSession) {
            $cleanup = $false
            Write-Host "Session kept for reuse: $tmp"
        } else {
            Remove-Item $tmp -ErrorAction SilentlyContinue
        }
    } else {
        $cleanup = $false
        Write-Host "CLI failed; session file kept for diagnosis: $tmp"
    }
    exit $code
}
finally {
    if ($cleanup -and $tmp -and (Test-Path $tmp)) { Remove-Item $tmp -ErrorAction SilentlyContinue }
    if ($smsCodeFile -and (Test-Path $smsCodeFile)) { Remove-Item $smsCodeFile -ErrorAction SilentlyContinue }
    Pop-Location
}
