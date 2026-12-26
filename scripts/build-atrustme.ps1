param(
    [switch]$DebugBuild
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

# tun2socks' Windows build needs GNU make, clang/llvm-ar and a POSIX sh.
# The default paths below match the packages installed with:
#   winget install ezwinports.make
#   winget install LLVM.LLVM
$makeDir = Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WinGet\Packages" `
    -Recurse -Filter make.exe -ErrorAction SilentlyContinue |
    Select-Object -First 1 -ExpandProperty DirectoryName
$llvmDir = "C:\Program Files\LLVM\bin"
$gitUsr = "C:\Program Files\Git\usr\bin"
$parts = @()
if (Test-Path $llvmDir) { $parts += $llvmDir }
if ($makeDir) { $parts += $makeDir }
if (Test-Path $gitUsr) { $parts += $gitUsr }
if ($parts.Count -gt 0) {
    $env:PATH = ($parts -join ";") + ";" + $env:PATH
}

$tmp = Join-Path $root "target\clang-tmp"
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
$env:TMP = $tmp
$env:TEMP = $tmp
$env:TMPDIR = $tmp

if ($DebugBuild) {
    cargo build --features gui,tun,webview --bin aTrustMe --bin sdu-connect-webview
    $targetDir = "debug"
} else {
    cargo build --release --features gui,tun,webview --bin aTrustMe --bin sdu-connect-webview
    $targetDir = "release"
}
if ($LASTEXITCODE -ne 0) {
    throw "cargo build failed"
}

$dll = Get-ChildItem "$env:USERPROFILE\.cargo\registry\src" -Recurse -Filter wintun.dll `
    -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -like "*amd64*" } |
    Select-Object -First 1
if ($dll) {
    Copy-Item $dll.FullName (Join-Path $root "target\$targetDir\wintun.dll") -Force
} else {
    Write-Warning "wintun.dll was not found; TUN mode needs it next to aTrustMe.exe"
}

Write-Host ""
Write-Host "Built: $(Join-Path $root "target\$targetDir\aTrustMe.exe")"
Write-Host "Helper: $(Join-Path $root "target\$targetDir\sdu-connect-webview.exe")"
