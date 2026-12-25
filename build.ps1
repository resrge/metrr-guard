# Builds MetrrGuard and its installer on Windows.
#
#   .\build.ps1              service + app + installer
#   .\build.ps1 -SkipService  reuse target\release\metrrguard-dns.exe
#
# Needs: Rust (rustup.rs, with the Visual Studio C++ Build Tools), Node.js 20+,
# and Inno Setup 6 or newer (jrsoftware.org). Output: dist\MetrrGuard-Setup-<version>.exe

param(
    [switch]$SkipService,
    [switch]$SkipApp
)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
Set-Location $root
Start-Transcript -Path "$root\build.log" -Force | Out-Null

trap {
    Write-Host "`nERROR: $_" -ForegroundColor Red
    Stop-Transcript | Out-Null
    exit 1
}

# Check the tools first so a missing one gives a clear message.
function Need($cmd, $what, $url) {
    if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) {
        throw "$what was not found ($cmd). Install it from $url, then open a NEW terminal and try again."
    }
}
if (-not $SkipService) { Need 'cargo' 'Rust' 'https://rustup.rs' }
if (-not $SkipApp) { Need 'npm' 'Node.js' 'https://nodejs.org' }

$version = (Get-Content "$root\app\package.json" -Raw | ConvertFrom-Json).version
Write-Host "Building MetrrGuard $version" -ForegroundColor Cyan

if (-not $SkipService) {
    Write-Host "`n[1/3] Service (Rust)" -ForegroundColor Cyan
    cargo build --release -p metrrguard-dns
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
}

if (-not $SkipApp) {
    Write-Host "`n[2/3] App (Electron)" -ForegroundColor Cyan
    Push-Location "$root\app"
    try {
        if (Test-Path package-lock.json) { cmd /c "npm ci" } else { cmd /c "npm install" }
        if ($LASTEXITCODE -ne 0) { throw "npm install failed" }
        cmd /c "npx electron-builder --win --dir"
        if ($LASTEXITCODE -ne 0) { throw "electron-builder failed" }
    } finally { Pop-Location }
}

Write-Host "`n[3/3] Installer (Inno Setup)" -ForegroundColor Cyan
# Find ISCC.exe from any Inno Setup version (7, 6, ...), newest first.
$roots = @(${env:ProgramFiles}, ${env:ProgramFiles(x86)}, "$env:LOCALAPPDATA\Programs") | Where-Object { $_ }
$iscc = $roots |
    ForEach-Object { Get-ChildItem -Path $_ -Directory -Filter 'Inno Setup*' -ErrorAction SilentlyContinue } |
    Sort-Object { [int]($_.Name -replace '\D', '') } -Descending |
    ForEach-Object { Join-Path $_.FullName 'ISCC.exe' } |
    Where-Object { Test-Path $_ } |
    Select-Object -First 1
if (-not $iscc) { $iscc = (Get-Command ISCC.exe -ErrorAction SilentlyContinue).Source }
if (-not $iscc) { throw "Inno Setup was not found. Install it from https://jrsoftware.org/isdl.php" }
Write-Host "Using $iscc"

& $iscc "$root\installer\metrrguard.iss" "/DAppVersion=$version"
if ($LASTEXITCODE -ne 0) { throw "Inno Setup failed" }

Write-Host "`nDone: dist\MetrrGuard-Setup-$version.exe" -ForegroundColor Green
Stop-Transcript | Out-Null
