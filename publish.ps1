# Builds the installer, creates the GitHub repo if needed, pushes the source,
# and attaches the installer to a DRAFT release for you to publish.
#
#   powershell -ExecutionPolicy Bypass -File .\publish.ps1
#
#   -Private     create the repo as private (in-app updates need a public repo)
#   -SkipBuild   use the installer already in dist\
#   -NoRelease   push the source only
#   -Message     commit message
#
# Needs Git and the GitHub CLI: winget install Git.Git GitHub.cli
# Never force-pushes, and never changes a release that already exists.

param(
    [switch]$Private,
    [switch]$SkipBuild,
    [switch]$NoRelease,
    [string]$Message
)
$ErrorActionPreference = 'Stop'
$owner = 'resrge'
$repo = "$owner/metrr-guard"
$url = "https://github.com/$repo.git"
$root = $PSScriptRoot
Set-Location $root

trap {
    Write-Host "`nERROR: $_" -ForegroundColor Red
    exit 1
}

# Run a command only to see whether it succeeds; its output is hidden.
function Test-Native([scriptblock]$Command) {
    $ErrorActionPreference = 'Continue'
    & $Command 2>&1 | Out-Null
    return ($LASTEXITCODE -eq 0)
}
function Get-Login {
    $ErrorActionPreference = 'Continue'
    $name = & gh api user --jq .login 2>$null
    if ($LASTEXITCODE -eq 0) { return "$name".Trim() }
    return ''
}
function Assert-Ok($what) {
    if ($LASTEXITCODE -ne 0) { throw "$what failed. The message above says why." }
}

foreach ($tool in @(@('git', 'Git.Git'), @('gh', 'GitHub.cli'))) {
    if (-not (Get-Command $tool[0] -ErrorAction SilentlyContinue)) {
        throw "$($tool[0]) was not found. Run: winget install $($tool[1])   then open a NEW terminal and try again."
    }
}

$version = (Get-Content "$root\app\package.json" -Raw | ConvertFrom-Json).version
$tag = "v$version"
$setup = Join-Path $root "dist\MetrrGuard-Setup-$version.exe"

Write-Host "[1/4] GitHub sign-in" -ForegroundColor Cyan
if ((Get-Login) -ne $owner) {
    # Another account may be active; switch to the right one, or sign in.
    $switched = Test-Native { gh auth switch --hostname github.com --user $owner }
    if (-not $switched -or (Get-Login) -ne $owner) {
        Write-Host "Sign in as $owner in the browser window that opens."
        gh auth login --hostname github.com --git-protocol https --web
        Assert-Ok 'GitHub sign-in'
    }
}
$login = Get-Login
if ($login -ne $owner) { throw "Signed in to GitHub as '$login', but this publishes to '$owner'." }
Write-Host "Signed in as $login"

# Build before anything goes online, so a broken build is never published.
Write-Host "`n[2/4] Installer" -ForegroundColor Cyan
if (-not $SkipBuild) {
    $shell = (Get-Process -Id $PID).Path
    & $shell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'build.ps1')
    Assert-Ok 'The build'
}
if (-not $NoRelease -and -not (Test-Path $setup)) { throw "Installer not found: $setup" }

Write-Host "`n[3/4] Source" -ForegroundColor Cyan
if (-not (Test-Path (Join-Path $root '.git'))) {
    git init -b main
    Assert-Ok 'git init'
}
if (-not (Test-Native { git config user.name })) { git config user.name $owner }
if (-not (Test-Native { git config user.email })) {
    # GitHub's no-reply address, so no personal email ends up in the history.
    $id = gh api user --jq .id
    Assert-Ok 'Reading your GitHub account'
    git config user.email "$id+$owner@users.noreply.github.com"
}
git add -A
Assert-Ok 'git add'
if (-not (Test-Native { git diff --cached --quiet })) {
    if (-not $Message) { $Message = "MetrrGuard $version" }
    git commit -q -m $Message
    Assert-Ok 'git commit'
}

if (-not (Test-Native { gh repo view $repo })) {
    $visibility = if ($Private) { '--private' } else { '--public' }
    gh repo create $repo $visibility --description 'Free system-wide ad, tracker and malware blocker for Windows'
    Assert-Ok 'Creating the repo'
}
if (Test-Native { git remote get-url origin }) { git remote set-url origin $url }
else { git remote add origin $url }
Assert-Ok 'Setting the remote'
# Use gh's sign-in for this push, so another saved GitHub account isn't picked up.
git -c credential.helper= -c 'credential.helper=!gh auth git-credential' push -u origin HEAD:main
Assert-Ok 'git push'

Write-Host "`n[4/4] Release" -ForegroundColor Cyan
if ($NoRelease) {
    Write-Host 'Skipped.'
} elseif (Test-Native { gh release view $tag --repo $repo }) {
    Write-Host "$tag already exists, so it was left alone. Raise the version to publish a new one." -ForegroundColor Yellow
} else {
    gh release create $tag $setup --repo $repo --target main --draft --title "MetrrGuard $version" --notes "MetrrGuard $version for Windows 10 and 11 (64-bit). The installer is not code-signed yet, so Windows SmartScreen may warn on first run."
    Assert-Ok 'Creating the release'
    Write-Host "Draft release created. Test the installer, then click Publish at:"
    Write-Host "  https://github.com/$repo/releases"
}
Write-Host "`nDone: https://github.com/$repo" -ForegroundColor Green
