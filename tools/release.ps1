<#
.SYNOPSIS
  Release a new version of netblur: version bump, wheel, checksum pin for the Claude plugin,
  tests, commit, tag, push and GitHub release with the wheel attached.

.DESCRIPTION
  Run it from anywhere, with a clean main branch that is up to date with origin and a
  "### <version>" section already written at the top of CHANGELOG.md.

  Steps:
    1. Checks: clean main branch, not behind origin, new version greater than the current one,
       tag not used yet, GitHub CLI signed in, CHANGELOG.md section present.
    2. Sets the version in netblur.py and in both plugin manifests.
    3. Builds the wheel, checks that its netblur.py is the repository's, computes its SHA-256 and
       pins version and checksum in plugin/skills/netblur/SKILL.md.
    4. Runs the test suite.
    5. Shows the changes and asks for confirmation, then commits, tags, pushes and creates the
       GitHub release with the wheel and the changelog section as notes.
    6. Downloads the wheel from the release with pip, checksum included, to prove the pinned
       command in the skill works, and copies netblur.py and README.md to the install folder.

  With -DryRun it stops before the commit and leaves the changes in the working tree, so you can
  look at them (git diff) and discard them (git checkout -- . ; git clean -fd plugin).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File tools\release.ps1 -Version 3.8

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File tools\release.ps1 -Version 3.8 -DryRun
#>
param(
    [Parameter(Mandatory = $true)][string]$Version,
    [string]$Message,
    [string]$InstallDir = 'C:\Tools\netblur',
    [switch]$DryRun,
    [switch]$Yes
)

$ErrorActionPreference = 'Stop'
$Repo = Split-Path -Parent $PSScriptRoot
$Owner = 'manuelveronesi/netblur'
$Utf8 = New-Object System.Text.UTF8Encoding $false

function Step($text) { Write-Host ''; Write-Host "== $text" -ForegroundColor Cyan }
function Fail($text) { Write-Host "STOP: $text" -ForegroundColor Red; exit 1 }
function ReadText($rel) { [IO.File]::ReadAllText((Join-Path $Repo $rel), $Utf8) }
function WriteText($rel, $text) { [IO.File]::WriteAllText((Join-Path $Repo $rel), $text, $Utf8) }

function ReplaceOnce($rel, $pattern, $replacement) {
    $text = ReadText $rel
    $found = [regex]::Matches($text, $pattern).Count
    if ($found -ne 1) { Fail "$rel`: expected one match of $pattern, found $found" }
    WriteText $rel ([regex]::Replace($text, $pattern, $replacement))
    Write-Host "  updated $rel"
}

# The program, not this script's Git function: PowerShell names ignore case.
$GitExe = (Get-Command git -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source

function Git {
    $ErrorActionPreference = 'Continue'  # git writes progress to stderr: not an error by itself
    $out = & $GitExe -C $Repo @args 2>&1
    if ($LASTEXITCODE -ne 0) { Fail "git $($args -join ' ') failed:`n$out" }
    return $out
}

$Python = if (Get-Command py -ErrorAction SilentlyContinue) { 'py' } elseif (Get-Command python3 -ErrorAction SilentlyContinue) { 'python3' } else { 'python' }
$Gh = if (Get-Command gh -ErrorAction SilentlyContinue) { 'gh' } else { 'C:\Program Files\GitHub CLI\gh.exe' }

# ------------------------------------------------------------------ 1. checks
Step "Checks for netblur $Version"
if ($Version -notmatch '^\d+\.\d+(\.\d+)?$') { Fail "the version must look like 3.8 or 3.8.1" }

$branch = (Git rev-parse --abbrev-ref HEAD) -join ''
if ($branch -ne 'main') { Fail "you are on branch $branch, switch to main" }
$dirty = Git status --porcelain
if ($dirty) { Fail "the working tree has uncommitted changes:`n$($dirty -join "`n")" }
Git fetch -q origin | Out-Null
$behind = [int]((Git rev-list --count HEAD..origin/main) -join '')
if ($behind -gt 0) { Fail "main is $behind commit(s) behind origin: run git pull first" }

$current = [regex]::Match((ReadText 'netblur.py'), "(?m)^VERSION = '([^']+)'").Groups[1].Value
if (-not $current) { Fail "VERSION not found in netblur.py" }
if ([version]$Version -le [version]$current) { Fail "version $Version is not greater than the current $current" }
Write-Host "  current version $current, new version $Version"

if (& $GitExe -C $Repo tag -l "v$Version") { Fail "tag v$Version already exists locally" }
if (& $GitExe -C $Repo ls-remote --tags origin "v$Version") { Fail "tag v$Version already exists on GitHub" }

if (-not $DryRun) {
    & $Gh auth status *> $null
    if ($LASTEXITCODE -ne 0) { Fail "GitHub CLI is not signed in: run gh auth login" }
}

$changelog = ReadText 'CHANGELOG.md'
$section = [regex]::Match($changelog, "(?ms)^### $([regex]::Escape($Version))\s*\n(.*?)(?=^### |\z)")
if (-not $section.Success -or -not $section.Groups[1].Value.Trim()) {
    if ($DryRun) { Write-Host "  WARNING: no '### $Version' section in CHANGELOG.md, required for the real release" -ForegroundColor Yellow }
    else { Fail "write the '### $Version' section at the top of CHANGELOG.md and commit it first" }
}
$notes = if ($section.Success) { $section.Groups[1].Value.Trim() } else { '' }

# ------------------------------------------------------------------ 2. version
Step "Version $Version in netblur.py and in the plugin manifests"
ReplaceOnce 'netblur.py' "(?m)^VERSION = '[^']+'" "VERSION = '$Version'"
ReplaceOnce '.claude-plugin/plugin.json' '"version": "[^"]+"' "`"version`": `"$Version`""
ReplaceOnce 'plugin/.claude-plugin/plugin.json' '"version": "[^"]+"' "`"version`": `"$Version`""

# ------------------------------------------------------------------ 3. wheel and checksum
Step "Wheel and SHA-256"
$dist = Join-Path ([IO.Path]::GetTempPath()) "netblur-release-$Version"
if (Test-Path $dist) { Remove-Item $dist -Recurse -Force }
Push-Location $Repo
try {
    & $Python -m pip wheel . --no-deps -q --disable-pip-version-check -w $dist
    if ($LASTEXITCODE -ne 0) { Fail "the wheel could not be built" }
} finally {
    foreach ($leftover in 'build', 'netblur.egg-info') {
        if (Test-Path (Join-Path $Repo $leftover)) { Remove-Item (Join-Path $Repo $leftover) -Recurse -Force }
    }
    Pop-Location
}
$wheelName = "netblur-$Version-py3-none-any.whl"
$wheel = Join-Path $dist $wheelName
if (-not (Test-Path $wheel)) { Fail "expected $wheelName in $dist" }

Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [IO.Compression.ZipFile]::OpenRead($wheel)
try {
    $entry = $zip.GetEntry('netblur.py')
    $reader = New-Object IO.StreamReader($entry.Open(), $Utf8)
    $inWheel = $reader.ReadToEnd(); $reader.Close()
} finally { $zip.Dispose() }
if ($inWheel -ne (ReadText 'netblur.py')) { Fail "the netblur.py inside the wheel differs from the repository's" }

$sha = (Get-FileHash $wheel -Algorithm SHA256).Hash.ToLower()
Write-Host "  $wheelName"
Write-Host "  sha256 $sha"
ReplaceOnce 'plugin/skills/netblur/SKILL.md' '/releases/download/v[^/]+/netblur-[^-]+-py3-none-any\.whl#sha256=[0-9a-f]{64}' "/releases/download/v$Version/$wheelName#sha256=$sha"
ReplaceOnce 'plugin/skills/netblur/SKILL.md' 'version older than [0-9.]+' "version older than $Version"

# ------------------------------------------------------------------ 4. tests and local install
Step "Tests"
Push-Location $Repo
$ErrorActionPreference = 'Continue'
try { $testOut = & $Python -I tests/run_tests.py 2>&1 | ForEach-Object { "$_" } } finally { Pop-Location; $ErrorActionPreference = 'Stop' }
$testOut | Where-Object { $_ -match '^(FAIL|SKIP)' } | ForEach-Object { Write-Host "  $_" }
if (-not ($testOut -match '^All checks passed')) { Fail "the tests did not pass, nothing was committed (see git diff)" }
Write-Host "  all checks passed"


if ($DryRun) {
    Step "Dry run: stopped before the commit"
    Git status --short | ForEach-Object { Write-Host "  $_" }
    Write-Host "  wheel left in $dist"
    Write-Host "  to discard the changes: git -C `"$Repo`" checkout -- ."
    exit 0
}

# ------------------------------------------------------------------ 5. publish
Step "Changes to publish"
Git status --short | ForEach-Object { Write-Host "  $_" }
if (-not $Yes) {
    $answer = Read-Host "Commit, tag v$Version, push and create the GitHub release? (y/N)"
    if ($answer -notmatch '^(y|yes|s|si)$') { Write-Host "Stopped, the changes stay in the working tree."; exit 0 }
}
if (-not $Message) { $Message = "Release $Version" }
Git add -A | Out-Null
Git commit -q -m $Message | Out-Null
Git tag -a "v$Version" -m "netblur $Version" | Out-Null
Git push -q origin main "v$Version" | Out-Null
Write-Host "  pushed $((Git log --format='%h %s' -1) -join '') and tag v$Version"

$notesFile = Join-Path $dist 'notes.md'
$body = "The wheel attached to this release is the package the netblur plugin for Claude installs when netblur is missing, pinned by version and SHA-256 checksum.`n`nSHA-256 of ``$wheelName``: ``$sha```n`n### $Version`n$notes`n`nFull list in [CHANGELOG.md](https://github.com/$Owner/blob/main/CHANGELOG.md).`n"
[IO.File]::WriteAllText($notesFile, $body, $Utf8)
& $Gh release create "v$Version" $wheel -R $Owner --title "netblur $Version" --notes-file $notesFile
if ($LASTEXITCODE -ne 0) { Fail "the release was not created: commit and tag are already on GitHub, run gh release create v$Version by hand" }

# ------------------------------------------------------------------ 6. verify
Step "Verify the pinned install command"
$check = Join-Path $dist 'pipcheck'
& $Python -m pip download --no-deps -q --disable-pip-version-check -d $check "https://github.com/$Owner/releases/download/v$Version/$wheelName#sha256=$sha"
if ($LASTEXITCODE -ne 0) { Fail "pip could not download the wheel from the release with the pinned checksum" }
Remove-Item $dist -Recurse -Force
Write-Host "  pip downloads the wheel from the release and accepts its checksum"

if ($InstallDir -and (Test-Path $InstallDir)) {
    foreach ($f in 'netblur.py', 'README.md') { Copy-Item (Join-Path $Repo $f) (Join-Path $InstallDir $f) -Force }
    Write-Host "  copied netblur.py and README.md to $InstallDir"
}

Step "Done"
Write-Host "  Release: https://github.com/$Owner/releases/tag/v$Version"
Write-Host "  Next: open the netblur submission in the Claude directory and press Submit latest version."
