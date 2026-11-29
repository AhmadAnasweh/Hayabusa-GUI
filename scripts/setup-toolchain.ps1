# setup-toolchain.ps1 - installs the build toolchain for 1.exe into E:\tools (no system-wide changes
# other than Visual C++ Build Tools, which Rust's MSVC target requires).
# Every download is verified against the publisher's SHA-256 before use.
# Usage: powershell -ExecutionPolicy Bypass -File scripts\setup-toolchain.ps1
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Tools = 'E:\tools'
$Dl = 'E:\_staging\toolchain-dl'
New-Item -ItemType Directory -Force $Tools, $Dl | Out-Null
$UA = @{ 'User-Agent' = 'soc-tool-setup' }

function Get-Verified([string]$Url, [string]$Out, [string]$Sha256) {
    if (-not (Test-Path $Out)) { Invoke-WebRequest -UseBasicParsing -Headers $UA -Uri $Url -OutFile $Out }
    $actual = (Get-FileHash -Algorithm SHA256 $Out).Hash.ToLower()
    if ($actual -ne $Sha256.ToLower()) { Remove-Item $Out -Force; throw "SHA-256 mismatch for $Url`n expected $Sha256`n actual   $actual" }
    Write-Host "verified $([IO.Path]::GetFileName($Out)) $actual"
}

# ---- Git (MinGit, portable) ----
$gitRel = Invoke-RestMethod -Headers $UA 'https://api.github.com/repos/git-for-windows/git/releases/latest'
$gitAsset = @($gitRel.assets) | Where-Object { $_.name -match '^MinGit-[\d.]+-64-bit\.zip$' } | Select-Object -First 1
if (-not (Test-Path "$Tools\git\cmd\git.exe")) {
    Get-Verified $gitAsset.browser_download_url "$Dl\$($gitAsset.name)" ($gitAsset.digest -replace '^sha256:', '')
    Expand-Archive "$Dl\$($gitAsset.name)" "$Tools\git" -Force
}

# ---- Node.js LTS (zip) ----
$nodeIndex = Invoke-RestMethod -Headers $UA 'https://nodejs.org/dist/index.json'
$lts = ($nodeIndex | Where-Object { $_.lts } | Select-Object -First 1).version
$nodeName = "node-$lts-win-x64"
if (-not (Test-Path "$Tools\node\node.exe")) {
    $sums = (Invoke-WebRequest -UseBasicParsing -Headers $UA "https://nodejs.org/dist/$lts/SHASUMS256.txt").Content
    $sha = ($sums -split "`n" | Where-Object { $_ -match "\s$nodeName\.zip$" }) -replace '\s.*$', ''
    Get-Verified "https://nodejs.org/dist/$lts/$nodeName.zip" "$Dl\$nodeName.zip" $sha
    Expand-Archive "$Dl\$nodeName.zip" "$Tools" -Force
    if (Test-Path "$Tools\node") { Remove-Item "$Tools\node" -Recurse -Force }
    Rename-Item "$Tools\$nodeName" 'node'
}

# ---- Rust (rustup, MSVC host) with homes on E: ----
$env:RUSTUP_HOME = "$Tools\rustup"; $env:CARGO_HOME = "$Tools\cargo"
if (-not (Test-Path "$Tools\cargo\bin\cargo.exe")) {
    $base = 'https://static.rust-lang.org/rustup/dist/x86_64-pc-windows-msvc/rustup-init.exe'
    $raw = (Invoke-WebRequest -UseBasicParsing -Headers $UA "$base.sha256").Content
    if ($raw -is [byte[]]) { $raw = [Text.Encoding]::ASCII.GetString($raw) }
    $sha = ($raw.Trim() -split '\s+')[0]
    Get-Verified $base "$Dl\rustup-init.exe" $sha
    & "$Dl\rustup-init.exe" -y --no-modify-path --default-toolchain stable --profile minimal --default-host x86_64-pc-windows-msvc
    if ($LASTEXITCODE -ne 0) { throw "rustup-init failed: $LASTEXITCODE" }
}

# ---- Visual C++ Build Tools (needed by the MSVC linker) ----
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$haveVC = (Test-Path $vswhere) -and (& $vswhere -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath)
if (-not $haveVC) {
    Invoke-WebRequest -UseBasicParsing -Headers $UA 'https://aka.ms/vs/17/release/vs_BuildTools.exe' -OutFile "$Dl\vs_BuildTools.exe"
    $sig = Get-AuthenticodeSignature "$Dl\vs_BuildTools.exe"
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Microsoft Corporation') { throw "vs_BuildTools.exe signature invalid: $($sig.Status)" }
    $p = Start-Process "$Dl\vs_BuildTools.exe" -Wait -PassThru -ArgumentList @(
        '--quiet', '--wait', '--norestart', '--nocache',
        '--installPath', 'E:\BuildTools',
        '--add', 'Microsoft.VisualStudio.Workload.VCTools',
        '--add', 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64',
        '--add', 'Microsoft.VisualStudio.Component.Windows11SDK.22621')
    if ($p.ExitCode -notin 0, 3010) { throw "Build Tools install failed: $($p.ExitCode)" }
}

# ---- Environment for this user (PATH + Rust homes) ----
[Environment]::SetEnvironmentVariable('RUSTUP_HOME', "$Tools\rustup", 'User')
[Environment]::SetEnvironmentVariable('CARGO_HOME', "$Tools\cargo", 'User')
[Environment]::SetEnvironmentVariable('PLAYWRIGHT_BROWSERS_PATH', "$Tools\ms-playwright", 'User')
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
foreach ($p in "$Tools\git\cmd", "$Tools\node", "$Tools\cargo\bin") {
    if ($userPath -notlike "*$p*") { $userPath = "$p;$userPath" }
}
[Environment]::SetEnvironmentVariable('Path', $userPath, 'User')
Write-Host 'Toolchain ready. Open a new shell (or run scripts\env.ps1) to pick up PATH.'
