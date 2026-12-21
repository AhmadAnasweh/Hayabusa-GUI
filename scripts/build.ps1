# build.ps1 - produce dist\Hayabusa-GUI.exe (the launcher: local web server with the web UI and the hash-pinned
# Hayabusa compiled in; double-click opens the UI in the default browser), dist\soc-server.exe (the same server as a
# command line tool for scripts and tests) and dist\rules (community Sigma packs + the analyst's custom rule folder).
# The web UI is built first: the launcher embeds frontend\dist.
# Usage: powershell -ExecutionPolicy Bypass -File scripts\build.ps1 [-SkipFrontend] [-SkipBundle]
#   -SkipBundle: reuse target\hayabusa-bundle.zip (staging 5,000 rule files is slow on a hard disk with on-access AV scanning)
param([switch]$SkipFrontend, [switch]$SkipBundle)
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'env.ps1')
Set-Location $Root

# 1. Pinned, verified Hayabusa in vendor\hayabusa
$exe = Join-Path $Root 'vendor\hayabusa\hayabusa-4.4.0-win-x64.exe'
$want = 'b73e41ca75f1f79348550242cd02a9d37207240cd72b1256549ee704969bf403'
if (-not (Test-Path $exe) -or (Get-FileHash -Algorithm SHA256 $exe).Hash.ToLower() -ne $want) {
    & (Join-Path $PSScriptRoot 'fetch-hayabusa.ps1')
}
# soc-tool's own Sigma correlation rules always refreshed from source
$own = Join-Path $Root 'vendor\hayabusa\soc-tool-rules'
if (Test-Path $own) { Remove-Item $own -Recurse -Force }
Copy-Item (Join-Path $Root 'rules\soc-tool') $own -Recurse

# 2. Bundle zip (rules/.git kept only for HEAD/refs, which record the rules commit)
$stage = Join-Path $Root 'target\hayabusa-stage'
$zip = Join-Path $Root 'target\hayabusa-bundle.zip'
if ($SkipBundle -and (Test-Path $zip)) {
    Write-Host ("Hayabusa bundle reused: {0:N1} MB" -f ((Get-Item $zip).Length / 1MB))
} else {
    if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
    New-Item -ItemType Directory -Force (Join-Path $Root 'target') | Out-Null
    robocopy (Join-Path $Root 'vendor\hayabusa') $stage /E /XD objects logs hooks /NFL /NDL /NJH /NJS /NP | Out-Null
    if (Test-Path $zip) { Remove-Item $zip -Force }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::CreateFromDirectory($stage, $zip, [IO.Compression.CompressionLevel]::Optimal, $false)
    Write-Host ("Hayabusa bundle: {0:N1} MB" -f ((Get-Item $zip).Length / 1MB))
}

# 3. Frontend
if (-not $SkipFrontend) {
    Push-Location (Join-Path $Root 'frontend')
    if (-not (Test-Path node_modules)) { npm ci --no-audit --no-fund }
    npx svelte-check --tsconfig ./tsconfig.json --fail-on-warnings
    if ($LASTEXITCODE -ne 0) { throw 'svelte-check failed' }
    npx vite build
    if ($LASTEXITCODE -ne 0) { throw 'frontend build failed' }
    Pop-Location
}

# 4. Rust: tests, then release builds
cargo test -p soc-core -p soc-server --release
if ($LASTEXITCODE -ne 0) { throw 'core / server tests failed' }
cargo build --release -p soc-app -p soc-server
if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' }

# 5. dist\ (a running exe would lock the file). Only this script's own outputs are replaced:
#    anything else in dist\ (cases, notes, the analyst's rules\custom) is left alone.
$dist = Join-Path $Root 'dist'
$running = @(Get-Process Hayabusa-GUI, soc-app, soc-server -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$dist\*" })
$running | Stop-Process -Force
# a stopped process releases its exe a moment later (and an on-access scanner may hold it briefly): wait, then retry
$running | Wait-Process -Timeout 30 -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force (Join-Path $dist 'licenses') | Out-Null
foreach ($old in 'Hayabusa-GUI.exe', 'soc-server.exe', 'SHA256SUMS.txt') {
    $f = Join-Path $dist $old
    for ($try = 1; Test-Path $f; $try++) {
        try { Remove-Item $f -Force -ErrorAction Stop }
        catch { if ($try -ge 20) { throw "cannot replace $f (still in use): $_" }; Start-Sleep -Milliseconds 500 }
    }
}
Copy-Item (Join-Path $Root 'target\release\soc-app.exe') (Join-Path $dist 'Hayabusa-GUI.exe')
Copy-Item (Join-Path $Root 'target\release\soc-server.exe') (Join-Path $dist 'soc-server.exe')
# the browser is the UI now: no WebView2 runtime or loader DLL
$oldWv = Join-Path $dist 'WebView2Loader.dll'; if (Test-Path $oldWv) { Remove-Item $oldWv -Force }
Copy-Item (Join-Path $Root 'LICENSE') (Join-Path $dist 'licenses\soc-tool-LICENSE-AGPL-3.0.txt') -Force
Copy-Item (Join-Path $Root 'README.md') (Join-Path $dist 'README.md') -Force
Copy-Item (Join-Path $Root 'vendor\hayabusa\licenses\*') (Join-Path $dist 'licenses') -Force
Copy-Item (Join-Path $Root 'crates\core\assets\sigma-mapping\LICENSE') (Join-Path $dist 'licenses\sigma-to-hayabusa-converter-GPL-3.0.txt') -Force
# rule packs (replaced) and the custom rule folder (created once, never overwritten)
$rd = Join-Path $dist 'rules'
if (Test-Path (Join-Path $rd 'packs')) { Remove-Item (Join-Path $rd 'packs') -Recurse -Force }
New-Item -ItemType Directory -Force (Join-Path $rd 'custom') | Out-Null
Copy-Item (Join-Path $Root 'rules\packs') (Join-Path $rd 'packs') -Recurse
$readme = Join-Path $rd 'custom\README.txt'
if (-not (Test-Path $readme)) {
    "Put your own Sigma rules (.yml / .yaml) in this folder. Hayabusa GUI offers them before every analysis.`r`nGeneric Sigma rules (logsource category/service) are converted for Sysmon and built-in Windows logs automatically." | Out-File -Encoding utf8 $readme
}
foreach ($d in 'user-guide.md','developer-guide.md','architecture.md','known-limitations.md','security.md') {
    $p = Join-Path $Root "docs\$d"; if (Test-Path $p) { Copy-Item $p $dist -Force }
}
$h = (Get-FileHash -Algorithm SHA256 (Join-Path $dist 'Hayabusa-GUI.exe')).Hash
"Hayabusa-GUI.exe SHA-256 $h" | Out-File -Encoding utf8 (Join-Path $dist 'SHA256SUMS.txt')
(Get-FileHash -Algorithm SHA256 (Join-Path $dist 'soc-server.exe')).Hash + '  soc-server.exe' | Out-File -Append -Encoding utf8 (Join-Path $dist 'SHA256SUMS.txt')
Write-Host ("dist\Hayabusa-GUI.exe {0:N1} MB  SHA-256 {1}" -f ((Get-Item (Join-Path $dist 'Hayabusa-GUI.exe')).Length / 1MB), $h)
