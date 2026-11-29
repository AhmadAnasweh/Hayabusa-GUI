# run-gui-tests.ps1 - GUI test with screenshots, in the browser build and in 1.exe.
# Usage: tests\gui\run-gui-tests.ps1 -Case <case dir> [-Mode browser|desktop|both]
param([Parameter(Mandatory)][string]$Case, [ValidateSet('browser','desktop','both')][string]$Mode = 'both')
$ErrorActionPreference = 'Stop'
$Root = Resolve-Path (Join-Path $PSScriptRoot '..\..')
. (Join-Path $Root 'scripts\env.ps1')
$server = Join-Path $Root 'target\release\soc-server.exe'
$hb = Join-Path $Root 'vendor\hayabusa'
$dist = Join-Path $Root 'frontend\dist'
$results = Join-Path $PSScriptRoot 'results'
New-Item -ItemType Directory -Force $results | Out-Null

function Wait-Url($u, $sec = 30) {
    $t = (Get-Date).AddSeconds($sec)
    while ((Get-Date) -lt $t) {
        try { Invoke-WebRequest -UseBasicParsing $u -TimeoutSec 2 | Out-Null; return }
        catch { if ($_.Exception.Response) { return } ; Start-Sleep -Milliseconds 300 }  # any HTTP answer means it is listening
    }
    throw "timeout waiting for $u"
}
function Invoke-Playwright($shots, $extraEnv) {
    if (Test-Path $shots) { Remove-Item $shots -Recurse -Force }
    New-Item -ItemType Directory -Force $shots | Out-Null
    $env:SOC_SHOTS = $shots
    foreach ($k in $extraEnv.Keys) { Set-Item "env:$k" $extraEnv[$k] }
    Push-Location (Join-Path $Root 'frontend')
    $log = Join-Path $shots 'playwright.log'
    # cmd /c so stderr from node is captured to the log instead of becoming a PowerShell error record
    cmd /c "npx playwright test --reporter=list > `"$log`" 2>&1"
    $code = $LASTEXITCODE
    Get-Content $log | Select-Object -Last 40
    Pop-Location
    foreach ($k in $extraEnv.Keys) { Remove-Item "env:$k" -ErrorAction SilentlyContinue }
    return $code
}

Get-Process soc-server, soc-app, 1 -ErrorAction SilentlyContinue | Stop-Process -Force
$summary = @{}
if ($Mode -in 'browser','both') {
    $srv = Start-Process $server -ArgumentList @('serve','--port','8765','--hayabusa',$hb,'--static',$dist,'--case',$Case) -PassThru -WindowStyle Hidden
    try {
        Wait-Url 'http://127.0.0.1:8765/'
        $summary.browser = Invoke-Playwright (Join-Path $PSScriptRoot 'screenshots\browser') @{}
    } finally { Stop-Process -Id $srv.Id -Force -ErrorAction SilentlyContinue }
}
if ($Mode -in 'desktop','both') {
    # API-only server on the same case for the test's cross-checks (SQLite WAL + read-only index readers)
    $srv = Start-Process $server -ArgumentList @('serve','--port','8765','--hayabusa',$hb,'--case',$Case) -PassThru -WindowStyle Hidden
    # 1.exe enables the WebView2 DevTools endpoint (127.0.0.1 only) when SOC_REMOTE_DEBUG_PORT is set
    $env:SOC_REMOTE_DEBUG_PORT = '9222'
    $app = Start-Process (Join-Path $Root 'dist\1.exe') -ArgumentList @('--case', $Case) -PassThru
    Remove-Item env:SOC_REMOTE_DEBUG_PORT
    try {
        Wait-Url 'http://127.0.0.1:8765/api/status' 30 2>$null
        Wait-Url 'http://127.0.0.1:9222/json/version' 60
        Start-Sleep -Seconds 3
        $summary.desktop = Invoke-Playwright (Join-Path $PSScriptRoot 'screenshots\desktop') @{ SOC_CDP = 'http://127.0.0.1:9222' }
        & (Join-Path $PSScriptRoot 'capture-window.ps1') -ProcessId $app.Id -Out (Join-Path $PSScriptRoot 'screenshots\desktop\99-1exe-native-window.png')
    } finally {
        Stop-Process -Id $app.Id -Force -ErrorAction SilentlyContinue
        Stop-Process -Id $srv.Id -Force -ErrorAction SilentlyContinue
    }
}
$summary | ConvertTo-Json | Out-File -Encoding utf8 (Join-Path $results 'gui-exit-codes.json')
$summary
