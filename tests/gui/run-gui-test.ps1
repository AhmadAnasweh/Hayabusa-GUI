# Run one GUI test script against a separate test instance of the app: its own WebView2 profile, debug port,
# API trace and its own settings folder (APPDATA), so the analyst's recent cases, threat-intel keys and
# other settings are never read or changed, and screenshots never show them.
# usage: tests\gui\run-gui-test.ps1 -Port 9400 -Shots <dir> -Script e2e\pivot.mjs -TestArgs @('case', 'shots', ...) [-Case <dir>]
#        [-MockIntel 9911]  (threat-intel lookups go to tests\intel\mock_ti.py on that port; documentation
#                            addresses count as public; nothing is sent to VirusTotal or AbuseIPDB)
# (Script is relative to frontend\; screenshots, the test WebView2 profile and settings go to work\tests\gui-runs)
param([int]$Port, [string]$Shots, [string]$Script, [string[]]$TestArgs, [string]$Case = '', [string]$Exe = 'D:\SOC-Tools\soc-tool\target\release\soc-app.exe', [int]$MockIntel = 0, [string]$AppData = '')
$ErrorActionPreference = 'Stop'
$root = 'D:\SOC-Tools\soc-tool'
$work = "$root\work\tests\gui-runs"
if (-not $AppData) { $AppData = "$work\appdata" }
New-Item -ItemType Directory -Force $Shots, "$work\wv2", "$AppData\soc-tool" | Out-Null
# WebView2 helper processes of THIS test profile only (matched by its folder) outlive a killed app and block the next start
function Stop-TestWebViews {
    Get-CimInstance Win32_Process -Filter "Name='msedgewebview2.exe'" | Where-Object { $_.CommandLine -like "*gui-runs\wv2*" } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}
Stop-TestWebViews
$mock = $null
$saved = @{ APPDATA = $env:APPDATA }
$env:SOC_REMOTE_DEBUG_PORT = "$Port"; $env:SOC_API_TRACE = "$Shots\api-trace.log"; $env:WEBVIEW2_USER_DATA_FOLDER = "$work\wv2"; $env:APPDATA = $AppData
if ($MockIntel) {
    $mock = Start-Process python -ArgumentList @('-I', "$root\tests\intel\mock_ti.py", "$MockIntel", "$Shots\mock-requests.jsonl") -PassThru -WindowStyle Hidden
    $env:SOC_TI_VT_URL = "http://127.0.0.1:$MockIntel"; $env:SOC_TI_ABUSE_URL = "http://127.0.0.1:$MockIntel"; $env:SOC_TI_ALLOW_TESTNET = '1'
}
$a = @(); if ($Case) { $a = @('--case', $Case) }
$app = if ($a.Count) { Start-Process $Exe -ArgumentList $a -PassThru } else { Start-Process $Exe -PassThru }
Remove-Item Env:\SOC_REMOTE_DEBUG_PORT, Env:\SOC_API_TRACE, Env:\WEBVIEW2_USER_DATA_FOLDER -ErrorAction SilentlyContinue
Remove-Item Env:\SOC_TI_VT_URL, Env:\SOC_TI_ABUSE_URL, Env:\SOC_TI_ALLOW_TESTNET -ErrorAction SilentlyContinue
$env:APPDATA = $saved.APPDATA
try {
    . "$root\scripts\env.ps1"
    $ErrorActionPreference = 'Continue'   # node writes to stderr; show it instead of stopping
    Push-Location "$root\frontend"
    & node $Script $Port @TestArgs 2>&1 | ForEach-Object { "$_" }
    Pop-Location
} finally {
    Stop-Process -Id $app.Id -Force -ErrorAction SilentlyContinue
    if ($mock) { Stop-Process -Id $mock.Id -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 500
    Stop-TestWebViews
}
