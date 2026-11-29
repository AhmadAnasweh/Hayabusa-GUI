# run-screens.ps1 - serve a case with soc-server and walk every page in Edge, saving screenshots.
# Usage: powershell -ExecutionPolicy Bypass -File tests\gui\run-screens.ps1 -Case D:\cases\x.case [-Theme dark|light] [-Out dir]
param([Parameter(Mandatory = $true)][string]$Case, [string]$Theme = 'dark', [string]$Out = '', [int]$Port = 8790)
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
. (Join-Path $Root 'scripts\env.ps1')
if (-not $Out) { $Out = Join-Path $Root 'work\shots\v2' }
$server = Join-Path $Root 'target\release\soc-server.exe'
$static = Join-Path $Root 'frontend\dist'
$p = Start-Process -FilePath $server -ArgumentList @('serve', '--port', $Port, '--case', $Case, '--static', $static) -PassThru -WindowStyle Hidden
try {
    $ok = $false
    for ($i = 0; $i -lt 60; $i++) {
        try { Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:$Port/api/status" -ContentType 'application/json' -Body 'null' | Out-Null; $ok = $true; break } catch { Start-Sleep -Milliseconds 500 }
    }
    if (-not $ok) { throw 'soc-server did not start' }
    Push-Location (Join-Path $Root 'frontend')
    $env:SOC_URL = "http://127.0.0.1:$Port"; $env:SHOTS = $Out; $env:SHOT_THEME = $Theme
    npx playwright test e2e/screens.spec.ts --reporter=list
    $code = $LASTEXITCODE
    Pop-Location
    Write-Host "Screenshots in $Out"
    exit $code
} finally {
    Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
}
