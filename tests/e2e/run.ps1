# Run the end-to-end tests against the release launcher (build it first: scripts\build.ps1).
#   powershell -ExecutionPolicy Bypass -File tests\e2e\run.ps1                        all specs, Chrome and Edge
#   powershell -ExecutionPolicy Bypass -File tests\e2e\run.ps1 -Project chrome -Grep "Search"
#   powershell -ExecutionPolicy Bypass -File tests\e2e\run.ps1 -Spec launcher -NoMainInstance
# Runs at below-normal priority (the browsers and the launcher it starts inherit it). Everything it writes stays in the
# repository: work\ (homes, cases, browser profiles, temp files), reports\ (results, screenshots).
param([string]$Project, [string]$Grep, [string[]]$Spec, [switch]$Headless, [switch]$NoMainInstance)
$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
. (Join-Path $Root 'scripts\env.ps1')
(Get-Process -Id $PID).PriorityClass = 'BelowNormal'
$cli = Join-Path $PSScriptRoot 'node_modules\@playwright\test\cli.js'
# spec filters first: --project takes several values and would swallow them
$a = @($cli, 'test')
# -Spec a,b arrives as one string with -File: split it
if ($Spec) { $a += @($Spec | ForEach-Object { $_ -split ',' } | Where-Object { $_ }) }
$a += @('-c', (Join-Path $PSScriptRoot 'playwright.config.ts'))
if ($Project) { $a += @('--project', $Project) }
if ($Grep) { $a += @('--grep', $Grep) }
$env:HG_HEADLESS = if ($Headless) { '1' } else { '' }
$env:HG_NO_MAIN_INSTANCE = if ($NoMainInstance) { '1' } else { '' }
Set-Location $PSScriptRoot
& node @a
exit $LASTEXITCODE
