# run-all.ps1 - full test cycle: build, ingest every dataset, detection parity, precision/recall, GUI.
# Usage: tests\run-all.ps1 [-SkipBuild] [-GuiMode browser|desktop|both]
param([switch]$SkipBuild, [ValidateSet('browser','desktop','both')][string]$GuiMode = 'both')
$ErrorActionPreference = 'Stop'
$Root = Resolve-Path (Join-Path $PSScriptRoot '..')
. (Join-Path $Root 'scripts\env.ps1')
$server = Join-Path $Root 'target\release\soc-server.exe'
$hb = Join-Path $Root 'vendor\hayabusa'
$res = Join-Path $PSScriptRoot 'results'
New-Item -ItemType Directory -Force $res | Out-Null
Get-Process soc-server, soc-app, 1 -ErrorAction SilentlyContinue | Stop-Process -Force

if (-not $SkipBuild) {
    & (Join-Path $Root 'scripts\build.ps1')
    if ($LASTEXITCODE -ne 0) { throw 'build failed' }
}

$ds = Join-Path $Root 'work\datasets'
$cases = Join-Path $Root 'work\cases'
$sets = @(
    @{ name = 'hayabusa-sample-evtx'; case = 'sample-evtx.case'; input = "$ds\hayabusa-sample-evtx\hayabusa-sample-evtx-main" },
    @{ name = 'EVTX-ATTACK-SAMPLES'; case = 'evtx-attack-samples.case'; input = "$ds\EVTX-ATTACK-SAMPLES\EVTX-ATTACK-SAMPLES-master" },
    @{ name = 'APT full attack steps (EVTX-to-MITRE-Attack, multi-host)'; case = 'apt-steps.case'; input = "$ds\hayabusa-sample-evtx\hayabusa-sample-evtx-main\EVTX-to-MITRE-Attack\EVTX_full_APT_attack_steps" }
)
$summary = @()
foreach ($s in $sets) {
    $c = Join-Path $cases $s.case
    if (Test-Path $c) { Remove-Item $c -Recurse -Force }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    # cmd /c: progress goes to stderr; in Windows PowerShell 5.1 a redirected native stderr would become an error record
    $log = Join-Path $res "ingest-$($s.case).log"
    cmd /c "`"$server`" ingest --case `"$c`" --name `"$($s.name)`" --input `"$($s.input)`" --hayabusa `"$hb`" > NUL 2> `"$log`""
    if ($LASTEXITCODE -ne 0) { throw "ingest failed for $($s.name), see $log" }
    $secs = [math]::Round($sw.Elapsed.TotalSeconds, 1)
    $pf = Join-Path $res "parity-$($s.case).json"
    & (Join-Path $PSScriptRoot 'detection\verify-parity.ps1') -Case $c -InputDir $s.input -Out $pf | Out-Null
    $p = Get-Content $pf -Raw | ConvertFrom-Json
    node (Join-Path $PSScriptRoot 'detection\verify-correlation-fields.mjs') --case $c > (Join-Path $res "correlation-fields-$($s.case).json")
    $cf = ($LASTEXITCODE -eq 0)
    $files = (Get-ChildItem $s.input -Recurse -Filter *.evtx).Count
    $summary += [pscustomobject]@{ dataset = $s.name; evtx_files = $files; ingest_seconds = $secs; hayabusa_lines = $p.case_lines; vanilla_lines = $p.vanilla_lines;
        tool_rows = $p.tool_vs_hayabusa_output.alert_rows; missing = $p.tool_vs_hayabusa_output.missing_from_tool; added = $p.tool_vs_hayabusa_output.added_by_tool;
        alert_event_unresolved = $p.alert_to_event.unresolved; lost_vs_vanilla = @($p.rules_with_lost_detections).Count; unexplained_extra = @($p.extra_detections_unexplained).Count;
        rule_parse_errors = $p.rule_parse_errors; correlation_fields_pass = $cf; parity_pass = $p.pass }
}
$summary | ConvertTo-Json | Out-File -Encoding utf8 (Join-Path $res 'datasets-and-parity.json')
$summary | Format-Table -AutoSize | Out-String | Write-Host

node (Join-Path $PSScriptRoot 'detection\precision.mjs') --case (Join-Path $cases 'evtx-attack-samples.case') --root "$ds\EVTX-ATTACK-SAMPLES\EVTX-ATTACK-SAMPLES-master" --labels tactic-folder --name EVTX-ATTACK-SAMPLES --out (Join-Path $PSScriptRoot 'detection\results')
node (Join-Path $PSScriptRoot 'detection\precision.mjs') --case (Join-Path $cases 'sample-evtx.case') --root "$ds\hayabusa-sample-evtx\hayabusa-sample-evtx-main\EVTX-to-MITRE-Attack" --labels technique-folder --name EVTX-to-MITRE-Attack --out (Join-Path $PSScriptRoot 'detection\results')

& (Join-Path $PSScriptRoot 'gui\run-gui-tests.ps1') -Case (Join-Path $cases 'evtx-attack-samples.case') -Mode $GuiMode
foreach ($m in 'browser','desktop') {
    $cf = Join-Path $PSScriptRoot "gui\screenshots\$m\checks.json"
    if (Test-Path $cf) { $c = Get-Content $cf -Raw | ConvertFrom-Json; Write-Host ("GUI {0}: {1}/{2} checks passed" -f $m, @($c | Where-Object pass).Count, $c.Count) }
}
