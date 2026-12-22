# Two halves of the end-to-end tests at the same time, each with its own instance and cases (see run.ps1 -Slot).
#   powershell -ExecutionPolicy Bypass -File tests\e2e\run-parallel.ps1 -Name try1 -A "timeline-editing" -B "sync,usability" [-ProjectA chrome] [-ProjectB msedge] [-Headless]
# Logs: work\e2e-<name>-a.log and -b.log. Specs that use the Windows clipboard must all be in the same half.
param([string]$Name = 'run', [string]$A, [string]$B, [string]$ProjectA = 'chrome', [string]$ProjectB = 'chrome', [switch]$Headless)
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
Set-Location $Root
$h = if ($Headless) { '-Headless' } else { '' }
$run = 'powershell -ExecutionPolicy Bypass -File tests\e2e\run.ps1'
# cmd's own redirection: PowerShell 5.1 turns the first stderr line of a native program into a fatal error
$pa = Start-Process cmd -PassThru -WindowStyle Hidden -ArgumentList "/c $run -Project $ProjectA $h -Spec $A > work\e2e-$Name-a.log 2>&1"
$pb = Start-Process cmd -PassThru -WindowStyle Hidden -ArgumentList "/c $run -Project $ProjectB $h -Slot b -Spec $B > work\e2e-$Name-b.log 2>&1"
$pa.WaitForExit(); $pb.WaitForExit()
foreach ($s in 'a', 'b') {
    "== $s"
    Get-Content "work\e2e-$Name-$s.log" -Encoding UTF8 | Where-Object { $_ -match '^\s+(ok|x|-)\s+\d+ |^\s+\d+ (passed|failed|skipped|did not run|flaky)' } | ForEach-Object { $_.Substring(0, [Math]::Min(180, $_.Length)) }
}
exit ([Math]::Max($pa.ExitCode, $pb.ExitCode))
