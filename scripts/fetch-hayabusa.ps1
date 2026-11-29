# fetch-hayabusa.ps1 - download, verify and stage the pinned Hayabusa release into vendor\hayabusa.
# Pinned: Hayabusa v4.4.0, win-x64 zip SHA-256 below, rules commit 58f8f145c65e...
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Root = Split-Path -Parent $PSScriptRoot
$Ver = '4.4.0'
$ZipSha = 'ec2670062531723856e278b058473512884e8c5b8d2d1ad60e48c0c868fbf339'
$ExeSha = 'b73e41ca75f1f79348550242cd02a9d37207240cd72b1256549ee704969bf403'
$RulesCommit = '58f8f145c65ed0bc0dcf888efde4ca9ca87ba846'
$UA = @{ 'User-Agent' = 'soc-tool-build' }
$Dl = Join-Path $Root "work\hayabusa-$Ver-dl"
$Zip = Join-Path $Dl "hayabusa-$Ver-win-x64.zip"
$Dest = Join-Path $Root 'vendor\hayabusa'
New-Item -ItemType Directory -Force $Dl | Out-Null

if (-not (Test-Path $Zip)) {
    Invoke-WebRequest -UseBasicParsing -Headers $UA -Uri "https://github.com/Yamato-Security/hayabusa/releases/download/v$Ver/hayabusa-$Ver-win-x64.zip" -OutFile $Zip
}
$h = (Get-FileHash -Algorithm SHA256 $Zip).Hash.ToLower()
if ($h -ne $ZipSha) { throw "Release zip SHA-256 mismatch: $h" }
Write-Host "release zip verified $h"

if (Test-Path $Dest) { Remove-Item $Dest -Recurse -Force }
New-Item -ItemType Directory -Force $Dest | Out-Null
Expand-Archive $Zip $Dest -Force
$eh = (Get-FileHash -Algorithm SHA256 (Join-Path $Dest "hayabusa-$Ver-win-x64.exe")).Hash.ToLower()
if ($eh -ne $ExeSha) { throw "Hayabusa exe SHA-256 mismatch: $eh" }
Write-Host "exe verified $eh"

# rules commit recorded in the zip's rules/.git
$head = (Get-Content (Join-Path $Dest 'rules\.git\refs\heads\main') -Raw).Trim()
if ($head -ne $RulesCommit) { throw "Unexpected rules commit $head" }
Write-Host "rules commit $head"

# soc-tool output profile (configuration only; Hayabusa code is unchanged)
$profiles = Join-Path $Dest 'config\profiles.yaml'
$fields = 'Timestamp','RuleTitle','Level','Computer','Channel','Provider','EventID','RecordID','MitreTactics','MitreTags','OtherTags','RuleAuthor','RuleCreationDate','RuleModifiedDate','Status','Details','AllFieldInfo','RuleFile','RuleID','EvtxFile'
$add = "`n# soc-tool (1.exe) profile: all fields the tool needs. Added by soc-tool; not part of upstream Hayabusa.`nsoc-tool:`n"
foreach ($f in $fields) { $add += "    ${f}: `"%$f%`"`n" }
[IO.File]::AppendAllText($profiles, $add)

# Licenses (not included in the release zip)
$lic = Join-Path $Dest 'licenses'
New-Item -ItemType Directory -Force $lic | Out-Null
Invoke-WebRequest -UseBasicParsing -Headers $UA -Uri "https://raw.githubusercontent.com/Yamato-Security/hayabusa/v$Ver/LICENSE.txt" -OutFile (Join-Path $lic 'Hayabusa-LICENSE-AGPL-3.0.txt')
Invoke-WebRequest -UseBasicParsing -Headers $UA -Uri "https://raw.githubusercontent.com/Yamato-Security/hayabusa-rules/$RulesCommit/LICENSE.md" -OutFile (Join-Path $lic 'hayabusa-rules-LICENSE-DRL-1.1.md')
Invoke-WebRequest -UseBasicParsing -Headers $UA -Uri "https://raw.githubusercontent.com/SigmaHQ/sigma/master/LICENSE" -OutFile (Join-Path $lic 'SigmaHQ-LICENSE.txt')
Invoke-WebRequest -UseBasicParsing -Headers $UA -Uri "https://raw.githubusercontent.com/SigmaHQ/Detection-Rule-License/main/LICENSE.Detection.Rules.md" -OutFile (Join-Path $lic 'Sigma-LICENSE.Detection.Rules-DRL-1.1.md')
@"
Hayabusa $Ver (c) Yamato Security, https://github.com/Yamato-Security/hayabusa
License: GNU AGPL v3.0 (Hayabusa-LICENSE-AGPL-3.0.txt). Corresponding source: https://github.com/Yamato-Security/hayabusa/tree/v$Ver
Rules: hayabusa-rules commit $RulesCommit, https://github.com/Yamato-Security/hayabusa-rules
Rule license: Detection Rule License 1.1 (hayabusa-rules-LICENSE-DRL-1.1.md, Sigma-LICENSE.Detection.Rules-DRL-1.1.md).
Sigma rules: https://github.com/SigmaHQ/sigma
Release zip SHA-256: $ZipSha
Executable SHA-256:  $ExeSha
The only change made by soc-tool is an added output profile ("soc-tool") in config/profiles.yaml.
"@ | Out-File -Encoding utf8 (Join-Path $lic 'NOTICE.txt')

# soc-tool's own Sigma correlation rules (run by Hayabusa)
$own = Join-Path $Root 'rules\soc-tool'
if (Test-Path $own) { Copy-Item $own (Join-Path $Dest 'soc-tool-rules') -Recurse -Force }
Write-Host "Hayabusa staged in $Dest"
