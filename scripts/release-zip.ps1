# release-zip.ps1 - work\release\Hayabusa-GUI-<version>-windows-x64.zip from dist\ (run scripts\build.ps1 first). Prints the
# SHA-256 of the zip and of the exe inside it. Only the program goes in: cases and notes that lie in dist\ stay out.
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $Root 'dist'
$version = (Select-String -Path (Join-Path $Root 'Cargo.toml') -Pattern '^version = "([\d.]+)"').Matches[0].Groups[1].Value
$name = "Hayabusa-GUI-$version-windows-x64"
$folder = "Hayabusa-GUI-$version"
$out = Join-Path $Root 'work\release'
$stage = Join-Path $out "stage\$folder"
if (Test-Path (Join-Path $out 'stage')) { Remove-Item (Join-Path $out 'stage') -Recurse -Force }
New-Item -ItemType Directory -Force $stage | Out-Null
foreach ($f in 'Hayabusa-GUI.exe', 'soc-server.exe', 'README.md', 'CHANGELOG.md', 'SHA256SUMS.txt', 'user-guide.md', 'developer-guide.md', 'architecture.md', 'known-limitations.md') { Copy-Item (Join-Path $dist $f) $stage }
foreach ($d in 'licenses', 'rules\packs') { robocopy (Join-Path $dist $d) (Join-Path $stage $d) /E /NFL /NDL /NJH /NJS /NP | Out-Null }
New-Item -ItemType Directory -Force (Join-Path $stage 'rules\custom') | Out-Null
Copy-Item (Join-Path $dist 'rules\custom\README.txt') (Join-Path $stage 'rules\custom')
$zip = Join-Path $out "$name.zip"
if (Test-Path $zip) { Remove-Item $zip -Force }
Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Compression.ZipFile]::CreateFromDirectory((Join-Path $out 'stage'), $zip, [IO.Compression.CompressionLevel]::Optimal, $false)
Remove-Item (Join-Path $out 'stage') -Recurse -Force
$z = [IO.Compression.ZipFile]::OpenRead($zip); $n = $z.Entries.Count; $z.Dispose()
"{0}  {1:N0} bytes, {2} entries" -f $zip, (Get-Item $zip).Length, $n
"zip SHA-256 " + (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
"exe SHA-256 " + (Get-FileHash (Join-Path $dist 'Hayabusa-GUI.exe') -Algorithm SHA256).Hash.ToLower()
exit 0
