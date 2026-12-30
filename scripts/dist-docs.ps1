# dist-docs.ps1 - the documents beside the program (dist\*.md). In the program folder there is no repository around them: a link to
# another document that lies beside it stays, everything else (pictures, the rest of the documents) is linked where it is on the web.
# Called by build.ps1; again on its own when only a text was changed after the build.
#   powershell -ExecutionPolicy Bypass -File scripts\dist-docs.ps1 [-Out dist]
param([string]$Out = 'dist')
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $Root $Out
$web = 'https://github.com/AhmadAnasweh/Hayabusa-GUI'
$docs = @('README.md', 'CHANGELOG.md', 'docs/user-guide.md', 'docs/developer-guide.md', 'docs/architecture.md', 'docs/known-limitations.md') | Where-Object { Test-Path (Join-Path $Root $_) }
foreach ($d in $docs) {
    $at = Split-Path -Parent (Join-Path $Root $d)
    $t = [IO.File]::ReadAllText((Join-Path $Root $d))
    $t = [regex]::Replace($t, '\]\((?![a-z]+:|#)([^)\s#]+)(#[^)\s]*)?\)', {
            param($m)
            $full = [IO.Path]::GetFullPath((Join-Path $at $m.Groups[1].Value))
            if (-not (Test-Path $full)) { throw "$d links to $($m.Groups[1].Value), which does not exist" }
            $path = $full.Substring($Root.Length + 1).Replace('\', '/')
            $to = if ($docs -contains $path) { Split-Path -Leaf $path } elseif ($path -match '\.(gif|png|webp|jpg|svg)$') { "$web/raw/main/$path" } else { "$web/blob/main/$path" }
            "]($to$($m.Groups[2].Value))"
        })
    [IO.File]::WriteAllText((Join-Path $dist (Split-Path -Leaf $d)), $t)
}
