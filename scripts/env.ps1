# Dot-source in a shell to use the project toolchain: . .\scripts\env.ps1
# Layouts, first match wins:
#   * toolchain\ inside the repository (Rust GNU target + WinLibs MinGW + Node): everything the build writes
#     (cargo registry, npm cache, temp files, target\) stays inside the repository folder;
#   * the portable toolchain one level up (..\toolchain), the layout of earlier builds;
#   * the original build VM layout under E:\tools (Rust MSVC target).
$Root = Split-Path -Parent $PSScriptRoot
$Inside = Join-Path $Root 'toolchain'
$Beside = Join-Path (Split-Path -Parent $Root) 'toolchain'
$Portable = if (Test-Path (Join-Path $Inside 'cargo\bin\cargo.exe')) { $Inside } elseif (Test-Path (Join-Path $Beside 'cargo\bin\cargo.exe')) { $Beside } else { $null }
if ($Portable) {
    $env:RUSTUP_HOME = Join-Path $Portable 'rustup'
    $env:CARGO_HOME = Join-Path $Portable 'cargo'
    $env:npm_config_cache = Join-Path $Portable 'npm-cache'
    $env:CARGO_TARGET_DIR = Join-Path $Root 'target'
    foreach ($p in (Join-Path $Portable 'mingw64\bin'), (Join-Path $Portable 'node'), (Join-Path $Portable 'cargo\bin')) {
        if ($env:Path -notlike "*$p*") { $env:Path = "$p;$env:Path" }
    }
} else {
    $env:RUSTUP_HOME = 'E:\tools\rustup'
    $env:CARGO_HOME = 'E:\tools\cargo'
    $env:npm_config_cache = 'E:\tools\npm-cache'
    $env:CARGO_TARGET_DIR = 'E:\soc-tool\target'
    foreach ($p in 'E:\tools\git\cmd', 'E:\tools\node', 'E:\tools\cargo\bin') {
        if ($env:Path -notlike "*$p*") { $env:Path = "$p;$env:Path" }
    }
}
# Temporary files of the compilers, npm, Playwright and the browsers it starts stay in the repository too.
$Tmp = Join-Path $Root 'work\tmp'
New-Item -ItemType Directory -Force $Tmp | Out-Null
$env:TMP = $Tmp
$env:TEMP = $Tmp
$env:PLAYWRIGHT_BROWSERS_PATH = Join-Path $Root 'work\ms-playwright'
# Development runs of the app keep their settings, recent cases and extracted Hayabusa inside the repository
# (the shipped launcher uses %APPDATA% / %LOCALAPPDATA% unless HAYABUSA_GUI_HOME is set).
if (-not $env:HAYABUSA_GUI_HOME) { $env:HAYABUSA_GUI_HOME = Join-Path $Root 'work\app-home' }
