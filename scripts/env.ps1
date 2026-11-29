# Dot-source in a shell to use the project toolchain: . .\scripts\env.ps1
# Two layouts are supported:
#   * portable toolchain in D:\SOC-Tools\toolchain (Rust GNU target + WinLibs MinGW + Node), no admin
#     rights needed and inside the Defender-excluded D:\SOC-Tools folder;
#   * the original build VM layout under E:\tools (Rust MSVC target).
$Root = Split-Path -Parent $PSScriptRoot
$Portable = Join-Path (Split-Path -Parent $Root) 'toolchain'
if (Test-Path (Join-Path $Portable 'cargo\bin\cargo.exe')) {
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
    $env:PLAYWRIGHT_BROWSERS_PATH = 'E:\tools\ms-playwright'
    $env:npm_config_cache = 'E:\tools\npm-cache'
    $env:CARGO_TARGET_DIR = 'E:\soc-tool\target'
    foreach ($p in 'E:\tools\git\cmd', 'E:\tools\node', 'E:\tools\cargo\bin') {
        if ($env:Path -notlike "*$p*") { $env:Path = "$p;$env:Path" }
    }
}
