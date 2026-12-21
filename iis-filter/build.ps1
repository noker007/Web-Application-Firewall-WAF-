# 构建 IIS ISAPI 过滤器（仅 Windows）。
#   .\build.ps1        64 位 -> dist\filter64.dll
#   .\build.ps1 -X86   32 位 -> dist\filter32.dll（需先 rustup target add i686-pc-windows-gnu 并有 32 位 mingw）
param([switch]$X86)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
if (-not $env:CARGO_TARGET_DIR) {
    # 项目路径可能含中文，链接器处理不了，改用 ASCII 的临时目录
    $env:CARGO_TARGET_DIR = Join-Path $env:TEMP "webguard_iis_target"
}
$target = if ($X86) { "i686-pc-windows-gnu" } else { "x86_64-pc-windows-gnu" }
cargo build --release --target $target
$name = if ($X86) { "filter32.dll" } else { "filter64.dll" }
New-Item -ItemType Directory -Force -Path dist | Out-Null
Copy-Item (Join-Path $env:CARGO_TARGET_DIR "$target\release\webguard_iis_filter.dll") (Join-Path "dist" $name) -Force
Write-Host "已生成 iis-filter\dist\$name"
