# 编译并更新原生 Rust 版 gw_host.exe
#
# 什么时候需要跑：
#   修改了 native-host/gw_host_rs/ 下的 Rust 源码之后。
#   Chrome 启动的是 native-host/gw_host.exe，源码改动必须重新编译并复制覆盖后才生效。
#
# 用法：
#   .\native-host\rebuild.ps1
#   然后到 chrome://extensions 刷新扩展（或重启 Chrome）。

$ErrorActionPreference = "Stop"

$ScriptDir = $PSScriptRoot
if ([string]::IsNullOrEmpty($ScriptDir)) {
    $ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
}

$CargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
if ((Test-Path $CargoBin) -and ($env:Path -notlike "*$CargoBin*")) {
    $env:Path = "$CargoBin;$env:Path"
}

$CargoCmd = Get-Command cargo -ErrorAction SilentlyContinue
if (-not $CargoCmd) {
    Write-Host "找不到 cargo，请先安装 Rust 工具链并确保 $CargoBin 在 PATH 中。" -ForegroundColor Red
    exit 1
}

$CrateDir = Join-Path $ScriptDir "gw_host_rs"
$Manifest = Join-Path $CrateDir "Cargo.toml"
$BuiltExe = Join-Path $CrateDir "target\release\gw_host.exe"
$TargetExe = Join-Path $ScriptDir "gw_host.exe"

if (-not (Test-Path $Manifest)) {
    Write-Host "找不到 Rust 项目清单: $Manifest" -ForegroundColor Red
    exit 1
}

Write-Host "[1/2] 编译 Rust release 二进制 (gw_host.exe) ..."
& $CargoCmd.Source build --release --manifest-path $Manifest
if ($LASTEXITCODE -ne 0) {
    Write-Host ("编译失败，cargo 退出码: " + $LASTEXITCODE) -ForegroundColor Red
    exit $LASTEXITCODE
}

if (-not (Test-Path $BuiltExe)) {
    Write-Host "编译完成但未找到产物: $BuiltExe" -ForegroundColor Red
    exit 1
}

Write-Host "[2/2] 复制产物到 $TargetExe ..."
try {
    Copy-Item -Path $BuiltExe -Destination $TargetExe -Force -ErrorAction Stop
} catch {
    Write-Host ""
    Write-Host ("复制失败: 目标文件可能正被占用 (" + $TargetExe + ")") -ForegroundColor Red
    Write-Host ("详细信息: " + $_.Exception.Message) -ForegroundColor Yellow
    Write-Host "请先关闭 Chrome 或在 chrome://extensions 重载扩展释放 gw_host.exe 后再重试（本脚本不会强杀进程）。" -ForegroundColor Yellow
    exit 1
}

$sizeBytes = (Get-Item $TargetExe).Length
$sizeKB = [math]::Round($sizeBytes / 1KB, 1)
$sizeMB = [math]::Round($sizeBytes / 1MB, 2)
Write-Host ""
Write-Host ("构建完成: " + $TargetExe + " (" + $sizeMB + " MB / " + $sizeKB + " KB)") -ForegroundColor Green
Write-Host "接下来到 chrome://extensions 刷新扩展，或重启 Chrome。" -ForegroundColor Yellow
