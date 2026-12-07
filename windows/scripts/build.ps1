# 在 Windows 上构建 RouteFence 发布产物（Release），输出到 windows\dist\。
#
# 生成的三个可执行文件（保持各自的 Cargo 目标名，不改名）：
#   RouteFence.exe  主程序（eframe / egui + 系统托盘，含图标与版本信息资源）
#   rf-daemon.exe   守护服务（rf-daemon 包）
#   rf-probe.exe    探针工具（rf-probe 包）
#
# 用法：在 windows 目录或任意位置执行
#   powershell -ExecutionPolicy Bypass -File scripts\build.ps1

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$WindowsDir = Split-Path -Parent $PSScriptRoot
$DistDir = Join-Path $WindowsDir 'dist'
$TargetDir = Join-Path $WindowsDir 'target\release'

Set-Location $WindowsDir

Write-Host "==> cargo build --release（rf-app）"
cargo build --release -p rf-app
if ($LASTEXITCODE -ne 0) { throw "cargo build 失败，退出码 $LASTEXITCODE" }

# 定位 build.rs 为守护 / 探针生成的资源对象（本包的 bin 由 cargo 自动注入，其余两个在此注入）。
$BuildBase = Join-Path $TargetDir 'build'
$DaemonRes = Get-ChildItem -Path $BuildBase -Recurse -Filter 'rf_daemon_resources.o' |
    Select-Object -First 1 -ExpandProperty FullName
$ProbeRes = Get-ChildItem -Path $BuildBase -Recurse -Filter 'rf_probe_resources.o' |
    Select-Object -First 1 -ExpandProperty FullName
if (-not $DaemonRes -or -not $ProbeRes) { throw "未找到守护 / 探针的资源对象，无法注入图标与版本信息" }

Write-Host "==> cargo rustc --release（rf-daemon / rf-probe，注入图标与版本信息）"
cargo rustc --release -p rf-daemon --bin rf-daemon -- -C "link-arg=$DaemonRes"
if ($LASTEXITCODE -ne 0) { throw "cargo rustc（rf-daemon）失败，退出码 $LASTEXITCODE" }
cargo rustc --release -p rf-probe --bin rf-probe -- -C "link-arg=$ProbeRes"
if ($LASTEXITCODE -ne 0) { throw "cargo rustc（rf-probe）失败，退出码 $LASTEXITCODE" }

New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

Write-Host "==> 汇集产物到 $DistDir"
Copy-Item (Join-Path $TargetDir 'RouteFence.exe') (Join-Path $DistDir 'RouteFence.exe') -Force
# 守护与探针保持其 Cargo 目标名 rf-daemon.exe / rf-probe.exe（rf-core 与守护安装代码按此名查找）。
Copy-Item (Join-Path $TargetDir 'rf-daemon.exe') (Join-Path $DistDir 'rf-daemon.exe') -Force
Copy-Item (Join-Path $TargetDir 'rf-probe.exe') (Join-Path $DistDir 'rf-probe.exe') -Force

Write-Host "==> 校验版本信息资源"
$versionInfo = [System.Diagnostics.FileVersionInfo]::GetVersionInfo((Join-Path $DistDir 'RouteFence.exe'))
Write-Host ("    ProductName = {0}；FileVersion = {1}" -f $versionInfo.ProductName, $versionInfo.FileVersion)
if ([string]::IsNullOrWhiteSpace($versionInfo.ProductName)) {
    throw "RouteFence.exe 缺少版本信息资源"
}

Write-Host "==> 生成 SHA256SUMS"
$files = 'RouteFence.exe', 'rf-daemon.exe', 'rf-probe.exe'
$lines = foreach ($file in $files) {
    $hash = (Get-FileHash (Join-Path $DistDir $file) -Algorithm SHA256).Hash.ToLower()
    "$hash  $file"
}
Set-Content -Path (Join-Path $DistDir 'SHA256SUMS') -Value $lines -Encoding ascii

Write-Host "==> 产物列表"
Get-ChildItem $DistDir | Select-Object Name, Length | Format-Table -AutoSize | Out-String | Write-Host
Write-Host "==> 完成：$DistDir"
