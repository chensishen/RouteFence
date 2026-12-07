# RouteFence Windows 版（Rust 原生）

Windows 版本以 Rust 原生实现，界面使用 `eframe` / `egui`，系统托盘使用 `tray-icon`。
全部代码位于仓库的 `windows/` 目录（Cargo 工作区）。

## 目录结构

```
windows/
├── Cargo.toml                 # 工作区
├── crates/
│   ├── rf-core/               # 核心库：模型、规则、Clash 适配、看门狗、存储、流量、验证
│   ├── rf-proto/              # 守护进程 IPC 协议类型
│   ├── rf-daemon/             # 守护进程（可执行目标 rf-daemon.exe）
│   ├── rf-probe/              # 探针工具（可执行目标 rf-probe.exe）
│   └── rf-app/                # 应用层（本任务）
│       ├── src/app/           # 应用状态与业务编排（移植自 macOS 版 AppCoordinator）
│       ├── src/integration/   # 界面与后端之间的 trait 边界 + 桩实现
│       ├── src/ui/            # egui 界面（主窗口、应用、统计、诊断、设置、向导、组件）
│       ├── src/main.rs        # 可执行入口：窗口、系统托盘、生命周期
│       └── build.rs           # 纯 Rust 生成 PE 资源（图标 + 版本信息），不依赖 windres
└── scripts/
    ├── build.ps1              # Windows 上的 Release 构建脚本
    └── build-macos.sh         # macOS 上的交叉编译脚本（x86_64-pc-windows-gnu）
```

## 构建

### 在 Windows 上构建

```powershell
cd windows
powershell -ExecutionPolicy Bypass -File scripts\build.ps1
```

产物输出到 `windows\dist\`：

- `RouteFence.exe` — 主程序（含图标与版本信息资源）
- `rf-daemon.exe` — 守护服务（`rf-daemon` 包，保持 Cargo 目标名；含图标与版本信息资源）
- `rf-probe.exe` — 探针工具（`rf-probe` 包，保持 Cargo 目标名；含图标与版本信息资源）
- `SHA256SUMS` — 校验和

### 在 macOS 上交叉编译

依赖：

```bash
rustup target add x86_64-pc-windows-gnu
brew install mingw-w64   # 提供 x86_64-w64-mingw32-gcc 与链接器
```

构建：

```bash
cd windows
bash scripts/build-macos.sh
```

脚本会编译三个产物到 `windows/dist/`，生成 `SHA256SUMS`，并用一个内联 Python 脚本逐一校验
三个可执行文件的资源节确实包含 `RT_ICON` / `RT_GROUP_ICON` / `RT_VERSION`。

### 测试与检查

```bash
cd windows
cargo test -p rf-app
cargo clippy -p rf-app --all-targets -- -D warnings
cargo check -p rf-app --target x86_64-pc-windows-gnu
```

## 图标与版本信息资源

可执行文件的图标与版本信息由 `crates/rf-app/build.rs` 在构建期注入。由于交叉编译环境没有
`windres` / `rc.exe`，且不使用 `winresource`（其会在 gnu 目标上调用 `windres`），这里用
**纯 Rust** 生成一个最小的 COFF 目标文件：其 `.rsrc` 节包含完整的 PE 资源目录树
（`RT_GROUP_ICON`、`RT_ICON`、`RT_VERSION`），并对每个
`IMAGE_RESOURCE_DATA_ENTRY.OffsetToData` 生成 `IMAGE_REL_AMD64_ADDR32NB` 重定位，由链接器
在最终布局时修正为 RVA。图标取自仓库根目录 `Assets/Icons/AppIcon.png`（缩放为 256×256 PNG）。
`build.rs` 为 `rf-app` 自带的 bin 自动注入；`rf-daemon.exe` / `rf-probe.exe` 不是本包的 bin，
由 `scripts/build.*` 在构建后用 `cargo rustc -C link-arg=<资源对象>` 注入同一份资源对象。

## 功能范围

- **围栏内应用管理**：选择 `.exe` 可执行文件加入围栏，逐应用启用/停用、编辑扩展关联路径。
- **四步配置向导**：自动探测本机 Clash 客户端、选择独立代理叶子出站、一键修补并验证出口 IP、
  可选启用内置断网守护。
- **流量统计**：全局与分应用汇总、小时桶 / 天维度、自绘折线柱状图（无图表库 / WebView）。
- **验证与告警**：围栏链路健康检查清单、出口 IP 探针、物理网卡旁路巡检、历史告警。
- **设置**：控制接口、专属出站、保护失效策略、守护服务管理、局域网放行、覆写片段。
- **系统托盘与窗口生命周期**：托盘常驻并显示当前状态灯颜色；关闭主窗口不退出进程、继续巡检；
  仅托盘菜单"退出"才结束进程。

界面语言与 macOS 版一致，使用简体中文。

## 集成层说明

`crates/rf-app/src/integration.rs` 定义了界面与后端之间唯一的边界 trait
（`ClashGateway`、`GuardianGateway`、`Watchdog`、`ProbeGateway`、`Store`）。所有界面与业务
代码只依赖这些 trait，不直接接触 `rf-core` 或守护进程。当前后端为编译期可用的**桩实现**
（返回"功能尚未接入"类错误，并留有 `TODO(integration)` 标记），待与 `rf-core` / 守护进程
合并时替换。除该集成层外，`rf-app` 内的业务逻辑与界面逻辑均为真实实现并有单元测试。

## 已知限制

1. **未在 Windows 上实测。** 整个 Windows 版是在 macOS 上交叉编译得到的，开发者没有在真实的
   Windows 上运行过它。界面、系统托盘、WFP 断网守护的行为都未经运行验证，仅通过了能在主机上
   运行的单元测试与编译检查。
2. **Windows 没有内置 mihomo 断网内核。** macOS 版在 VPN 离线时由内置 mihomo 接管路由来断网；
   Windows 版改为由 WFP 服务按应用阻断出站，行为不同。它要求 `RouteFenceGuardian` 服务已安装
   （由 `rf-daemon.exe` 安装注册），否则 VPN 离线时围栏内的应用会恢复普通联网。
3. **守护服务具有管理员权限。** 安装 `RouteFenceGuardian` 需要管理员授权，它可以阻断本机任意
   应用的出站流量。
