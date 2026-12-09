<div align="center">
  <img src="Assets/Icons/AppIcon.png" width="128" height="128" alt="RouteFence App Icon" />
  <h1>RouteFence（线路围栏）</h1>
  <p><strong>macOS 应用级不可回退专属代理线路围栏 · Fail-Closed Per-App Proxy Routing for macOS</strong></p>
  <p>
    <img src="https://img.shields.io/badge/macOS-14%2B-000000?style=flat-square&logo=apple&logoColor=white" alt="macOS 14+" />
    <img src="https://img.shields.io/badge/Swift-6.0-F05138?style=flat-square&logo=swift&logoColor=white" alt="Swift 6" />
    <img src="https://img.shields.io/badge/Dependencies-Zero-2EA44F?style=flat-square" alt="Zero Dependencies" />
    <img src="https://img.shields.io/badge/Client-FlClash%20%26%20Clash%20Verge%20Rev-1F6FEB?style=flat-square" alt="FlClash & Clash Verge Rev" />
  </p>
</div>

---

**RouteFence（线路围栏）** 是一款运行于 macOS 14+、**零第三方依赖**的 Swift 6 原生桌面应用（提供主窗口 + 菜单栏常驻控制，Dock 与 `⌘Tab` 可见，关闭主窗口后菜单栏继续防护）。它用于在 **FlClash** 或 **Clash Verge Rev**（Mihomo 内核 TUN 模式）之上，为指定应用（同时支持 macOS `.app` 桌面应用与命令行 CLI 工具）构建一条**严格不可回退（Fail-Closed）**的专属代理线路：正常时仅经唯一指定代理叶子节点通行；线路异常、切至非代理节点或 VPN 离线时立即封闭断网，绝不静默回退本地直连。

## 为什么需要 RouteFence / 核心特性

普通的代理分流规则在关闭节点、误切全局/直连模式、或关闭 VPN 客户端后，应用流量会静默回退至物理网卡直连。RouteFence 通过「Clash 置顶双规则集 + 内置非驻留断网守护」双层防线彻底消除回退窗口：

- **专线通行（严格单叶子出站）**：将围栏内应用的全部流量（TCP、UDP/QUIC、DNS）绑定到单一独立代理叶子出站，支持 **WireGuard / VLESS / VMess / Shadowsocks / Trojan / Hysteria2 / TUIC / SOCKS5** 等协议；界面与校验器严格禁止选择策略组（`Selector` / `Fallback` / `URLTest` 等）与 `DIRECT` / `REJECT` 等内建伪出站。
- **失效即封闭（Fail-Closed，不冻结、不强退）**：手动关闭专属线路、切换或关闭 VPN、Clash 内核异常退出、误切非 `Rule` 模式、或置顶规则失效时，立即通过 `managed-apps-block → REJECT` 或内置守护执行网络级断网阻断。**绝不使用 `SIGSTOP` 冻结窗口或强退进程**，围栏内应用窗口保持响应；围栏外应用与 Clash 客户端自身保持正常本地联网。
- **非驻留内置守护**：内建 `RouteGuardDaemon` + `mihomo`（`gvisor` TUN）与 `+1 bit` 非冲突拆分路由，随 `RouteFence.app` 生命周期启停，**不安装任何后台常驻 `LaunchDaemon`**；`Cmd+Q` 退出时自动卸载全部覆盖路由并刷新系统 DNS 缓存，洁净退场。
- **双客户端自适应与防泄漏屏障**：同时适配 **FlClash** 与 **Clash Verge Rev**（含 Service Mode Unix Socket），支持**智能识别并跟随**当前活跃独立代理节点（切至 `DIRECT` / `REJECT` 时自动封闭围栏），并在节点或客户端切换瞬间启用「切换保护屏障」防止过渡期直连泄漏。
- **流量观测与安全验证**：纯本机 SQLite3（WAL 模式）按小时桶与天维度记录围栏内外流量统计（小时桶保留 90 天并自动按天压缩）；内置独立进程 `EgressProbe` 出口 IP 探针与 `BypassInspector` 物理网卡旁路直连定期巡检。
- **桌面应用 + 命令行工具（CLI）双栖围栏**：同时支持标准 macOS `.app` 桌面应用与终端**命令行工具（CLI）**，内置支持 **Claude Code (`claude`)**、**Antigravity CLI (`agy` / `antigravity`)**、**Codex CLI (`codex`)**、**Gemini CLI (`gemini`)**、**OpenCode CLI (`opencode`)**、**Cursor Agent CLI (`cursor-agent`)**、**GitHub CLI (`gh`)**、**Aider (`aider`)** 等常见工具，并支持按命令名或绝对路径添加任意自定义可执行文件。

### 命令行工具支持（CLI Fencing）

在 **应用 → 添加 CLI** 中，可一键扫描发现本机已安装的 **Claude Code**、**Codex CLI**、**Antigravity CLI** 等预设命令行工具，也可输入任意命令名（自动检索 `PATH` 与常见用户目录）或可执行文件绝对路径（支持 `~/` 展开）将其纳入专属代理围栏。针对 CLI 工具常见的多版本布局与运行方式，RouteFence 内置了专项工程防护：

- **软链接真实路径解析 & 版本目录自动纳入**：自动解析并追踪符号链接真实路径与独立版本容器目录——例如 `~/.local/bin/codex` → `~/.codex/packages/standalone/releases/...`、`~/.local/share/claude/versions`、Orca 内置 `claude` 运行时（`~/Library/Application Support/orca/agent-runtimes/claude`）以及 Homebrew `Cellar` / `Caskroom`，避免工具自动升级切换版本后脱围。
- **原生 Mach-O 与脚本包装器识别**：自动识别 Mach-O 原生可执行文件与 `#!` 脚本包装器；严格屏蔽 `node` / `python3` / `bash` / `zsh` 等通用解释器进程名进入全局 `PROCESS-NAME-REGEX`，避免误拦截本机其他脚本工具，并针对脚本包装器提示补充子目录或原生二进制路径。
- **系统安全边界**：支持 `/usr/local/bin/<tool>`、`/opt/homebrew/bin/<tool>`、`~/.local/bin/<tool>` 等用户级 CLI 路径，同时继续严格禁止将 macOS SIP 系统路径（如 `/System/`、`/usr/bin/`、`/bin/`、`/sbin/`）、整个 `bin` 目录（如 `/usr/local/bin`、`/opt/homebrew/bin`、`~/.local/bin`）或 Clash / RouteFence 自身（含指向受保护路径的软链接）加入围栏。

---

## 保护状态灯说明

主窗口侧边栏与菜单栏顶部状态灯由确定性纯函数状态机实时评估（`ProtectionEvaluator`），精准区分「VPN 已关」与「VPN 已开 · 规则未生效」：

| 状态灯 | 状态标题 | 触发条件 | 围栏内应用网络行为 |
| --- | --- | --- | --- |
| 🟢 **绿灯** | 专线通行 | 围栏总开关开启、VPN 与系统 `utun` 活跃、`Rule` 模式及置顶双规则集校验通过、专属代理叶子出站合规，且无非致命告警。 | 全部流量（TCP / UDP / DNS）仅经指定专属代理叶子节点通行。 |
| 🟣 **紫灯** | 围栏封闭中 | 手动关闭专属线路、出站不合规（策略组 / `DIRECT` / `REJECT`）、切换保护屏障激活中，或 VPN 离线 / 规则失效且内置 `RouteGuardDaemon` 已主动接管 `gvisor` TUN 与拆分路由。 | **已封闭断网**（绝不回退本地直连），应用窗口不冻结、不强退。 |
| 🟠 **橙灯** | 已暂停 / 存在告警 | ① 围栏总开关已关闭（所有应用恢复默认网络）；或 ② 专线通行中但存在非致命告警（IPv6 未关闭、`dns.respect-rules` 未开启、叶子延迟超时、瞬时探测抖动、出站偏离或旁路直连告警）。 | 暂停时恢复默认网络；告警态下仍按专线通行，需按提示排查修复。 |
| 🔴 **红灯** | 保护失效 | VPN 离线 / Clash 失联（连续 ≥ 2 次探测失败）/ 客户端关闭 TUN，或 VPN 已开但非 `Rule` 模式 / 置顶规则失效，**且**内置守护未授权、未就绪或策略为「仅断开连接」。 | **存在直连泄漏风险**，请立即一键修复规则或启用内置断网守护。 |

---

## 系统架构

> 说明：面向用户的产品名称、应用包与分发镜像统一为 **RouteFence**（`dist/RouteFence.app` / `dist/RouteFence-<version>-<arch>.dmg`）；为保持源码与模块向后兼容，SwiftPM 内部 Target 与部分内部路径沿用 `RouteGuard*` 命名。

| 组件 | 路径 | 说明 |
| --- | --- | --- |
| `RouteGuardCore` | [`Sources/RouteGuardCore/`](Sources/RouteGuardCore/) | 核心数据模型、Clash API 与配置发现、FlClash / Clash Verge Rev 双模式规则集与配置补丁器、Guardian 决策状态机与配置生成、Watchdog 巡检、SQLite3 WAL 存储、流量采集、`EgressProbeRunner` 与 `BypassInspector` |
| `RouteGuard` | [`Sources/RouteGuard/`](Sources/RouteGuard/) | SwiftUI 主窗口 + 菜单栏桌面应用（打包为 `RouteFence.app`，含四步引导向导、应用管理、流量统计、诊断告警与设置） |
| `RouteGuardDaemon` | [`Sources/RouteGuardDaemon/`](Sources/RouteGuardDaemon/) | 非驻留 `setuid` 内置断网守护进程（`PF_ROUTE` 内核路由监听、`+1 bit` 非冲突拆分覆盖路由、`getpeereid` 鉴权 Unix Socket IPC、异常 Fail-Safe 自动退场） |
| `EgressProbe` | [`Sources/EgressProbe/`](Sources/EgressProbe/) | 独立出口 IP 探测辅助命令行程序（路径自动注入 `managed-apps` 规则集，与围栏内应用走完全相同的出站路径） |

```mermaid
flowchart TD
    UI["RouteFence.app (RouteGuard SwiftUI)"] -->|HTTP Loopback / Unix Socket| CLASH["FlClash / Clash Verge Rev (Mihomo TUN)"]
    UI -->|Watchdog + 规则校验| CORE["RouteGuardCore"]
    CORE -->|读写持久化与统计| DB[("SQLite3 WAL · routeguard.sqlite")]
    CORE -->|启动与触发探测| PROBE["EgressProbe (独立出口 IP 探针)"]
    PROBE -->|受控经由围栏规则| CLASH
    UI -->|Unix Socket IPC · getpeereid 鉴权| DAEMON["RouteGuardDaemon (非驻留 setuid)"]
    DAEMON -->|子进程拉起与热刷新| GMIHOMO["内置 mihomo (gvisor TUN · 127.0.0.1:19099)"]
    DAEMON -->|PF_ROUTE 监听与 +1 bit 拆分路由| KERNEL["macOS 内核路由表 & DNS 缓存"]
    KERNEL -->|VPN 异常 / 规则失效时无感接管阻断| GMIHOMO
```

---

## 环境要求 & 构建安装

### 运行与构建环境

- **操作系统**：macOS 14.0+（Apple Silicon 默认构建，支持通过 `SWIFT_ARCHS` 构建通用二进制）
- **编译工具链**：Swift 6.0+（Xcode 或 Swift 6 Command Line Tools）
- **代理客户端**：已安装 **FlClash** 或 **Clash Verge Rev**（开启 Mihomo TUN 模式）

### 测试、构建与打包命令

```bash
# 1. 运行全部 Swift Testing 单元测试
./scripts/test.sh

# 2. 编译、生成图标、组装并由内而外代码签名 dist/RouteFence.app
# （可选：传入 MIHOMO_BIN=/path/to/mihomo 或放置于 packaging/mihomo 以捆绑内置断网守护内核）
./scripts/build-app.sh

# 3. 打包压缩 UDZO DMG 与 SHA-256 校验文件
# 输出：dist/RouteFence-0.2.0-arm64.dmg 与 dist/RouteFence-0.2.0-arm64.dmg.sha256
./scripts/build-dmg.sh --skip-build

# 4. 可选：构建 arm64 + x86_64 通用二进制（Universal Binary）
SWIFT_ARCHS="arm64 x86_64" ./scripts/build-app.sh
```

> **关于内置 `mihomo` 与分发签名**：构建时若未提供 `MIHOMO_BIN` 或 `packaging/mihomo`，`./scripts/build-app.sh` 会打印提示并继续生成可供本地开发与验证的 `.app`；如需启用无 VPN 时的内置断网守护，请捆绑对应架构的 `mihomo` 二进制。正式对外分发时可通过 `CODESIGN_IDENTITY` 与 `NOTARY_PROFILE` 启用 Developer ID 签名、Hardened Runtime 与 Apple 公证，详见 [docs/packaging-dmg.md](docs/packaging-dmg.md)。

安装时请将生成的 `RouteFence.app` 拖入 `/Applications`（应用程序）文件夹再运行，避免从 DMG 只读卷或 App Translocation 随机路径启动导致「开机自动启动」受限。

---

## 首次使用（四步向导）

首次打开 RouteFence 会自动弹出四步配置向导（后续也可随时在侧边栏或「设置」中重新打开）：

1. **探测客户端**：一键自动探测本机 **FlClash** 或 **Clash Verge Rev**（含 Service Mode Unix Socket），直接实时读取客户端配置中的控制口密钥而**不触发系统钥匙串弹窗**；亦支持手动填写控制接口地址。
2. **选择专属出站**：从节点列表选取唯一一条独立代理叶子出站（如 WireGuard / VLESS / Trojan / Hysteria2 等；策略组与 `DIRECT`/`REJECT` 节点均标红禁用），并可选填写预期公网出口 IP。
3. **修补与验证**：点击「一键修补并重载 Clash 配置」，首次会为原配置保留 `.routeguard.bak` 备份，自动置顶 `managed-apps-block → REJECT` 与 `managed-apps → <专属出站>` 双规则集、关闭 IPv6 并启用 `dns.respect-rules: true`；随后可运行 `EgressProbe` 探针核验实际出口 IP 与延迟。
4. **启用内置守护（可选，推荐）**：通过一次管理员授权安装非驻留 `RouteGuardDaemon`，用于在关闭 VPN 或规则失效时毫秒级接管拆分路由执行无感断网。也可先跳过此步，基础分流、流量统计与出口探针无需任何管理员权限即可使用。

---

## 安全、隐私与开源合规（GPL-3.0）

- **纯本机数据与零遥测**：应用配置与流量统计仅保存在本机 `~/Library/Application Support/RouteGuard/routeguard.sqlite`（SQLite3 WAL 模式，小时桶保留 90 天并自动按天压缩），不连接任何远程统计或遥测服务。
- **控制口与凭据最小权限**：`ClashEndpoint` 强制校验仅允许本机回环（`127.0.0.1` / `localhost` / `::1`）或本地 Unix Socket；自动发现模式不将 API Secret 写入 SQLite 且不触碰 Keychain，仅在手动覆盖密钥时才保存至 macOS Keychain（`com.routeguard.app.clash-secret`）。
- **特权隔离与一键撤销**：`RouteGuardDaemon` 仅在通过 `getpeereid` 验证对端进程 UID/GID 后才响应 `/var/run/routeguard-daemon.sock` 指令；系统与 Clash 自身路径受到防误加白名单保护。用户可随时在「设置 → 围栏守护」点击**「撤销授权」**，优雅卸载全部路由并彻底删除 `/Library/Application Support/RouteGuard/embedded/`、运行目录与 Socket。
- **GPL-3.0 开源合规提示**：内置无 VPN 断网守护所调用的 `mihomo`（Clash.Meta）采用 **GNU General Public License v3.0 (GPL-3.0)** 许可协议。个人自用构建不构成对外分发；若公开发布捆绑了 `mihomo` 二进制的 `.app` 或 `.dmg`，分发者必须严格遵守 GPL-3.0 条款，附带完整 GPL-3.0 许可证文本、版权声明、所捆绑 `mihomo` 的精确版本号 / commit hash 及对应源码获取方式，并保持与 `RouteGuardDaemon` 的独立进程边界。

---

## Windows 版本

Windows 版以 **Rust 原生**实现，界面使用 `eframe` / `egui`，系统托盘使用 `tray-icon`。全部代码位于仓库的 `windows/` 目录（Cargo 工作区），详见 [`windows/README.md`](windows/README.md)。

**源码位置**：`windows/crates/`（`rf-core` 核心库、`rf-proto` IPC 协议、`rf-daemon` 守护进程、`rf-probe` 探针、`rf-app` 应用层与界面）。

**构建方式**：

- 在 Windows 上：`cd windows` 后执行 `powershell -ExecutionPolicy Bypass -File scripts\build.ps1`。
- 在 macOS 上交叉编译：`rustup target add x86_64-pc-windows-gnu`、`brew install mingw-w64`，然后 `cd windows && bash scripts/build-macos.sh`。
- 产物输出到 `windows/dist/`，包含 `RouteFence.exe`、`rf-daemon.exe`、`rf-probe.exe`（保持各自 Cargo 目标名）与 `SHA256SUMS`。可执行文件的图标与版本信息资源由 `build.rs` 用纯 Rust 生成 PE 资源对象注入（不依赖 `windres`）。

**功能范围**：围栏内应用管理（选择 `.exe` 加入围栏）、四步配置向导、流量统计（小时桶 / 天维度与自绘图表）、验证与告警（健康检查、出口 IP 探针、旁路巡检、历史告警）、设置，以及常驻系统托盘（关闭主窗口不退出进程、继续巡检，仅"退出"菜单才结束进程）。界面为简体中文。

**已知限制（务必注意）**：

1. **未在 Windows 上实测。** 整个 Windows 版是在 macOS 上交叉编译得到的，开发者没有在真实的 Windows 上运行过它。界面、系统托盘、WFP 断网守护的行为都未经运行验证，仅通过了能在主机上运行的单元测试与编译检查。
2. **Windows 没有内置 mihomo 断网内核。** macOS 版在 VPN 离线时由内置 mihomo 接管路由来断网；Windows 版改为由 WFP 服务按应用阻断出站，行为不同。它要求 `RouteFenceGuardian` 服务已安装（由 `rf-daemon.exe` 安装注册），否则 VPN 离线时围栏内的应用会恢复普通联网。
3. **守护服务具有管理员权限。** 安装 `RouteFenceGuardian` 需要管理员授权，它可以阻断本机任意应用的出站流量。

---

## 项目文档索引

- 开发规格总览：[RouteFence_线路围栏_开发文档.md](RouteFence_线路围栏_开发文档.md)
- M0 核心可行性验证记录：[docs/M0-verification.md](docs/M0-verification.md)
- 已知问题与诊断日志分析（K1–K5）：[docs/issues-and-log-analysis.md](docs/issues-and-log-analysis.md)
- `.app` 与 `.dmg` 打包分发及 GPL-3.0 合规说明：[docs/packaging-dmg.md](docs/packaging-dmg.md)
