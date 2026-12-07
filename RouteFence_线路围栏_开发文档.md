# RouteFence（线路围栏）开发文档

文档版本：v1.5.1（开关与 VPN 状态机 2×2 零泄漏加固） ｜ 日期：2026-12-07 ｜ 应用版本：v0.2.0

> 阅读指引：需求编号 R1–R10；已知问题与改造编号 K1–K7（第 14 节）。本版对原文的修正、合并与版本变更汇总于**附录 A**。产品显示名为 **RouteFence（线路围栏）**；工程标识符（`RouteGuard.app`、`RouteGuardDaemon`、`managed-apps`、`wgOutboundName` 等）保持向后兼容，术语对照见 3.1。

---

## 1. 背景与需求

### 1.1 背景

在 macOS 上，各类专属代理节点（如 WireGuard、VLESS / Reality、VMess、Shadowsocks、Trojan、Hysteria2、TUIC、AnyTLS、SOCKS5 等）已作为 Clash 客户端（FlClash / Clash Verge Rev，底层均为 Mihomo 内核）的指定出站节点接入。部分应用会自行切换出口节点、故障后回退直连，或使用自带 DoH / QUIC 绕过普通系统代理，导致出口 IP 漂移或暴露本地真实网络。

RouteFence 的目标：为选定应用围出一条**不可回退**的专属代理线路（不限于 WireGuard，支持任意独立代理叶子节点）。围栏内的应用只能经这条线路通行；线路、VPN 或规则任一失效时，围栏封闭（断网）而不是放行；围栏外的应用不受影响。模型详见 3.1。

### 1.2 需求（红线）

| 编号 | 需求 | 状态 |
| --- | --- | --- |
| **R1** | **专属线路，不回退。** 所有围栏内应用遵循同一策略：VPN 与专属线路开启时，其全部流量（TCP、UDP/QUIC、DNS）仅经指定的**独立代理叶子节点**（支持 WireGuard、VLESS、VMess、Shadowsocks、Trojan、Hysteria2、TUIC、AnyTLS、SOCKS5 等任意代理协议；禁止可回退策略组及 `DIRECT` / `REJECT` / `PASS` / `COMPATIBLE` 等内建伪出站），不走本地直连，也不经过可回退的策略组。开启「智能跟随 Clash 当前节点」（默认开启）时，可自动跟随 Clash 主策略组切换到的合规独立代理叶子节点，但**严禁跟随 `DIRECT` / `REJECT` / `PASS` / `COMPATIBLE`**——一旦用户在 Clash 中切到直连或不可用出站，立即切入 fail-closed `REJECT` 与围栏守护阻断（见 K7）。该目标受第 7 节技术边界约束，进程名补齐见 K1。 | 已实现（含 K1 / K5；智能跟随与切换零泄漏见 K7） |
| **R2** | **保护失效时只断网，不冻结、不强退。** 关闭 VPN、未启动 VPN、Clash 内核异常退出、误切非 `Rule` 模式或置顶规则失效时，围栏内应用保持运行、窗口可正常操作，仅处于无网络状态；VPN 恢复后自动切回专属线路。任何设置下均不使用 `SIGSTOP` 冻结，也不强退应用（遗留的 `quit` / `freeze` 策略已决定移除，见 K5）。 | 已实现（遗留策略清理见 K5） |
| **R3** | **只封闭围栏内应用。** 断网保护仅作用于已加入围栏的应用；未加入围栏的应用与 Clash 客户端自身不被 RouteFence 阻断——VPN 关闭时走本地网络，VPN 开启时按用户原有 Clash 规则联网。将应用移出围栏或关闭围栏总开关时，立即刷新系统 DNS 缓存，使应用立刻恢复联网，不因残留 Fake-IP 卡死。 | 已实现 |
| **R4** | **断网守护内置，无常驻服务。** 不安装后台常驻 `LaunchDaemon`；守护引擎随 `RouteGuard.app` 启停——关闭主窗口后由菜单栏继续防护，`Cmd+Q` 退出主应用时自动卸载覆盖路由并洁净退出，无孤儿进程与残留配置。首次启用内置断网保护、以及守护二进制随应用更新后，需一次管理员授权，可在设置中一键撤销。 | 已实现 |
| **R5** | **同时支持 FlClash 与 Clash Verge Rev，智能识别切换且稳定读取代理出站。** 适配两者（含 Verge Service Mode Socket、Sidecar `external-controller-unix` 与 HTTP Loopback 控制口，以及内联规则集）；支持按存活客户端自动探测并实时刷新最新密钥，稳定读取 `/proxies`（及必要时合并 `/providers/proxies`）出站节点，并在手动刷新失败时明确展示错误与排查原因（见 K6）；当当前选定客户端内核已退出且控制口不可达、同时检测到另一受支持 Clash 客户端运行且可达时，自动无缝切换 `accessMode` / 控制口 / 密钥 / 规则路径并按客户端记忆上次合规代理节点（`outboundByClient`），当前客户端仍在运行时保持粘性绝不乱切（见 K7）；Verge 重建配置、切换订阅或重启后，通过加固后的全局脚本与 `Merge.yaml` 自愈置顶规则且不因缺失节点触发 `proxy not found` 校验失败；退出并重开 `RouteGuard.app` 后自动恢复监控、重连内核并更新守护布防。 | 已实现（含 K6 强化；智能切换与脚本加固见 K7） |
| **R6** | **实时感知 VPN 状态、切换期零本地泄漏且防误报。** 基于控制口探测（500ms 同步）、系统活跃 `utun` 接口及守护侧内核 `PF_ROUTE` 事件，实时判定 VPN 与规则状态，准确区分「VPN 已开 · 规则未生效」与「VPN 已关 · 围栏封闭中」；客户端切换、节点/订阅切换、规则修补重载期间以及 `outboundSafety` 不合规 / `lineDownBlocked` / 非 `Rule` 模式时，通过切换期零泄漏屏障（`GuardianConfig.transitionBlocking`）提前进入并持续保持守护 `.blocking`，直至新客户端、TUN、合规叶子出站与置顶规则全链路验证通过（见 K7）；配置重载窗口及纯代理叶子出站的瞬时测速超时不触发「线路已断」假告警。 | 已实现（切换期零泄漏屏障见 K7） |
| **R7** | **零配置、可观测、可验证。** 只需添加 `.app` 并开启「加入围栏」，无需改动应用自身代理配置；除本机回环与防自环的 WireGuard 服务端 `/32` 直连规则外，默认无直连例外（局域网可按需放行）；提供分应用流量统计（今日 / 近 7 天 / 近 30 天）、实时连接监控、出口 IP 探针、旁路直连巡检与告警。 | 已实现 |
| **R8** | **最小权限与标准分发。** 基础分流与统计无需管理员授权，仅内置断网保护需一次授权；对 Clash 配置仅在首次修补时保留单一 `.routeguard.bak` 初始备份；支持标准 `.app` 与压缩 `.dmg` 分发。 | 已实现 |
| **R9** | **菜单栏图标常驻。** 休眠 / 唤醒、网络切换、内核重启及后台循环（旁路巡检、告警刷新等）期间，菜单栏图标与状态始终可见可用；主进程不得因后台任务崩溃（崩溃即图标消失，守护随主进程退出，围栏内应用失去断网兜底）。 | **待实现**（见 K2） |
| **R10** | **程序坞与 ⌘Tab 可见。** 作为常规应用出现在 Dock 与 ⌘Tab，便于查找与确认运行状态；同时保留「关闭主窗口后菜单栏后台继续防护」与 `Cmd+Q` 洁净退出的行为。 | **待实现**（见 K3） |

### 1.3 需求与工程验收对照矩阵

| 场景（关联需求） | 关键约束与边界 | 实现要点 | 验收标准 |
| :--- | :--- | :--- | :--- |
| **Clash Verge Rev 全适配与一键修复持久化**（R5） | Service Mode 使用独立 Unix Socket 且拒绝外部 `type: file`（`SAFE_PATHS`）；开启 `respect-rules` 须配非空 `proxy-server-nameserver`；0 空格 YAML 缩进防折叠；Verge 2.x 忽略 `Merge.yaml` 的 `prepend-rules` | `ClashConfigDiscovery`（优先 Service Socket）+ `ClashVergeConfigPatcher`（`inline` 规则集、`Merge.yaml` + 全局 `Script.js`、`PUT /configs?force=false` 对齐 `tun.enable` 并做重载后校验）+ `WatchdogService` 自愈 | 点击「一键修复」后 `/rules`、`/providers/rules` 立即生效；重启 Clash Verge 或重建配置后置顶规则仍存在或自动自愈 |
| **关闭重开 `RouteGuard.app` 后监控不失效**（R5） | 重开时 `armed` 不应归零丢失监控；已配置出站即应自动恢复看门狗、监听活跃内核并同步守护 | `WatchdogService`（`effectiveArmed = armed \|\| hasConfiguredOutbound`）+ `AppCoordinator`（启动即重探测控制口并同步 `RouteGuardDaemon`） | 退出 `RouteGuard.app` 再重新打开，500ms–1s 内恢复准确的 VPN 与规则状态 |
| **关 / 未开 VPN 时仅断围栏内应用**（R2、R3） | 既要拦住按路径 + 进程名识别的 TCP/UDP/QUIC，又不能让围栏外应用与 Clash 自身断网；升级或重启不得留下孤儿进程 / 401 端口冲突 | `RouteGuardDaemon`（非驻留 `setuid` 子进程、`O_CLOEXEC`、`daemon.lock`、IPC `shutdown`、401 清理抢占进程）+ `GuardianConfigGenerator`（放行 Clash / Verge，`PROCESS-PATH-REGEX` + `PROCESS-NAME-REGEX` → `REJECT`，`MATCH,DIRECT`） | VPN 关闭后 Safari / 终端 / Clash 正常本地联网；围栏内应用窗口不卡顿、不关闭，但完全无法联网；无孤儿 `mihomo` |
| **实时检测 VPN 开 / 关与精准提示**（R6） | 不能只看 `tun.enable` 字段（会造成假在线）；规则未就绪时也要反映 TUN 真实开关，避免界面持续误报「VPN 已关」 | `BypassInspector.isTUNInterfaceActive`（排除守护自用 TUN，核验真实 `utun`）+ `WatchdogService.liveVPNStatus()`（每 500ms 同步 UI）+ `CoreProcessMonitor`（`ps -axo pid=,args=`） | 开关 FlClash / Clash Verge VPN 后 1s 内状态灯与横幅切换；准确区分「VPN 已开 · 规则未生效」与「VPN 已关」 |
| **移出围栏后立即恢复本地联网**（R3） | 关闭总开关或单应用开关后，`mDNSResponder` / 应用仍可能缓存旧 `198.18.x.x` Fake-IP；Clash 离线时不得弹出控制口连接失败的误报 | `GuardianDaemon`（停用应用、关闭总开关、离开阻断时调用 `flushSystemDNSCache()`）+ `AppCoordinator`（离线切换期间抑制 Clash API 报错） | VPN 关闭状态下关掉某个应用或总开关，无需重启系统或手动清缓存即可立刻本地联网 |
| **稳定读取 Clash 代理与多协议叶子节点选择**（R1、R5） | 需同时兼容 FlClash 与 Clash Verge Rev（Service Socket、`external-controller-unix`、HTTP loopback）；客户端重启或切换模式后控制口与随机 `secret` 可能变更；系统代理不应劫持本机控制口；需支持 WireGuard/VLESS/VMess/SS/Trojan/Hysteria2/TUIC 等任意代理叶子节点，同时拦截策略组与 `DIRECT`/`REJECT`/`PASS`/`COMPATIBLE` | `ClashConfigDiscovery`（支持 `external-controller-unix` 与存活客户端优先探测）+ `ClashAPIClient`（显式关闭 HTTP/HTTPS/SOCKS 系统代理字典）+ `AppCoordinator.refreshProxies`（实时重读 `secret`、401/连接失败自动重探测重试、手动刷新显式报错、合并 `/providers/proxies`）+ `ClashProxyInfo.isSelectableProxyLeaf` | 在 FlClash / Clash Verge Rev 运行状态下，设置页与向导均可一键稳定读取全部代理节点；可选择 WireGuard、VLESS 等任意非策略组叶子节点；策略组与 `DIRECT`/`REJECT` 仍标红禁止 |
| **防误报与过渡期静默保护**（R6） | `PUT /configs` 重载期间 Mihomo 暂停控制器并返回 `504`；代理节点握手瞬间超时；规则切换后异步断连窗口易触发假 `off_route` | `WatchdogService`（重载窗口及其后 6s 冷却内不测速；仅策略组/内建伪出站/缺失节点触发 `lineDownBlocked`，纯代理叶子超时不断线）+ `AppCoordinator` / `TrafficCollector`（重载期间及其后 2.5s 抑制瞬时 `off_route` 告警） | 正常开关 VPN 或切换围栏成员期间，不出现误报「线路已断」断网，也不出现旧连接 `off_route` 刷屏 |
| **最小权限与 `.dmg` 分发**（R4、R8） | 基础功能零提权弹窗；仅内置断网保护需一次授权且可撤销；DMG / Translocation 下提示移入「应用程序」 | `GuardianInstaller`（非 TCC 临时目录暂存校验；随 App 启停，无 LaunchDaemon）+ `AppBundleEnvironment`（`requiresRelocationToApplications` 仅限制开机自启）+ `scripts/build-app.sh` / `build-dmg.sh` | 未授权守护时分流、统计与探针仍可用；授权后单次弹窗完成；`build-dmg.sh` 产出的压缩 DMG 验证通过且签名完整 |
| **智能识别客户端 / 节点切换与切换期零本地泄漏**（R1、R5、R6，**M3.10**） | FlClash ↔ Clash Verge Rev 切换或 Clash 切换节点/订阅期间存在 TUN 短暂离线、旧节点消失、规则重载窗口，易导致围栏内应用走物理网卡直连泄漏；Verge 切订阅时 `Script.js` / `Merge.yaml` 若向不含该节点的配置写入旧节点名，会导致 `clash-verge-check.yaml` 校验报 `proxy not found`；绝不可跟随 `DIRECT` / `REJECT` | `SmartOutboundResolver`（递归解析主策略组当前叶子出站、循环保护、严拒 `DIRECT`/`REJECT`）+ `AppSettings`（`autoFollowActiveNode` 默认开启、`outboundByClient` 按客户端记忆出站）+ 粘性客户端切换探测 + `GuardianConfig.transitionBlocking`（切换期零本地泄漏屏障，全链路合规前保持 `.blocking`）+ `ClashVergeConfigPatcher`（`Script.js` / `Merge.yaml` fail-closed 加固） | FlClash ↔ Clash Verge 互切自动识别且当前客户端存活时不乱切；Clash 切代理节点时自动跟随并断旧连，切 `DIRECT`/`REJECT` 时立即阻断；切换全程物理网卡零 `bypass_suspected` 直连泄漏，Verge 日志无 `proxy not found` 报错 |
| **菜单栏图标常驻**（R9，**待实现**） | 主进程不得因后台任务崩溃；崩溃现状与排查见 K2 | 见 K2 | 合盖 30 分钟后唤醒、连续开关 VPN 各 10 次，菜单栏图标不消失；`~/Library/Logs/DiagnosticReports` 不再新增 `RouteGuard` 崩溃报告 |
| **程序坞与 ⌘Tab 可见**（R10，**待实现**） | 当前 `Info.plist` 含 `LSUIElement=true`；改为常规应用后须保留关窗后台运行与 `Cmd+Q` 洁净退出 | 见 K3 | 启动后 Dock 与 ⌘Tab 均可见；关闭主窗口后菜单栏图标仍在、防护不中断；`Cmd+Q` 后无残留守护进程与路由 |

---

## 2. 范围与非目标

### 2.1 已实现范围（v0.1.0）

- **平台**：macOS 14+（Apple Silicon 构建，可通过 `SWIFT_ARCHS` 构建通用二进制）。
- **兼容客户端**：FlClash（Mihomo 内核）与 Clash Verge Rev（含 Sidecar 模式 HTTP 控制接口与 Service 模式 Unix Domain Socket）。
- **核心能力**：
  - 围栏内应用管理（`.app` 导入、额外关联路径、单应用「加入围栏」开关）。
  - 统一专属线路开关与全局围栏总开关。
  - 双规则集（`managed-apps` + `managed-apps-block`）生成、热更新、客户端配置持久化与自愈。
  - 内置无 VPN 断网守护（`RouteGuardDaemon` + 内置 `mihomo`）：关 VPN / 未开 VPN / 规则失效时对围栏内应用断网，且不冻结界面。
  - 按应用流量统计（SQLite 持久化）、实时连接监控、出口 IP 探针、旁路直连巡检、健康检查与告警。
  - 一键构建 `.app` 与 DMG 分发包。

### 2.2 待交付（见第 13、14 节）

- M3.6：菜单栏常驻稳定性（K2）、Dock / ⌘Tab 可见（K3）、清理遗留 `quit` / `freeze` 策略并加强出站类型校验（K5）。
- M3.7：Clash 侧补齐进程名规则（K1）。
- M3.8：围栏化改造（显示名与界面术语）。
- M3.9：多协议代理叶子节点与 Clash 代理读取强化（K5 / K6）。
- M3.10：智能识别 Clash 客户端与节点/订阅切换、切换期零本地泄漏屏障与 Clash Verge 校验加固（K7）。

### 2.3 非目标

- 个人自用：不沙盒、不上架 App Store、不做账号体系。
- 不自研 VPN 隧道协议，不替代 Clash 的常规节点管理。
- 不做单应用多线路切换或按域名差异化分流（所有围栏内应用统一绑定同一条指定线路）。
- 不支持 iOS、Android。Windows 版以独立的 Rust 原生移植形式提供（源码见 `windows/`，构建方式、功能范围与已知限制见根 `README.md` 的「Windows 版本」一节），不属于本 macOS 应用的交付范围，也不共享其代码。
- 暂不引入 Apple NetworkExtension（M4 按需评估，见第 16 节）。

---

## 3. 围栏模型、关键概念与状态矩阵

### 3.1 围栏模型

**围栏 = 一条专属线路 + 一组围栏内应用 + 失效即封闭的边界。**

- **边界三层**：专属线路（指定的独立代理叶子出站，支持 WireGuard、VLESS、VMess、SS、Trojan、Hysteria2 等任意代理协议）、围栏规则集（置顶的 `managed-apps-block` / `managed-apps`）、围栏守护（VPN 关闭 / 规则失效时的兜底封闭）。
- **围栏内应用**只能经专属线路通行；**围栏外应用**不受 RouteFence 影响（VPN 关闭时走本地，VPN 开启时按原有 Clash 规则）。
- **围栏三态**：
  - **专线通行**：线路与规则正常，围栏内应用的流量只走专属线路。
  - **围栏封闭**：线路开关关闭、出站被改为策略组或内建伪出站（`DIRECT` / `REJECT` 等）、VPN 关闭或规则失效时，围栏内应用断网，但不冻结、不强退。
  - **围栏撤除**：应用移出围栏或围栏总开关关闭，恢复默认网络。
- **设计不变式**：
  - **F1 失效即封闭**：任一边界失效都封闭围栏，绝不放行到本地直连（对应 R1、R2）。
  - **F2 只围围栏内**：封闭仅作用于围栏内应用及其子进程，围栏外应用与 Clash 客户端不受影响（R3）。
  - **F3 封闭不伤应用**：窗口保持可操作，仅无网络（R2）。
  - **F4 无回退**：专属线路必须是具体的独立代理叶子节点，不得是可回退策略组或 `DIRECT` / `REJECT` / `PASS` / `COMPATIBLE` 等内建伪出站（R1）。
  - **F5 状态可见**：围栏状态在菜单栏持续可见（R6、R9）。

**术语对照**（界面与文档用左列；代码、配置、数据库沿用右列，暂不改动）：

| 围栏术语 | 工程标识 |
| --- | --- |
| 围栏总开关 | `masterEnabled` |
| 线路开关 | `lineEnabled`（`!blockAllManaged`） |
| 围栏内应用 / 围栏外应用 | `ManagedApp`（`managed_apps`，`enabled = true`）/ 其余应用 |
| 加入围栏 / 移出围栏 | `enabled = true / false` |
| 围栏规则集 | `managed-apps` / `managed-apps-block` |
| 围栏守护 | Guardian（`RouteGuardDaemon` + 内置 `mihomo`） |
| 专线通行 / 围栏封闭 / 已移出围栏（徽章） | 原 `已强制` / `已断网` / `已关闭` |

### 3.2 关键概念

| 概念 | 说明 |
| --- | --- |
| **指定专属线路** | Clash 中具体的独立代理叶子节点（如 `US-Oregon-WG`、`US-Oregon-Reality` 等，支持 WireGuard、VLESS、VMess、Shadowsocks、Trojan、Hysteria2、TUIC、AnyTLS、SOCKS5、HTTP 等任意非策略组代理协议）；**禁止**选择 `Selector` / `Fallback` / `URLTest` / `LoadBalance` / `Relay` 等可回退策略组，以及 `DIRECT` / `REJECT` / `REJECT-DROP` / `PASS` / `PASS-RULE` / `COMPATIBLE` 等内建伪出站。底层配置字段仍沿用 `wgOutboundName` 保持兼容。 |
| **围栏内应用（ManagedApp）** | 加入围栏（`enabled = true`）的应用，以 `.app` 包路径唯一标识（`bundle_path`），可附加包外 Helper / CLI 路径（`extraPaths`）。 |
| **围栏总开关（`masterEnabled`）** | 顶层开关。开启时围栏内应用受专属线路与断网保护约束；关闭时清空围栏规则、暂停断网守护并刷新系统 DNS 缓存，围栏内应用立即恢复默认网络。 |
| **专属线路开关（`lineEnabled`）** | 控制已启用围栏内应用的统一流向（底层为 `!blockAllManaged`）：`true`（默认）= 强制走指定的独立代理叶子出站；`false` = 主动关闭线路，所有围栏内应用在 Clash 内立即切入 `REJECT` 断网，绝不回退本地。 |
| **双规则集（Rule Providers）** | `managed-apps`（指向 WireGuard 出站）与 `managed-apps-block`（指向 `REJECT`）；`RULE-SET,managed-apps-block,REJECT` 必须严格排在 `RULE-SET,managed-apps,<WG>` 之前。 |
| **围栏守护（Guardian，内置断网守护）** | 打包于 `RouteGuard.app/Contents/Helpers/` 的 `RouteGuardDaemon` + 内置 `mihomo` 引擎，仅在 VPN 离线 / 异常 / 切换屏障期间接管路由并阻断围栏内应用，VPN 全链路正常时完全让权。 |
| **智能节点跟随（`autoFollowActiveNode`）** | 默认开启（`true`）。由 `SmartOutboundResolver` 持续监听 Clash `/proxies`，递归解析主策略组当前选中的独立代理叶子节点；当用户在 Clash 中切换到新的合规代理节点（或切换订阅后旧节点消失但存在新活跃叶子）时自动同步更新专属线路、重补规则并切断旧连接；若切到 `DIRECT` / `REJECT` / `PASS` / `COMPATIBLE` 或无可用叶子，严格遵守 F1/F4 不变式，绝不跟随并立即切入 fail-closed `REJECT` + 围栏守护阻断。关闭该开关时进入严格锁定模式，仅在当前客户端节点缺失时按 `outboundByClient` 恢复对应客户端记忆节点。 |
| **按客户端出站记忆（`outboundByClient`）** | 以 `AccessMode.rawValue`（如 `flclash_controller`、`verge_controller`）为键记录各 Clash 客户端上次使用的合规独立代理叶子节点；客户端自动或手动切换时优先恢复目标客户端对应的合规节点。 |
| **切换期零泄漏屏障（Transition Barrier）** | 客户端切换、节点/订阅切换、规则修补重载期间，以及 `health.outboundSafety` 不合规 / `lineDownBlocked` / `isRuleMode == false` 时，显式置位 `GuardianConfig.transitionBlocking = true`，强制 `RouteGuardDaemon` 提前进入并持续保持 `.blocking`，直至新客户端、真实 TUN、合规叶子出站与置顶规则全部验证通过后才解除，同时切断存量连接并按需刷新系统 DNS 缓存。 |

### 3.3 围栏内应用状态矩阵

| 运行场景 | 围栏总开关 | 专属线路开关 | VPN / TUN / 规则状态 | 围栏内应用行为 | 围栏外应用行为 | 应用 UI |
| --- | --- | --- | --- | --- | --- | --- |
| 正常强制走线路 | 开 | 开 | 正常（Rule 模式 + TUN + 规则置顶 + 叶子出站） | 强制走指定 WireGuard 出站（`专线通行`） | 按 Clash 规则联网 | 正常 |
| 手动关闭专属线路 | 开 | 关 | VPN 在线 | 命中 `managed-apps-block → REJECT` 断网（`围栏封闭`） | 按 Clash 规则联网 | 正常不卡顿 |
| 出站被改为可回退策略组 | 开 | 开 | VPN 在线，但目标出站不是非策略组的叶子节点 | 自动切入 `managed-apps-block → REJECT`，防止回退；改回叶子出站后自动恢复（`围栏封闭`） | 按 Clash 规则联网 | 正常不卡顿 |
| 关 VPN / 未开 VPN / 内核退出 / 非 Rule 模式 / 规则失效 | 开 | 任意 | 保护失效 | **`block_network`（默认）**：内置守护毫秒级接管路由，仅对围栏内应用 `REJECT` 断网（`围栏封闭`） | 走本地物理网络 | 正常不卡顿 |
| 暂停围栏 / 关闭单应用 / 无已启用的围栏内应用 | 关（或单应用关、或无已启用应用） | 任意 | 任意 | 移出规则集并刷新系统 DNS 缓存，恢复默认网络（`已移出围栏`；守护处于 `paused`） | 正常联网 | 正常 |

> 徽章说明：`线路异常` 表示线路开启且 VPN 在线，但出现 `off_route` 偏离连接或未解除的旁路疑似泄漏告警（保护仍在，需用户关注）。原 `已冻结` 徽章随 `freeze` 策略一并移除。
>
> **v1.5.1 状态转换核心不变式（2×2 开关 × VPN 矩阵）**：**关闭功能时可以本地连接，开启功能时绝不能本地连接**。
> - **关闭功能立即恢复本地/默认连接**：关闭围栏总开关、关闭单应用开关或移出最后一个已启用应用时，必须先将守护切入 `.paused`（卸载全部覆盖路由并刷新系统 DNS），再清理 Clash 规则集与存量连接并核验状态，确保零卡顿恢复默认网络。
> - **开启功能立即切断既有本地连接**：开启围栏总开关、启用单应用或添加应用时，始终同步写入规则并核验 FlClash `ruleCount` / Verge 重载结果（不一致立即触发全量重载自愈），**同时无条件切断目标应用在 Clash 内的既有 `DIRECT`/旧连接**，在 `WatchdogService.pollOnce` 刷新最新健康度后再解除切换屏障并同步守护。
> - **VPN 开关零延迟切换**：VPN 由开转关立即触发 `syncGuardianNow(forceFlushDNS: true)` 接管 `.blocking`；VPN 由关转开立即切断预置陈旧连接，若规则未就绪则零等待触发 `applyAutoHealIfNeeded`，待全链路合规后立即刷新 DNS、释放守护路由并切断残留连接。

---

## 4. 方案选型与客户端接入

### 4.1 方案对比

| 方案 | 做法 | 优点 | 缺点 / 边界 | 结论 |
| --- | --- | --- | --- | --- |
| **A. Clash 双规则集 + 内置断网守护（当前方案）** | VPN 在线时由 Clash `managed-apps` / `managed-apps-block` 强制走 WG 或 `REJECT`；VPN 关闭 / 未启动 / 异常时，由内置 `RouteGuardDaemon`（`setuid` helper，非 LaunchDaemon）拉起内置 `mihomo`（`gvisor` TUN），按路径 + 进程名 `REJECT` 围栏内应用、放行其他应用 | 无需开发者账号与系统扩展；应用不冻结、不强退；关 VPN / 未开 VPN 均阻断围栏内应用且不影响其他应用；无后台常驻服务 | 依赖用户态进程匹配（路径 + 进程名），对极少数 UDP/QUIC 短连接或绑定物理网卡的连接无法做到数学意义上的 100% 拦截；内置守护首次需一次管理员授权 | **v0.1.0 已采用** |
| **B. 纯进程控制降级（`quit` / `freeze`）** | 保护失效时强退（`SIGTERM` / `SIGKILL`）或冻结（`SIGSTOP`）围栏内应用 | 零管理员权限 | `freeze` 会使浏览器界面卡死（用户明确否决）；`quit` 会中断工作上下文 | **已否决，从产品中移除**（与 R2 冲突，见 K5） |
| **C. NetworkExtension（`NEFilterDataProvider`）** | 系统级网络内容过滤扩展，按进程 audit token 识别应用并放行 / 阻断；如需转发至 WireGuard，须另行使用 `NETransparentProxyProvider` | 在系统层按应用身份识别，可显著缩小用户态识别盲区与冷启动窗口 | 需要付费 Apple Developer ID 签名、公证与系统扩展授权 | M4 评估 |

### 4.2 客户端接入方式

1. **FlClash 控制接口模式（`flClashController`）**
   - 自动读取 `~/Library/Application Support/com.follow.clash/config.yaml` 中的 `external-controller`（仅允许 loopback）与 `secret`。
   - 规则文件放在 FlClash `SAFE_PATHS` 目录内（`~/Library/Application Support/com.follow.clash/routeguard-managed-apps*.yaml`），并同步写入 FlClash 生成的哈希 provider 路径（`profiles/providers/<id>/rules/<md5>`）。
   - 支持一键修补 `config.yaml` 与活动 profile（自动备份 `.routeguard.bak`），通过 `PUT /configs?force=true` 热重载并刷新规则集。
2. **Clash Verge Rev 控制接口模式（`vergeController`）**
   - 自动识别 Service 模式（Unix Socket `unix:///var/run/clash-verge-service/users/<uid>/verge-mihomo.sock`）、Sidecar Unix Socket 模式（配置中的 `external-controller-unix`，如 `/var/folders/.../T/verge-mihomo.sock`）与 Sidecar HTTP 模式（loopback `external-controller`），按「Service Socket → 存在的 `external-controller-unix` → HTTP loopback」顺序探测。
   - 采用 `type: inline` 内联规则集，经 `PUT /configs?force=false` 热重载，规避 Service 模式的 `SAFE_PATHS` 限制；向 Clash Verge Rev Service Mode 下发配置重载时必须使用 `{"payload": <inline YAML>}` 请求体（避免传递外部 `{"path": ...}` 触发 Service Mode `SAFE_PATHS` `[/Library/Application Support/clash-verge-service/users/<uid>/runtime]` HTTP 400 拒绝）；重载时对齐当前运行中的 `tun.enable`，避免误开关 TUN，并在重载后校验规则。
   - **持久化自愈**：由于 Verge 2.x 会忽略 `Merge.yaml` 中的 `prepend-rules`，置顶规则须由全局脚本写入。自动修补 `profiles/Merge.yaml`（内联 rule-providers 与 DNS 配置，YAML 采用 0 空格缩进防折叠）、`profiles/Script.js`（把用户原有 `main` 包装为 `__rgUserMain`，在每次重启、切换配置或开关 TUN 时重新置顶 `managed-apps-block` 与 `managed-apps`）以及 `dns_config.yaml`。
3. **独立 Mihomo 内核模式（`standaloneCore`）**：仅在枚举与配置层预留，**尚未实现**。

---

## 5. 总体架构与目录结构

### 5.1 运行时架构

```
                        ┌──────────────────────────────────────────────┐
                        │           RouteGuard.app (菜单栏 + 主面板)     │
                        │  AppCoordinator / SwiftUI / SQLite / 通知     │
                        ├──────────────┬──────────────┬────────────────┤
                        │ 规则生成器    │ 流量采集器    │ Watchdog 看门狗 │
                        │ & 客户端补丁  │ (1s 快照增量) │ & 出口/旁路巡检 │
                        └──────┬───────┴──────┬───────┴───────┬────────┘
                               │ REST / UDS   │               │ Unix Socket IPC
                               ▼              │               ▼ (/var/run/routeguard-daemon.sock)
            ┌─────────────────────────────────┴──┐    ┌────────────────────────────────────────┐
            │ FlClash / Clash Verge (Mihomo 内核) │    │ RouteGuardDaemon (内置 setuid helper)   │
            │  • Rule[0]: /32 WG 服务端直连(保留) │    │  • 绑定父进程 PID，随 App 启停          │
            │  • Rule[1]: managed-apps-block     │    │  • PF_ROUTE 监听内核路由变化 (<1ms 响应)│
            │             -> REJECT              │    │  • VPN 正常 -> IDLE（零路由/零 DNS 干扰）│
            │  • Rule[2]: managed-apps           │    │  • VPN 离线/异常 -> 拉起内置 mihomo TUN │
            │             -> <WG 出站> (无回退)   │    │    + 安装非冲突拆分路由 + 刷新 DNS 缓存 │
            │  • dns.respect-rules: true         │    │    + 围栏内应用(路径+进程名) -> REJECT    │
            │  • ipv6: false                     │    │    + Clash客户端 & 其他应用 -> DIRECT   │
            └────────────────────────────────────┘    └────────────────────────────────────────┘
```

> 图中 Rule[0]–[2] 为置顶顺序；开启「放行局域网」时，`LAN` / `PRIVATE` 规则可前置（见 6.2）。

### 5.2 代码目录结构

- `Sources/RouteGuard/`：macOS SwiftUI 应用层（`RouteGuardApp.swift`、`State/AppCoordinator.swift`、`MenuBarView`、`MainWindowView`、`AppsView`、`AppDetailView`、`StatsView`、`DiagnosticsView`、`SettingsView`、`OnboardingWizardView`）。
- `Sources/RouteGuardCore/`：核心业务库（零第三方依赖）：
  - `Models/`：核心模型与配置（`Models.swift`）。
  - `Clash/`：控制接口客户端（HTTP loopback 与 Unix Domain Socket）、配置自动发现、智能出站解析与规则校验（`ClashAPIClient.swift`、`ClashConfigDiscovery.swift`、`ClashModels.swift`、`ClashRuleValidator.swift`、`SmartOutboundResolver.swift`）。
  - `Rules/`：进程路径匹配、双规则集生成、FlClash / Clash Verge 补丁器、覆写片段生成（`AppPathMatcher.swift`、`RuleGenerator.swift`、`FlClashConfigPatcher.swift`、`ClashVergeConfigPatcher.swift`、`OverrideSnippetGenerator.swift`）。
  - `Guardian/`：断网守护模型、决策状态机、Mihomo 配置生成、Unix Socket IPC 客户端、一次性授权与子进程生命周期（`GuardianModels.swift`、`GuardianDecisionEngine.swift`、`GuardianConfigGenerator.swift`、`GuardianIPCClient.swift`、`GuardianInstaller.swift`）。
  - `Watchdog/`：保护状态评估器、看门狗服务、内核进程监控、围栏内进程控制器（`ProtectionEvaluator.swift`、`WatchdogService.swift`、`CoreProcessMonitor.swift`、`ProcessController.swift`）。
  - `Traffic/`：流量增量采集与出站合规校验（`TrafficCollector.swift`）。
  - `Verification/`：出口 IP 探针调用与物理网卡旁路巡检（`EgressProbeRunner.swift`、`BypassInspector.swift`）。
  - `Storage/`：SQLite3 WAL 持久化与 Keychain 存储（`DatabaseManager.swift`、`SecretStore.swift`）。
  - `Environment/`：运行路径检测，区分 `/Applications`、`dist/`、DMG `/Volumes`、App Translocation（`AppBundleEnvironment.swift`）。
- `Sources/RouteGuardDaemon/`：内置断网守护进程（`main.swift`、`GuardianDaemon.swift`、`KernelRouteMonitor.swift`、`RouteController.swift`、`UnixIPCServer.swift`）。
- `Sources/EgressProbe/`：独立出口 IP 探测辅助程序（路径自动纳入 `managed-apps` 规则集）。
- `Tests/RouteGuardTests/`：Swift Testing 单元测试（含模拟 Clash 控制器的辅助文件 `MockClashController.swift`；覆盖范围见第 12 节）。
- `scripts/`：测试（`test.sh`）、应用构建与由内而外签名（`build-app.sh`）、DMG 打包与公证（`build-dmg.sh`）、图标生成（`generate-icon.swift`）。
- `docs/`：`M0-verification.md`、`issues-and-log-analysis.md`、`packaging-dmg.md`。

---

## 6. 核心模块设计

### 6.1 应用管理与统一开关

- **添加应用**：通过系统选择器选取 `.app`，读取名称、Bundle ID、图标与标准化包路径；拒绝将系统关键路径或 Clash 客户端自身纳入围栏列表（`ProcessController.isProtectedSystemOrClashPath`）。添加后同步校验 Clash 规则生效、切断该应用既有 `DIRECT` 连接、刷新预期规则数与看门狗状态并同步守护。
- **单应用开关（「加入围栏」）**：
  - 开启（`enabled = true`）：纳入统一线路策略（专线开时走 WG；专线关或 VPN 离线时立即由守护断网），同步校验 FlClash `ruleCount`（不足时自动触发全量重载自愈），**强制切断该应用在 Clash 内的既有直连连接**，刷新健康度与 DNS 序号后同步守护。
  - 关闭（`enabled = false`）：从规则集与断网守护中移出（若已无任何启用应用，守护立即切入 `.paused`），先下调预期规则数再同步 Clash 规则、关闭存量连接、刷新看门狗健康度并强制刷新系统 DNS 缓存（清除残留 Fake-IP），立即恢复本地/默认网络；流量统计仍继续记录以便对照。
- **扩展路径（`extraPaths`）**：为调用包外 CLI / 守护进程的应用手动补充路径，变更后同步规则校验、切断相关连接并刷新健康度。
- **统一总控**：
  - 「围栏总开关」（`masterEnabled`）：关闭时**先**清除非安全出站标记并令守护立即切入 `.paused` + 刷新 DNS，再清理 Clash 规则集与受影响应用存量连接、重查健康度并二次刷新 DNS，确保立刻可本地联网；开启时全程受 `withTransitionBarrier` 切换屏障保护，校验 Clash 规则实际条数并**强制切断全部围栏内应用既有连接**，刷新健康度后才放行。
  - 「专属线路开关」（`lineEnabled`）：一键在「全部围栏内应用强制走指定线路」与「全部围栏内应用 `REJECT` 断网」之间切换，切换时校验规则生效并主动切断围栏内应用既有连接；重新开启线路恢复通行时，清理 `managed-apps-block` 后强制刷新系统 DNS，避免残留被拒套接字卡死。

### 6.2 双规则集生成、热更新与持久化自愈

- **规则格式**：
  - Clash 侧规则集使用 `PROCESS-PATH-REGEX,^<escaped_path>(/|$)`，匹配 `.app` 包内全部主进程与 Helper 子进程，并对 Go/RE2 正则元字符与 YAML 引号做严格转义。
  - 断网守护规则集（VPN 关闭 / 异常时生效）同时生成 `PROCESS-PATH-REGEX` 与 `PROCESS-NAME-REGEX`（如 `^Google Chrome( |$)`），补齐 macOS 上部分 UDP/QUIC socket 解析不到完整路径时的匹配缺口。
  - > **已知缺口 K1**：VPN 开启时生效的 Clash 侧规则集目前只有路径规则、没有进程名规则，详见第 14 节 K1。
- **置顶顺序**：
  1. 保留原有的 `/32` WireGuard 服务端直连规则（防止隧道自环）；若开启「放行局域网（`allowLAN`）」，允许 `LAN` / `PRIVATE` 规则前置。
  2. `RULE-SET,managed-apps-block,REJECT`
  3. `RULE-SET,managed-apps,<WireGuard 出站名>`
  4. 其余原有分流规则。
- **强制合规参数**：同步确保 `mode: rule`、`ipv6: false`、`find-process-mode: always`、`dns.respect-rules: true`、`dns.ipv6: false`；Clash Verge 的 `dns` 缺少 `proxy-server-nameserver` 时自动补齐，防止代理域名无法解析。
- **探针常驻**：`EgressProbe` 路径始终写入 `managed-apps` 规则集，以便随时探测线路真实出口 IP。
- **自愈机制**：看门狗持续校验置顶规则、规则条数、出站类型（禁止策略组）与配置完整性；FlClash 哈希路径被覆盖或 Clash Verge 重建配置导致规则丢失时，自动重新写入 / 触发修复。

### 6.3 流量统计与实时出站监控

- **数据源**：通过 Clash 控制接口每秒拉取一次 `/connections` 快照（支持 loopback HTTP 与 Unix Socket）。
- **归属与增量**：按进程路径归属到围栏内应用；按连接 ID 计算上下行字节增量，写入「应用 × 小时」桶（`traffic_buckets`）与「应用 × 天 × 主机」统计（`host_stats`）。
- **出站合规判定**：以 Mihomo 连接的 `chains.first`（实际终端出站）为准：
  - 强制模式：终端出站必须等于配置的 WireGuard 出站名，否则计为 `offRouteConn` 并触发偏离告警；同时区分经策略组跳转与直达出站。
  - 断网模式：出现非 `REJECT` 流量即计为偏离并告警。
- **告警范围**：仅对已加入围栏（`enabled = true`）的应用做出站合规判定与偏离告警；已移出围栏的应用只记录流量统计，不产生告警。
- **保留与压缩**：小时桶保留 90 天，超期按天聚合压缩至 `traffic_daily_buckets`；统计支持今日 / 近 7 天 / 近 30 天展示，可一键清空。

### 6.4 线路健康监控、看门狗与保护失效策略

看门狗（`WatchdogService` + `ProtectionEvaluator`）监控整条链路并驱动保护动作：

1. **多维内核与 TUN 真实性检测**
   - 不轻信 Clash `/configs` 返回的 `tun.enable: true`（FlClash 点击停止 VPN 时可能保留该字段为 `true`，但内核 `utun` 网卡已销毁）。
   - 通过 `getifaddrs()` 实时扫描系统活跃 `utun` 接口并排除守护自用地址（`198.20.0.1` / `fdfe:dcba:9877::1`）；同时校验 `coreReachable`（连续 2 次失败判定失联）、`tunEnabled`、`mode == "rule"` 与置顶规则有效性；内核进程由 `CoreProcessMonitor`（`ps -axo pid=,args=`）监测。
2. **出站安全校验与延迟探测**
   - 定期调用 Clash `/proxies/<outbound>/delay` 探测指定代理叶子出站连通性（`gstatic` + `cp.cloudflare.com` 双源、5000ms 超时）；配置热重载期间及结束后 6 秒内抑制探测，避免 Mihomo `PUT /configs` 暂停控制器返回 `HTTP 504` 造成误判。
   - 只有当目标出站**缺失，或被改为可回退策略组**（`Selector` / `Fallback` / `URLTest` / `LoadBalance` / `Relay` 等），**或被改为内建直连/放行/阻断伪出站**（`DIRECT` / `REJECT` / `REJECT-DROP` / `PASS` / `PASS-RULE` / `COMPATIBLE`）时，才触发 `lineDownBlocked`，将围栏内应用切入 `managed-apps-block → REJECT` 并关闭已有连接。
   - 若出站本身是合规的独立代理叶子节点（WireGuard、VLESS、VMess、Shadowsocks、Trojan、Hysteria2 等任意协议），测速超时只记录延迟警告、不断线——流量只会走该代理节点或超时，不存在回退本地直连的可能。
3. **智能识别客户端切换与节点跟随（v1.5 / K7）**
   - **客户端切换自动识别（粘性优先）**：仅当当前选定的 Clash 客户端内核已退出且控制口不可达、同时检测到另一受支持 Clash 客户端（FlClash ↔ Clash Verge Rev）内核正在运行且控制口可达时，才自动无缝切换 `accessMode`、控制口地址、密钥与规则路径，并结合 `outboundByClient` 恢复目标客户端上次合规代理叶子节点；若当前选定客户端仍在运行，则保持粘性，绝不误切。
   - **节点与订阅智能跟随（`SmartOutboundResolver`）**：开启 `autoFollowActiveNode`（默认开启）时，持续解析 Clash `/proxies`，按优先级定位主策略组（`PROXY` / `Proxy` / `节点选择` / `代理` / `选择节点` / `Select` / `Manual` → 首个可达代理叶子的非 `GLOBAL` Selector → `GLOBAL`），递归展开 `group.now`（最多 6 层、带环路保护）：
     - 解析到新的合规独立代理叶子节点 → 自动更新专属线路、记录至 `outboundByClient`、重补规则并切断围栏内应用旧连接；
     - 解析到 `DIRECT` / `REJECT` / `PASS` / `COMPATIBLE` 等内建伪出站 → 返回 `.unsafeActiveSelection`，**严禁跟随**，立即切入 fail-closed `REJECT` 与围栏守护阻断；
     - 扁平无策略组配置 → 依次尝试保持当前合规叶子、恢复 `outboundByClient` 记忆节点或唯一可用叶子，否则返回 `.unavailable` 并保持阻断。
   - **严格锁定模式（`autoFollowActiveNode == false`）**：锁定当前合规叶子节点，不随 Clash 策略组变更；仅当客户端切换导致当前节点缺失/为空且目标客户端存在合规的 `outboundByClient` 记忆节点时恢复该记忆节点，否则保持 `.unavailable`（fail-closed）。
4. **保护失效处理策略（`CoreDownAction`）**
   - **`blockNetwork`（默认，守护断网保护）**：由内置 `RouteGuardDaemon` 接管，切断围栏内应用的本地连接；应用不退出、界面不冻结、其他应用正常联网。
   - **`disconnectOnly`（备选，保护较弱）**：仅关闭 Clash 存量连接并告警，无法拦住关 VPN 后的新直连，仅供明确不需要断网守护的场景使用。
   - 原 `quit`（`SIGTERM` / `SIGKILL`）与 `freeze`（`SIGSTOP` / `SIGCONT`）与 R2 冲突，**已决定移除**（见 K5）；旧设置值迁移为 `blockNetwork`。

### 6.5 内置无 VPN 断网守护引擎（`RouteGuardDaemon`）

满足「关 VPN / 未启动 VPN 时围栏内应用也不走本地连接，且不冻结、不强退、不影响其他应用」（R2、R3）的核心机制。

- **非驻留架构**（对标 FlClash 模型）：
  - 不安装 `/Library/LaunchDaemons` 后台服务（授权时自动清理旧版残留 plist）。
  - 首次点击「启用内置断网保护」时，通过非 TCC 临时目录暂存并弹出一次管理员授权，将 `RouteGuardDaemon`（`root:admin 04750`，setuid）与 `mihomo`（`root:admin 0750`）安装至 `/Library/Application Support/RouteGuard/embedded/`；守护二进制随应用更新时需重新授权。
  - `RouteGuard.app` 启动时以子进程方式拉起 `RouteGuardDaemon --embedded --parent-pid <appPID>`，守护进程在创建控制资源前通过 `setuid(0)` 将 real UID 提升为 `root`（使后续 `route`、SystemConfiguration 等子进程与特权调用一致以 root 权限运行）；主应用在启动及重启守护后最多等待 2.0s（80ms 轮询）确认 `/var/run/routeguard-daemon.sock` 就绪再发起 IPC，并对单次瞬时 IPC 失败执行自动重连/重试，避免刚拉起守护即误报 `ENOENT` 或瞬时抖动闪烁红色横幅；App 退出时经 IPC `shutdown` 优雅关闭并清理全部路由与 TUN。
  - 实例与资源管理：`daemon.lock` 保证单实例，文件描述符使用 `O_CLOEXEC`；若发现残留 / 孤儿 `mihomo` 占用控制端口（HTTP 401），自动清理并洁净重启。
- **状态机（`GuardianDecisionEngine`）**：
  - `paused`：`masterEnabled == false` 或无已启用围栏内应用 → 关闭守护 TUN、卸载所有覆盖路由。
  - `yieldedToVPN`：VPN 内核可达 + 真实 TUN 活跃 + `Rule` 模式 + 全链路合规（`expectedRuleProvidersHealthy` 严格绑定置顶规则有效、出站安全合规且未触发 `lineDownBlocked`）+ **`transitionBlocking == false`** → 守护 `mihomo` 保持 `IDLE`（`tun.enable: false`），零路由、零 DNS 干预，流量完全交由 Clash 处理。
  - `blocking`：任一条件不满足（VPN 未启动 / 已关闭、内核退出、切到 Direct / Global、规则异常、`outboundSafety` 不合规、`lineDownBlocked`，或 **`GuardianConfig.transitionBlocking == true`** 切换期零泄漏屏障激活）→ 立即切换至 `ACTIVE`，拉起独立 `gvisor` TUN 并安装非冲突拆分覆盖路由，直至新客户端、真实 TUN、合规代理叶子出站与置顶规则全部验证通过后才解除屏障；切换完成时同步切断围栏内应用存量连接并按需刷新系统 DNS 缓存。
- **毫秒级响应与非冲突路由表（`GuardianRouteTable`）**：
  - `KernelRouteMonitor` 监听内核 `PF_ROUTE` socket，在 VPN TUN 消失瞬间触发 fast-path 对账，无需等待 1.5s 周期轮询。
  - Clash/Mihomo `auto-route` 默认安装 `1/8, 2/7, …, 128/1`（IPv4）与 `::/1, 8000::/1`（IPv6）。守护安装的覆盖路由前缀均**严格多 1 bit**（如 `128.0.0.0/2`、`192.0.0.0/2`、`1.0.0.0/9`…`96.0.0.0/3`，以及 `::/2`、`4000::/2`、`8000::/2`、`c000::/2`），既避免与 Clash 路由 `EEXIST` 冲突，又能凭最长前缀匹配在异常状态下优先接管流量。
  - 保留 `default → en0`、`127.0.0.0/8`、局域网直连网段、DHCP（`0.0.0.0/8`）与组播路由；仅当宿主机存在非 TUN 的 IPv6 默认路由时才下发 IPv6 拆分覆盖路由；**不安装也不残留 `0.0.0.0/1`**；切换至 `yieldedToVPN` / `paused` 时执行 `disengageAllRoutes()` 清空全部守护路由。
- **精准拦截与 DNS 防污染**：
  - 守护内置 `mihomo` 使用独立 TUN 地址（`198.20.0.1/30`、`fdfe:dcba:9877::1/126`）与随机 32 位密钥的本地控制口（`127.0.0.1:19099`），显式关闭 DNS 劫持（`dns.enable: false`、`tun.dns-mode: disabled`、`tun.dns-hijack: []`）；同时配置 `dns.fake-ip-range: "198.20.0.1/16"`，使 Mihomo 将守护 TUN 绑定在 `198.20.0.1/30`，避免与 Clash 的 `198.18.0.1` 冲突，也避免返回 `SERVFAIL` 污染其他应用的解析。
  - 守护规则顺序：
    1. 放行 FlClash / Clash Verge 及其 Service Helper（同时匹配 `PROCESS-PATH-REGEX` 与 `PROCESS-NAME`，含 `verge-mihomo`、`verge-mihomo-alpha`、`clash-verge`、`FlClashCore`、`FlClash`）→ `DIRECT`，确保用户随时能重新打开 VPN。
    2. 若开启 `allowLAN`，放行私网网段 → `DIRECT`。
    3. `RULE-SET,managed-apps,REJECT`（按路径正则与进程名正则匹配全部已启用围栏内应用）。
    4. `IP-CIDR,198.18.0.0/15,REJECT,no-resolve`（丢弃残留的 Clash Fake-IP，防止泄漏到物理网卡）。
    5. `MATCH,DIRECT`（放行其余围栏外应用，保障正常本地上网）。
  - **自动刷新系统 DNS 缓存**：进入 / 退出阻断模式、移出单个应用、或关闭围栏总开关时自动刷新，避免应用因缓存旧 Fake-IP（`198.18.x.x`）而无法立即恢复本地访问。
  - **抗重启与防误重载**：IPC 读超时放宽至 10 秒，且状态查询（`status`）采用非阻塞原子快照返回，避免路由切换或 `mihomo` 启停期间阻塞状态拉取导致超时；规则文件按需写入（内容未变不覆写），普通状态同步不触发整包重载，避免内置 `mihomo` 重启造成无规则窗口；若守护回报非空 `lastError` 且未处于 `.blocking`，界面与 `ProtectionEvaluator` 会直接透传真实异常原因。
- **Fail-Safe 兜底**：守护 TUN 启动失败或内置 `mihomo` 意外崩溃退出时，立即卸载全部覆盖路由并刷新 DNS，确保不会连带使围栏外应用断网。

### 6.6 线路与出口验证

- **出口探针（`EgressProbe`）**：独立二进制，路径自动写入 `managed-apps` 规则集；请求公网 IP 检测端点并与 `expectedEgressIP` 比对，不匹配时产生 `egress_mismatch` 告警。
- **旁路直连巡检（`BypassInspector`）**：每 20s 通过 `lsof` 扫描围栏内应用套接字，过滤回环、Fake-IP（`198.18.0.0/15`）及已知 Clash 本地 socket 后，发现直接绑定物理网卡的非预期外连时标记为疑似旁路泄漏（每应用 5 分钟告警冷却）。

---

## 7. 防绕过设计与技术边界

| 潜在泄漏 / 绕过场景 | 当前对策 |
| --- | --- |
| 关闭 VPN / 未启动 VPN / Clash 内核崩溃 | 内置 `RouteGuardDaemon` 监听 `PF_ROUTE`，毫秒级接管拆分路由，按路径 + 进程名对围栏内应用 `REJECT`；其他应用正常本地联网；应用不冻结、不强退 |
| 用户在 Clash 中误切为 `Direct` / `Global` 模式 | Watchdog 与 Guardian 同时检测 `mode != "rule"`，立即接管并阻断围栏内应用 |
| 关闭专属线路 | 立即切入 `RULE-SET,managed-apps-block,REJECT` 并关闭存量连接，不回退直连 |
| WireGuard 服务端故障（出站为叶子节点） | 流量只会走该隧道或超时，不存在回退本地的路径；仅记录延迟告警，不触发断线（见 6.4） |
| 出站被改为可回退策略组 | 校验目标出站必须为非策略组叶子节点，否则红色告警并切入 `managed-apps-block → REJECT` |
| 只开系统代理、应用忽略代理 | 强制要求并真实校验内核 `utun` 存在（`getifaddrs`），未启用即告警并触发保护 |
| 应用多进程、Electron / Chrome Helper | 按 `.app` 包路径前缀正则匹配；守护层额外叠加进程名前缀正则。**Clash 侧（VPN 开启时）暂无进程名规则，路径解析失败的连接存在漏匹配，见 K1** |
| 应用调用包外 CLI / 辅助程序 | 支持为单应用配置 `extraPaths` |
| 应用自带 DoH / DoT / QUIC | 均经 TUN 捕获（含 UDP/443），按进程规则强制走 WG 或 `REJECT` |
| IPv6 直连泄漏 | 自动设置 Clash `ipv6: false`、`dns.ipv6: false`；守护层在宿主机存在非 TUN IPv6 默认路由时下发 IPv6 拆分覆盖路由予以阻断 |
| DNS 先走本地解析 | 自动启用 `dns.respect-rules: true`；释放应用 / 切换模式时清空系统 DNS 缓存，防止 Fake-IP 残留 |
| 订阅刷新 / Verge 重启覆盖置顶规则 | FlClash 双写哈希路径 + 看门狗自愈；Clash Verge 注入 `Merge.yaml` + `Script.js` 持久化自愈；当目标节点在目标订阅的 `proxies` / `proxy-groups` 中不存在（含空数组、`null` 或纯 `proxy-providers` 场景）时，`Script.js` 与 `clash-verge.yaml` 自动 fail-closed 回退为 `REJECT`，并清理 `Merge.yaml` 残留冲突规则，避免 `clash-verge-check.yaml` 报 `proxy not found` |
| FlClash ↔ Clash Verge 客户端切换 / 节点与订阅切换窗口直连泄漏 | 切换开始及 `outboundSafety` 不合规 / `lineDownBlocked` / 非 `Rule` 模式期间显式置位 `GuardianConfig.transitionBlocking = true`，强制 `RouteGuardDaemon` 提前并持续保持 `.blocking` 直至新客户端、TUN、合规叶子出站与置顶规则全链路验证通过；切换完成后切断围栏内应用存量连接并按需刷新系统 DNS 缓存（见 K7） |
| 用户在 Clash 策略组中将活跃节点切为 `DIRECT` / `REJECT` | `SmartOutboundResolver` 判定为 `.unsafeActiveSelection`，严格遵守 F1/F4 绝不跟随，立即切入 `REJECT` + 围栏守护 `.blocking` |
| 刻意绑定物理网卡绕过 TUN | 旁路巡检定期检测并告警（事后发现，非实时阻断） |

> **技术边界声明**：围栏内应用的识别在用户态依赖进程路径与进程名，macOS 上并非数学意义上 100% 可靠（如部分短生命周期 UDP/QUIC socket，或应用显式绑定物理接口绕过 TUN）。当前方案在不依赖 Apple Developer 证书与系统扩展的前提下，把防泄漏做到较高的实用水平；若需要内核级的绝对隔离，应升级至第 16 节的 NetworkExtension 方案（M4）。

---

## 8. 数据模型与存储

所有数据仅存于本机 `~/Library/Application Support/RouteGuard/routeguard.sqlite`（SQLite3，`WAL` 模式）。

- **`managed_apps`**：`id`, `name`, `bundle_id`, `bundle_path`（UNIQUE）, `extra_paths`（JSON）, `enabled`, `block_network`（兼容字段）, `created_at`
- **`settings`**：KV 表，核心配置序列化存于键 `app_settings`：
  - `accessMode`（`flclash_controller` | `verge_controller` | `standalone_core`；后者尚未实现）
  - `clashAPIURL`（HTTP loopback 或 `unix://` 路径）、`clashSecret`（默认由客户端配置文件实时读取、不落盘；仅用户手动填写时存入 Keychain；任何情况下不写入 SQLite）
  - `ruleProviderName`（`managed-apps`）、`ruleProviderPath`
  - `blockRuleProviderName`（`managed-apps-block`）、`blockRuleProviderPath`
  - `wgOutboundName`、`expectedEgressIP`
  - `onCoreDown`（`block_network`〔默认〕| `disconnect_only`；旧版本保存的 `quit` / `freeze` 升级时迁移为 `block_network`）
  - `allowLAN`、`masterEnabled`、`blockAllManaged`（`lineEnabled = !blockAllManaged`）、`launchAtLogin`、`onboardingCompleted`
  - `autoFollowActiveNode`（`Bool`，默认 `true`：是否智能跟随 Clash 当前活跃的独立代理叶子节点；`AppSettings` 采用全字段 `decodeIfPresent` 向后兼容解码旧版 SQLite JSON 行）
  - `outboundByClient`（`[String: String]`，默认 `{}`：按 `AccessMode.rawValue` 记忆各 Clash 客户端上次合规代理叶子出站名）
- **`traffic_buckets`**（小时）/ **`traffic_daily_buckets`**（天）：`app_id`, `hour_ts` / `day`, `up_bytes`, `down_bytes`, `conn_count`, `via_wg_up`, `via_wg_down`, `off_route_conn`
- **`host_stats`**：`app_id`, `day`, `host`, `up_bytes`, `down_bytes`
- **`alerts`**：`id`, `ts`, `app_id`, `type`（`off_route` | `core_down` | `rule_missing` | `tun_off` | `egress_mismatch` | `bypass_suspected` | `outbound_fallback` | `ipv6_enabled` | `dns_leak_risk`）, `detail`
- **守护运行时文件**（目录 `/var/run/routeguard-guardian`，`root:0700`）：`guard-config.json`（`0600`）、`guard-managed-apps.yaml`、`guard-mihomo-active.yaml`、`guard-mihomo-idle.yaml`。

---

## 9. 关键用户流程

1. **首次配置（向导 / 设置）**
   - 自动探测本机正在运行的 FlClash 或 Clash Verge Rev，读取控制接口（HTTP loopback / Service Socket / `external-controller-unix`）与最新密钥。
   - 从 Clash 实时读取代理出站列表，选择指定的**独立代理叶子出站**（支持 WireGuard、VLESS、VMess、Shadowsocks、Trojan、Hysteria2 等任意代理协议），填写预期出口 IP。
   - 执行「一键修补 / 配置」，写入双规则集声明与置顶规则，并运行出口探针验证。
   - 如需「关 VPN / 未开 VPN 时也不走本地连接」，点击「启用内置断网保护」，完成一次性管理员授权。
2. **添加应用并加入围栏**
   - 选择 `.app` 加入列表并开启「加入围栏」。
   - 规则生成器写入规则并同步至 Clash 与内置守护，立即断开该应用存量连接；新连接全部走指定线路，状态变为「专线通行」。
3. **手动关闭 / 重开专属线路**
   - 关闭菜单栏或主窗口的「专属线路」开关 → 全部围栏内应用立即切换至 `managed-apps-block → REJECT` 并断开存量连接，主界面显示紫色断网横幅；应用界面可正常操作，但完全断网。
   - 重新打开开关 → 规则切回 `managed-apps → <WG>`，应用恢复经 WireGuard 联网。
4. **关闭 VPN / 未开 VPN / VPN 异常**
   - `RouteGuardDaemon` 经 `PF_ROUTE` 立即切入 `blocking`，拉起守护 TUN 并安装拆分覆盖路由；围栏内应用持续断网（不冻结、不强退），围栏外应用继续正常走本地网络。
   - 用户重新开启 VPN，且 TUN、Rule 模式与置顶规则全部恢复健康后，守护自动切回 `yieldedToVPN` 并卸载覆盖路由，围栏内应用恢复走指定 WireGuard 线路。
5. **移出围栏或暂停围栏总开关**
   - 关闭单应用开关或「围栏总开关」→ 同步更新 Clash 与守护配置、断开围栏内应用连接并刷新系统 DNS 缓存，应用立即恢复默认联网。
6. **退出与重开 `RouteGuard.app`**
   - 关闭主窗口：应用留在菜单栏，守护继续防护。
   - `Cmd+Q`：守护经 IPC `shutdown` 退出并卸载全部覆盖路由，此后无断网兜底（见第 15 节）。
   - 重开：自动重探测控制口、恢复看门狗与监控，并重新同步守护布防（见 1.3「关闭重开」一行）。
7. **智能切换 Clash 客户端与代理节点 / 订阅（v1.5）**
   - **客户端互切（FlClash ↔ Clash Verge Rev）**：用户退出当前 Clash 客户端并启动另一客户端时，切换窗口由 `GuardianConfig.transitionBlocking = true` 护航保持 `.blocking`；RouteFence 自动识别新存活客户端并切换控制口与密钥，结合 `outboundByClient` / `SmartOutboundResolver` 选定合规叶子出站，重新写入规则并校验通过后解除屏障、切断旧连接并按需刷新 DNS 缓存。当前选定客户端仍在运行时保持粘性不乱切。
   - **节点与订阅切换**：开启「智能跟随 Clash 当前节点」时，用户在 Clash 中切换代理节点或切换订阅后，切换屏障先行锁住围栏内应用，随后 `SmartOutboundResolver` 识别新活跃合规叶子出站、同步更新规则并断开旧连接，恢复专线通行；若用户切到 `DIRECT` / `REJECT` / 不可用节点，则保持围栏封闭阻断不放行直连。关闭该开关时则保持严格锁定模式。

---

## 10. 界面设计

- **菜单栏弹窗（`MenuBarView`）**
  - 顶部状态灯（绿：运行正常；紫：线路已关 / 围栏封闭中；黄：部分异常；红：保护失效）与概要说明。
  - 「围栏总开关」与「专属线路（`<出站名>`）」两个核心开关。
  - 围栏内应用快捷列表：图标、单应用「加入围栏」开关、状态徽章（`专线通行` / `围栏封闭` / `已移出围栏` / `线路异常`）、今日流量与活跃连接数。
- **主窗口（`MainWindowView`，200px 固定侧边栏 + 顶部状态横幅）**
  - 状态横幅：DMG / Translocation 移入应用程序提示、守护二进制更新提示、围栏暂停（橙色）、专属线路已关 / 故障自动断网（紫色）、保护失效（红色：保护已失效且断网守护未生效，如未授权、守护不可用或 IPC 失联；守护已接管并阻断时显示紫色）。
  - 「应用」页（`AppsView` / `AppDetailView`）：单应用「加入围栏」开关、当前出站、实时连接列表、流量趋势图、目标主机 Top 10、额外路径配置。
  - 「统计」页（`StatsView`）：全应用流量汇总与趋势，切换今日 / 近 7 天 / 近 30 天，支持一键清空统计。
  - 「验证与告警」页（`DiagnosticsView`）：健康巡检项、一键修复规则、出口 IP 探针、旁路直连巡检、历史告警列表。
  - 「设置」页（`SettingsView`）：客户端接入模式与自动读取（切换客户端时同步更新控制口与密钥，并支持粘性自动识别客户端切换）、**「智能跟随 Clash 当前节点」（`autoFollowActiveNode`，默认开启；关闭时进入严格锁定模式，开启时仅跟随合规独立代理叶子节点且绝不跟随 `DIRECT` / `REJECT`）**、专属代理叶子出站选择（支持任意非策略组代理协议，自动标红并禁止策略组与 `DIRECT` / `REJECT` 等内建伪出站，刷新失败显式提示原因）、预期出口 IP、保护失效策略（「守护断网保护」/「仅断开连接」，默认前者）、内置断网保护的授权 / 更新 / 撤销、局域网放行、开机自启、覆写片段复制。

---

## 11. 安全与隐私

- **纯本地运行**：流量统计、主机记录与告警仅存本机，不上传任何数据。
- **接口与 IPC 边界校验**：
  - Clash 控制接口仅允许 loopback（`127.0.0.1` / `localhost` / `::1`）或合法的本地 Unix Socket。
  - 守护进程 Unix Socket 校验客户端进程 `UID` / `GID`；IPC 收到的全部配置经 `GuardianConfig.sanitized()` 清洗（禁止换行 / 空字节 / 非绝对路径 / 系统与 Clash 受保护路径）。
  - 运行目录 `/var/run/routeguard-guardian` 启动时用 `lstat` 防符号链接劫持，设为 `root:0700`；配置文件与密钥为 `0600`。
- **最小授权体验**：
  - 基础分流与统计无需管理员弹窗；系统通知按需延迟授权；FlClash / Clash Verge 密钥直接从客户端配置读取，不额外触发 Keychain 弹窗。
  - 授权脚本在非 TCC 临时目录暂存校验后再执行；使用 `setuid` 子进程而非 LaunchDaemon 驻留；支持从 `/Applications`、`dist/` 等路径直接启用，并可随时「撤销授权」，彻底清除特权文件与日志。仅「开机自动启动」要求先把 `/Volumes/...` 或 App Translocation 中的应用移入「应用程序」。
- **日志脱敏与备份洁净**：不记录请求内容与 URL 路径，不输出或记录 API Secret；对自动修补的 Clash 配置仅保留首次修补时的单一 `.routeguard.bak`，且不重复覆盖。

---

## 12. 构建、测试与分发

### 12.1 命令

```bash
# 运行全部单元测试（Swift Testing，共 56 项测试、9 个套件）
./scripts/test.sh

# 编译、组装并由内而外签名 dist/RouteGuard.app（含 RouteGuardDaemon、mihomo、EgressProbe）
./scripts/build-app.sh

# 打包压缩 DMG 与 SHA-256 校验文件（支持 Developer ID 签名与公证）
./scripts/build-dmg.sh --skip-build
```

### 12.2 单元测试覆盖（`Tests/RouteGuardTests/`）

- `RuleGeneratorTests`：双规则集生成、正则转义、`masterEnabled` / `blockAllManaged` 语义、原子写入。
- `AppPathMatcherTests`：`.app` 包路径及子进程路径匹配边界。
- `ClashValidationTests`：loopback / Unix Socket 校验、置顶规则位置校验、策略组拦截、旁路巡检 `lsof` 解析与 Fake-IP / Clash socket 过滤。
- `SmartOutboundResolverTests`：旧版 `AppSettings` JSON 向后兼容解码、嵌套策略组递归解析与自动跟随、严禁跟随 `DIRECT`/`REJECT`/`PASS`/`COMPATIBLE`（F1/F4）、环路与深度保护、客户端记忆恢复、单节点降级、严格锁定模式以及 Verge `Script.js` / `Merge.yaml` 缺失节点 fail-closed 加固。
- `ClashVergePersistenceTests`：`Merge.yaml`、`Script.js`、`dns_config.yaml` 与 `clash-verge.yaml` 的幂等修补与 TUN 状态对齐。
- `GuardianTests`：守护决策状态机（`paused` / `yieldedToVPN` / `blocking`）、路径 + 进程名双规则生成、配置消毒与 DNS 刷新决策。
- `ProtectionEvaluatorTests`、`WatchdogLineHealthTests`：保护失效判定、连续失败阈值、线路故障自动断网与恢复。
- `TrafficCollectorTests`、`DatabaseManagerTests`：流量增量累计、出站偏离统计、SQLite 读写与 90 天压缩。

### 12.3 端到端真机回归重点

1. **专属线路开关**：开启时围栏内应用出口 IP 为 WireGuard 服务器 IP；关闭时围栏内应用立即断网但窗口流畅可操作，无本地流量。
2. **关闭 VPN / 未开 VPN**：退出或停止 Clash VPN 后，围栏内应用保持打开但彻底断网（物理网卡上无围栏内应用直连包），围栏外应用（如 Safari / 终端）正常访问本地网络。
3. **VPN 恢复与移出围栏**：重新开启 VPN 后围栏内应用自动恢复走 WireGuard；关闭单应用开关或总开关后，围栏内应用在 DNS 缓存刷新后立即恢复联网（无 Fake-IP 残留卡死）。
4. **重启与订阅刷新**：重启 Clash Verge / FlClash 或刷新订阅后，置顶规则自动保持或自愈。
5. **App 退出清理**：退出 `RouteGuard.app` 后，`RouteGuardDaemon` 与内置 `mihomo` 干净退出，所有覆盖路由卸载，本机网络完全正常。
6. **（M3.6）稳定性**：合盖 30 分钟后唤醒、连续开关 VPN 各 10 次，菜单栏图标不消失，无新增崩溃报告（K2）。
7. **（M3.6）Dock / ⌘Tab**：可见；关闭主窗口后后台防护不中断；`Cmd+Q` 后无残留（K3）。
8. **（M3.7）进程名漏匹配**：构造「路径无法解析、仅能解析进程名」的围栏内应用连接，VPN 开启时不得落入 `DIRECT`（K1）。
9. **（M3.6 / M3.9）出站类型校验**：选择 WireGuard、VLESS、Trojan、Hysteria2 等任意独立代理叶子节点均允许保存与修补；把指定出站改为 `DIRECT`、`REJECT`、`PASS`、`COMPATIBLE` 或策略组时，设置页标红拦截，运行期围栏内应用切入 `REJECT` 并告警；代码中不再存在对围栏内应用的 `SIGSTOP` / `SIGKILL`（针对围栏内应用）调用（K5）。
10. **（M3.9）Clash 代理读取**：FlClash 运行时、Clash Verge Rev（Service Mode / Sidecar `external-controller-unix` / HTTP）运行时、或双客户端同时安装但仅启动其一时，打开设置页/向导或切换客户端模式均可自动读取全部代理节点（含 Provider 节点）；密钥刷新或 401 时可自动重读并恢复，离线时手动点击「刷新出站」清晰显示失败原因（K6）。
11. **（M3.10）智能识别客户端 / 节点切换与切换期零本地泄漏**：
    - 退出 FlClash 启动 Clash Verge Rev（或反向切换）时，RouteFence 自动切换接入模式、控制口、密钥并恢复对应客户端合规代理节点；当前选定客户端仍在运行时不发生误切；
    - 开启「智能跟随 Clash 当前节点」时，在 Clash 中切换代理节点或订阅，RouteFence 自动同步新独立代理叶子节点、重补规则并切断旧连接；在 Clash 中将策略组切为 `DIRECT` 或 `REJECT` 时，RouteFence 绝不跟随，立即进入 fail-closed `REJECT` 与守护阻断；关闭该开关时保持严格锁定；
    - 整个切换窗口内（含 TUN 短暂重建与规则重载），`RouteGuardDaemon` 通过 `transitionBlocking` 保持 `.blocking`，旁路巡检零 `bypass_suspected` 物理网卡直连泄漏，且 Clash Verge `logs/latest.log` 不再出现 `proxy [...] not found` 校验失败（K7）。

---

## 13. 里程碑状态

| 阶段 | 内容 | 状态 |
| --- | --- | --- |
| **M0** | FlClash / Mihomo 规则热更新、TUN 与 DNS 不泄漏验证 | 已完成（见 `docs/M0-verification.md`） |
| **M1** | 菜单栏 App、应用管理、双规则集生成与热更新、配置向导 | 已完成 |
| **M2** | SQLite 流量统计采集、趋势图、Top 10 主机、应用详情 | 已完成 |
| **M3** | 看门狗、线路健康自动断网、出口探针、旁路巡检、Clash Verge 深度持久化 | 已完成 |
| **M3.5** | 内置无 VPN 断网守护（`RouteGuardDaemon` + `gvisor` TUN 拆分路由），取代冻结方案；DMG 打包 | 已完成（v0.1.0） |
| **M3.6** | 稳定性与可见性：修复后台巡检崩溃致菜单栏图标消失（R9 / K2）；Dock 与 ⌘Tab 可见（R10 / K3）；清理遗留 `quit` / `freeze` 策略并加强出站类型校验（K5） | 已实现（真机 24h 观察待补） |
| **M3.7** | Clash 侧规则集补齐进程名规则（K1） | 已实现 |
| **M3.8** | 围栏化改造：App 显示名、菜单栏 / 窗口标题、设置项与向导文案、状态徽章（`专线通行` / `围栏封闭` / `已移出围栏`）改用围栏术语；工程标识符（bundle id、二进制名、磁盘路径、数据库名）保持不变 | 已实现 |
| **M3.9** | 多协议代理叶子节点支持（放开非 WireGuard 协议限制，仍禁止策略组与内建伪出站，见 K5 更新）与 Clash 代理读取可靠性修复（`external-controller-unix`、模式切换同步地址、密钥热刷新与自动重探测、显式报错、Provider 节点合并，见 K6） | 已实现 |
| **M3.10** | 智能识别 Clash 客户端（FlClash ↔ Clash Verge Rev）与节点/订阅切换（`SmartOutboundResolver`、`autoFollowActiveNode`、`outboundByClient`）、切换期零本地泄漏屏障（`GuardianConfig.transitionBlocking`）与 Clash Verge `Script.js` / `Merge.yaml` 校验加固（K7） | 进行中（v1.5 新增） |
| **M4** | 评估 Apple NetworkExtension，实现系统层按应用身份的阻断 | 待评估 |

---

## 14. 已知问题与待办

### K1　Clash 侧规则集缺少进程名匹配（R1 的缺口）

- **现象与成因**：VPN 开启期间，围栏内应用中「解析不到完整路径、但能解析出进程名」的连接不会命中 `managed-apps`（该规则集目前仅含 `PROCESS-PATH-REGEX`），会落入订阅原有分流规则，可能被判定为 `DIRECT` 而真实直连。实测日志已确认这类连接存在。守护层虽已有进程名规则，但仅在 VPN 关闭 / 异常时生效，无法覆盖此场景。
- **修复方向**：在 `RuleGenerator` 中为每个围栏内应用同时生成 `PROCESS-NAME-REGEX`（与守护层 `GuardianConfigGenerator.processNamePrefix` 保持一致），并纳入 `managed-apps` 与 `managed-apps-block`。
- **风险与前置**：进程名规则比路径规则更宽（同名进程一律命中），改动前需评估误拦。
- **验收**：见 12.3 第 8 项；`RuleGeneratorTests` 补充对应用例。

### K2　后台旁路巡检导致主进程崩溃，菜单栏图标消失（R9）

- **事实**：`~/Library/Logs/DiagnosticReports/RouteGuard-2026-12-03-200527.ips` 与 `RouteGuard-2026-12-05-000829.ips` 两份报告堆栈一致。后台旁路巡检每 20s 执行一次，在 `BypassInspector.activeTUNLocalIPs` 迭代集合时读到非法字符串（元素两个 word 为 `(0x7978571220, 0x20)`，不是合法的 `String` 编码）；`swift_bridgeObjectRetain_n` 对 `0x20` 执行 retain，读取 `0x28` 触发 `SIGSEGV`（`ESR.EC=0x24`，数据读中止）。
- **与合盖的关系**：两次崩溃前进程分别已存活 62 分钟、153 分钟，与合盖无因果关系，仅时间上相邻。因此 R9 以「后台任务不得崩溃」为准，不以「合盖」为前提。
- **影响**：崩溃后菜单栏图标消失，`RouteGuardDaemon` 随主进程退出。实测此时 Clash TUN 仍在——VPN 正常期间 Clash 侧规则仍然有效，但看门狗与守护已失效；此后若 VPN 关闭或规则被覆盖，围栏内应用将不再被阻断，需手动重开 `RouteGuard.app`。
- **根因状态：未确认。** 已用真实模块在 debug/ASan 与 release/ASan 下做并发压测（含高频替换 `health`），均未复现，说明触发条件与真实调用链细节相关。崩溃报告记录的迭代集合为 `configuredCIDRs`，而早期设计稿写作 `tunAddresses`，须对照符号化堆栈核实。
- **候选修复（假设，未验证）**：调用 `activeTUNLocalIPs` 前显式快照 `health.tunAddresses`。需注意崩溃现场是非法 `String` 内存而非普通逻辑错误，快照拷贝未必能消除成因。
- **建议排查**：以 release + ASan（可加 TSan）长时间运行复现，运行时长应覆盖 62 / 153 分钟量级；审计该调用链上的 `unsafe` / `@unchecked Sendable` / C 互操作（如 `getifaddrs` 缓冲）；重写并发回归测试（见 K4）。
- **自动重启缓解（暂不采纳）**：以用户级 LaunchAgent 在崩溃后自动重启应用，会引入常驻组件，与 R4 的取向有取舍。先修复根因；若修复后仍出现崩溃，再重新评估。
- **验收**：见 1.3「菜单栏图标常驻」一行；建议补充不少于 24 小时的连续运行稳定性观察。

### K3　不显示在 Dock / ⌘Tab（R10）

- **成因**：`scripts/build-app.sh` 生成的 `Info.plist` 含 `LSUIElement=true`，应用仅驻留菜单栏（无 Dock 图标、不进入 ⌘Tab 与「强制退出」窗口）。这是 v0.1.0 的有意设计，与 R10 不符。
- **修复**：移除该键（或置 `false`）。预计无需其他代码改动，以回归结果为准。
- **回归要点**：关闭主窗口后仍后台运行；点击 Dock 图标可重新打开主窗口；开机自启路径；`Cmd+Q` 的退出清理。

### K4　旁路巡检并发测试缺失

曾有未完成的 `BypassInspectorScanTests`（`@MainActor` 隔离导致编译不通过，且断言恒真），已移出测试目录，暂存于 `dist/wip/`（不入库），测试套件恢复为 56 项全部通过。需重写为隔离正确的版本，覆盖「`health` 被看门狗替换期间 `BypassInspector.scan` 读取 `tunAddresses`」场景，与 K2 联动。

### K5　遗留策略清理与多协议叶子出站校验（R1、R2）

- **移除 `quit` 与 `freeze`**：删除 `CoreDownAction` 对应分支、`ProcessController` 中 `SIGTERM` / `SIGKILL` / `SIGSTOP` / `SIGCONT` 相关逻辑、「临时放行」入口、`已冻结` 徽章及设置页相关文案；保留 `isProtectedSystemOrClashPath`。数据库中已保存的 `onCoreDown = quit / freeze` 迁移为 `block_network`；同步调整涉及这些策略的测试用例。
- **出站类型校验（v1.4 放宽协议范围）**：允许选择 Clash 中**任意具体的独立代理叶子节点**（包括 `WireGuard`、`VLESS`、`VMess`、`Shadowsocks`、`Trojan`、`Hysteria` / `Hysteria2`、`TUIC`、`AnyTLS`、`SOCKS5`、`HTTP`、`SSH`、`Snell` 等非策略组真实代理节点），不再限定只能选 `WireGuard`。同时严格保持防回退红线：**禁止**所有策略组（`Selector` / `Fallback` / `URLTest` / `LoadBalance` / `Relay` 及含非空 `all` 的组节点）以及所有内建伪出站（`DIRECT` / `REJECT` / `REJECT-DROP` / `PASS` / `PASS-RULE` / `COMPATIBLE`）——设置页与向导标红禁止选择，看门狗运行期持续校验，不合规时切入 `managed-apps-block → REJECT` 并告警。
- **验收**：见 12.3 第 9 项。

### K6　无法从 Clash 稳定读取代理出站（R5，v1.4 新增）

- **现象与成因**：
  1. `ClashConfigDiscovery.discoverClashVerge()` 未读取 `clash-verge.yaml` / `config.yaml` 中的 `external-controller-unix`（Sidecar Unix Socket 路径），当 `external-controller` 为空字符串时回退到不可达的 `http://127.0.0.1:9097`。
  2. 设置页切换 FlClash / Clash Verge Rev 模式时，未同步更新 `clashAPIURL` 为目标客户端控制口，导致跨客户端 `401 Unauthorized` 或连接失败。
  3. 手动点击「刷新出站」时，若 `clashClient` 持有客户端重启前的旧随机 `secret` 或地址，未自动重读最新配置与探测存活客户端；且 `refreshProxies` 对 `networkError` / `timeout` 做了静默吞错，导致界面空白且无错误提示。
  4. `URLSession` 本机请求需显式禁用 HTTP/HTTPS/SOCKS 代理字典，防止系统代理拦截回环控制口；同时应兼容合并 `/providers/proxies` 中的节点（如部分内核配置仅在 provider 中列出）。
- **修复方向**：
  - `ClashConfigDiscovery` 补齐 `external-controller-unix` 识别；启动与自动发现优先选择**当前进程正在运行且控制口可达**的客户端。
  - 切换客户端接入模式时自动同步目标客户端的控制口地址与密钥。
  - `AppCoordinator.refreshProxies` 每次刷新前同步最新配置密钥；遇 `401` 或连接失败时自动重新探测存活客户端并重试一次；用户主动刷新（`silent == false`）始终显式展示错误原因（含当前尝试的控制口地址）；必要时合并 `/providers/proxies` 节点。
  - `ClashAPIClient` 显式关闭 `HTTPEnable` / `HTTPSEnable` / `SOCKSEnable` 系统代理配置。
- **验收**：见 12.3 第 10 项，并在 `ClashValidationTests` 中补充 `external-controller-unix`、多协议叶子出站与 `/providers/proxies` 解析用例。

### K7　切换 Clash 客户端或节点时无法智能识别，且切换窗口出现本地直连泄漏（R1、R5、R6，v1.5 新增）

- **现场日志证据（2026-12-06 21:51–22:00 FlClash ↔ Clash Verge Rev 实测）**：
  1. `alerts` #278 与 #280 记录围栏内应用在切换窗口发生物理网卡直连泄漏：`Google Chrome PID 3831 疑似绕过 TUN 直连: TCP 192.168.137.10 -> 142.250.157.188:5228 / 74.125.203.188:5228`。
  2. `alerts` #276–#281 连续记录切换期 `tun_off`，随后 `alerts` #282–#283 记录 `outbound_fallback: 找不到出站节点：AWS-Stockholm-Reality` 与 `rule_missing`。
  3. Clash Verge `logs/latest.log` 于 `21:58:35` 与 `21:58:40` 仍报校验失败：`rules[1] [RULE-SET,managed-apps,US-Oregon-WG] error: proxy [US-Oregon-WG] not found`。
- **根因**：
  1. 切换 Clash 客户端（FlClash ↔ Clash Verge）或切换节点/订阅后，缺少自动探测客户端切换与解析主策略组当前活跃叶子节点的机制，导致旧客户端/旧节点残留，频繁触发 `outbound_fallback` 与 `rule_missing`。
  2. 客户端切换、节点/订阅切换、规则重载以及出站不合规窗口内，守护未显式进入并维持切换阻断屏障（`expectedRuleProvidersHealthy` 未严格绑定全链路合规且无 `transitionBlocking` 标志），导致 TUN 短暂重建或规则失效期间围栏内应用直接通过宿主机物理网卡发起外连。
  3. Clash Verge 2.5.8 切换订阅校验 `clash-verge-check.yaml` 时，当配置含 `proxies: null` / `proxies: []`、纯 `proxy-providers` 或 `Merge.yaml` 残留旧规则时，`Script.js` / `Merge.yaml` 仍可能输出当前订阅不存在的节点名，触发 Mihomo `proxy not found`。
- **修复方向**：
  - **智能识别客户端切换**：当前选定客户端内核已退出且控制口不可达、且检测到另一受支持 Clash 客户端运行并可达时，自动无缝切换 `accessMode` / 控制口 / 密钥 / 规则路径并按 `outboundByClient` 记忆各客户端上次合规代理叶子节点；当前客户端仍在运行时保持粘性不乱切。
  - **智能跟随节点与订阅（`SmartOutboundResolver` + `autoFollowActiveNode`）**：默认开启自动跟随，递归解析 Clash 主策略组当前选中的合规独立代理叶子节点并自动重补规则、断开旧连接；遇到 `DIRECT` / `REJECT` / `PASS` / `COMPATIBLE` 时严禁跟随，立即切入 fail-closed `REJECT` + 围栏守护阻断；关闭该开关时进入严格锁定模式。
  - **切换期零本地泄漏屏障（Transition Barrier）**：在客户端切换、节点/订阅切换、规则修补重载以及 `outboundSafety` 不合规 / `lineDownBlocked` / `isRuleMode == false` 期间显式置位 `GuardianConfig.transitionBlocking = true`（并将 `expectedRuleProvidersHealthy` 严格绑定全链路合规），强制 `RouteGuardDaemon` 提前进入并持续保持 `.blocking` 直至新客户端、TUN、合规叶子出站与置顶规则全部验证通过，切换完成时切断围栏内应用存量连接并按需刷新 DNS 缓存。
  - **Clash Verge 补丁加固**：加固 `ClashVergeConfigPatcher` 的 `Script.js`、`Merge.yaml` 与 `clash-verge.yaml`，全面处理 `proxies: null` / `proxies: []` / `proxy-providers` 与 `Merge.yaml` 残留规则，确保任何不存在于 `proxies` / `proxy-groups` 的目标出站一律 fail-closed 回退为 `REJECT`；热重载统一通过 `PUT /configs?force=false` 发送 `{"payload": ...}` 内联 YAML，彻底解决 Service Mode `SAFE_PATHS`（`[/Library/Application Support/clash-verge-service/users/<uid>/runtime]`）HTTP 400 报错。
  - **守护特权与 IPC 抗抖动加固**：`RouteGuardDaemon` 启动时执行 `setuid(0)` 提升 real UID 并对 IPC 状态查询返回非阻塞快照；`AppCoordinator` 在启动/重拉起守护后等待 `/var/run/routeguard-daemon.sock` 就绪（最长 2.0s，80ms 间隔），并在单次 IPC 失败时执行单次重连重试且以 `consecutiveGuardianIPCFailures` 防抖，同时精确透传守护 `lastError`。
- **验收**：见 12.3 第 11 项，并在 `SmartOutboundResolverTests` 中补充向后兼容解码、嵌套策略组跟随、F1/F4 `DIRECT`/`REJECT` 拦截、环路保护、严格锁定模式与 Verge `Script.js`/`Merge.yaml` 加固测试。

---

## 15. 风险与使用限制

- **用户态识别上限**：见第 7 节边界声明；需要绝对内核隔离时规划 M4。
- **无保护的时间窗口**：以下情况下断网兜底不在位——
  - 开机 / 登录后 `RouteGuard.app` 尚未启动（开启「开机自动启动」可缩短该窗口，但无法消除）；
  - 用户 `Cmd+Q` 完全退出主应用（设计取舍：守护随主应用退出并卸载覆盖路由，避免无主控界面时遗留半断网状态；开机自启对此无帮助）；
  - 主进程崩溃（见 K2）。

  若要求这些时段也保持断网，须采用常驻系统服务或升级至 M4。
- **关窗口与 `Cmd+Q` 的差异**：关闭主窗口时应用在菜单栏继续运行并保持守护防护；仅 `Cmd+Q` 会完全退出。
- **保留网段路由边界**：`0.0.0.0/8`（`0.0.0.1`–`0.255.255.255`）保留由物理接口 `en0` 处理（含 DHCP），不进入 TUN；正常互联网连接不使用该网段。
- **自我围栏提醒**：若把正在使用的工具 / 编辑器本身加入围栏列表，关闭专属线路或关闭 VPN 时，该工具也会按规则断网。
- **特权组件的攻击面**：守护为 `setuid root` 二进制，IPC 仅按客户端 `UID` / `GID` 校验，因此同一用户下的其他进程也可能连接守护；`--parent-pid` 为命令行参数。当前依赖 `GuardianConfig.sanitized()` 限制可下发的配置。建议评估补充：对 IPC 对端做代码签名 / 路径校验，并校验父进程身份（本条为整理时补充的评估项）。
- **标识符暂不迁移**：`/Library/Application Support/RouteGuard/embedded/`（已授权的 setuid 守护）、`/var/run/routeguard-*`、`~/Library/Application Support/RouteGuard/routeguard.sqlite`、`.routeguard.bak` 备份与客户端中的 `routeguard-managed-apps*.yaml` 都带旧名。迁移会牵涉重新授权、数据与备份搬迁、Clash 配置中规则集名称变更，风险高于收益，故本期仅改显示名与界面术语。
- **开源协议合规**：内置打包的 `mihomo` 采用 GPL-3.0；对外公开发布含 `mihomo` 的 DMG 时，须遵循 GPL-3.0 许可证与对应版本源码的提供要求（详见 `docs/packaging-dmg.md`）。

---

## 16. 后续方向

- **NetworkExtension 内容过滤扩展（`NEFilterDataProvider`）**：获取 Apple Developer ID 证书与系统扩展授权后，在系统层基于进程 audit token 阻断围栏内应用直连，显著缩小用户态识别盲区与冷启动窗口。该扩展只能放行 / 阻断，不能转发流量。
- **透明代理扩展（`NETransparentProxyProvider`）**：评估脱离第三方 Clash 客户端、由本 App 直接接管并转发至 WireGuard 的可行性。
- **按应用流量阈值告警**：单应用日流量超限时触发系统通知。
- **多场景自动化**：按 Wi-Fi / 时间策略自动启停专属线路。

---

## 附录 A　整理说明

### A.1 结构调整

- 原 1.2 中混杂的实现细节下沉到 1.3、4.2、6.x；产品定位（不沙盒、不上架、无账号）移入 2.3 非目标；「清理旧版备份与冗余代码」属工程习惯，不再作为需求，仅保留对用户有影响的 `.routeguard.bak` 约束（R8）。
- 需求加编号并标注实现状态；已知问题统一编号 K1–K4 并集中到第 14 节，其余章节只做引用。
- 原第 14 节拆为「已知问题与待办」（第 14 节）与「风险与使用限制」（第 15 节）；原第 15 节「后续优化」更名为第 16 节。

### A.2 修正的矛盾与不严谨之处

| # | 原文问题 | 处理 |
| --- | --- | --- |
| 1 | 文档版本 v1.0 与应用版本 v0.1.0 并列，易混淆 | 拆分为「文档版本」与「应用版本」 |
| 2 | R1 称「绝不走本地」，但第 7 节承认非 100% 拦截，且存在 K1 漏匹配 | R1 增加边界限定，并标注 K1 |
| 3 | R2 称「绝不冻结、不强退」，但 6.4 / 方案 B 仍保留 `quit` / `freeze` 可选策略 | 已决定彻底移除 `quit` / `freeze`（K5），R2 在任何设置下成立 |
| 4 | R3 称未选应用「任何时候都使用本地网络」，但 VPN 开启时它们按 Clash 规则联网 | 改为「不被 RouteFence 阻断」，分 VPN 开 / 关两种情形 |
| 5 | R4 称「仅首次」授权，但守护二进制更新也需重新授权（见 6.5、10） | 补充「守护二进制更新后」 |
| 6 | R9 以「合盖 / 唤醒」为前提，但崩溃分析结论是与合盖无因果 | R9 改为「后台任务不得崩溃」 |
| 7 | 崩溃记录前后不一致：1.3 写 `tunAddresses`，第 14 节写 `configuredCIDRs`；称「已定位」但未能复现、候选修复未验证 | 改为「根因未确认」，候选修复标为假设，并列出排查建议（K2） |
| 8 | 崩溃影响写作「围栏内应用处于无保护状态」，与「Clash 规则仍在」不符 | 精确为「VPN 正常时规则仍有效，但守护与看门狗失效」 |
| 9 | 第 7 节称「WireGuard 服务端故障 → 立即切入 REJECT」，与 6.4「纯 WG 叶子超时不断线」矛盾 | 拆分为两行，按 6.4 的实际逻辑表述 |
| 10 | 「非直连叶子节点」措辞易与 `DIRECT` 混淆 | 改为「非策略组的 WireGuard 叶子节点」 |
| 11 | 对照矩阵写 `PUT /configs?force=false`，4.2 FlClash 写 `force=true`，未说明差异 | 4.2 分别注明 FlClash 与 Verge 的参数 |
| 12 | 原文称开启「开机自启」可使「完全退出主程序后」仍保护 | 开机自启只缩短开机窗口，对 `Cmd+Q` 无效；已在第 15 节更正 |
| 13 | 方案 C 称 `NEFilterDataProvider` 可「阻断 / 转发」，并称「零窗口期」「彻底消除」盲区 | 该扩展只能放行 / 阻断，转发需 `NETransparentProxyProvider`；措辞改为「显著缩小」 |
| 14 | 5.2 称测试「10 个测试文件」，12 节仅列出 9 个；并声称「Swift 6 并发安全」，与未解决的崩溃不符 | 删除这两处断言（测试数量以 12 节为准，待核对） |
| 15 | 7 节 IPv6 对策未提及「仅在存在非 TUN IPv6 默认路由时才下发」 | 补充条件，与 6.5 一致 |
| 16 | R7「无直连例外」未计入 WG 服务端 `/32` 防自环规则 | 补充 |
| 17 | 同一内容重复：K1 在 6.2、第 7 节、第 14 节、第 15 节出现 4 次；崩溃详情在 1.3 与第 14 节各一份 | 合并为 K1 / K2，其余处仅引用 |
| 18 | 6.6 缺少巡检周期（仅在 1.3 提到 20s） | 补入 6.6 |
| 19 | 原 15 节第一条（补进程名规则）实为 R1 的缺陷修复，不是「优化」 | 提升为 K1 与里程碑 M3.7 |

### A.3 待核对事项（需对照代码，无法在文档层面决定）

1. **测试规模**：「56 项、9 个套件」以 `./scripts/test.sh` 的实际输出为准，核对后回填第 12 节。
2. **K2 符号核对**：崩溃迭代的集合是 `configuredCIDRs` 还是 `tunAddresses`，以符号化堆栈为准。

### A.4 已按推荐采纳的决定

1. 彻底移除 `quit` / `freeze` 遗留策略（含 `已冻结` 徽章、「临时放行」入口及红色横幅中的「应急放行」），R2 不再限定于默认策略（K5）。
2. 指定出站从「仅 WireGuard 叶子节点」调整为「任意非策略组、非内建伪出站的独立代理叶子节点」（见 A.6 与 K5），`DIRECT` / `REJECT` / `PASS` / `COMPATIBLE` 及策略组仍一律拒绝。
3. K1（Clash 侧补进程名规则）列为 M3.7，与 K2 同为最高优先级。
4. K2 的排查建议与不少于 24 小时的连续运行观察纳入验收。
5. 徽章与横幅定义：`线路异常` 指线路开启且 VPN 在线时出现偏离连接或未解除的旁路告警；红色「保护失效」仅在断网守护未生效时出现，守护已接管时显示紫色（第 3、10 节）。实现是否一致需在回归中核对。
6. `clashSecret` 默认实时读取客户端配置、不落盘，仅手动填写时存 Keychain，不写入 SQLite（第 8 节）。
7. 已移出围栏的应用只记录统计、不产生 `off_route` 告警（6.3）。
8. LaunchAgent 自动重启暂不采纳，先修根因，修复后仍崩溃再评估（K2）。

### A.5 围栏化改造说明（v1.3）

- **理解**：将产品从「应用管控」重新定位为「围栏」，即围栏内应用只能经专属线路通行、边界失效即封闭。若你指的是别的含义，告诉我，我再调整。
- **推荐决策**：显示名定为 RouteFence（线路围栏）；全文「受管应用 / 纳入管控 / 管控总开关」统一改为「围栏内应用 / 加入围栏 / 围栏总开关」；状态徽章改为 `专线通行` / `围栏封闭` / `已移出围栏`；新增 3.1 围栏模型与不变式 F1–F5。
- **不改的部分**：功能与实现不变；工程标识符与磁盘路径保持不变（原因见第 15 节），作为 M3.8 仅做显示名与文案层面的改造。

### A.6 多协议代理叶子节点与 Clash 代理读取强化（v1.4）

- **放开代理协议类型限制**：用户反馈当前只能选择 WireGuard 节点，无法选择 VLESS / Reality、VMess、Shadowsocks、Trojan、Hysteria2 等其他协议节点。v1.4 将专属线路合规条件调整为「任意独立的非策略组、非内建伪出站代理叶子节点」，在保留 F4「绝不回退策略组或直连」不变式的前提下支持全部 Clash 代理协议（详见 R1、3.2、6.4、K5）。
- **修复无法从 Clash 读取代理问题**：纳入 K6 与 M3.9，覆盖 Clash Verge `external-controller-unix` 识别、双客户端存活探测优先、切换客户端模式自动同步控制口与密钥、`401`/离线自动重探测重试、显式关闭系统代理字典、合并 `/providers/proxies` 节点以及手动刷新失败的明确报错提示。

### A.7 v1.5 变更说明

- **新增智能识别客户端与节点/订阅切换（K7 / M3.10）**：基于 2026-12-06 21:51–22:00 FlClash ↔ Clash Verge Rev 实测日志，纳入三项核心能力：
  1. **粘性客户端自动切换**：当前选定客户端内核已退出且控制口不可达、同时检测到另一受支持 Clash 客户端运行且可达时，自动无缝切换 `accessMode` / 控制口 / 密钥 / 规则路径，并通过 `AppSettings.outboundByClient` 按客户端记忆上次合规代理节点；当前客户端仍运行时保持粘性不乱切。
  2. **智能节点跟随（`SmartOutboundResolver` + `AppSettings.autoFollowActiveNode`）**：默认开启，递归解析 Clash 主策略组当前选中的独立代理叶子节点并自动同步规则与断旧连；若在 Clash 中切到 `DIRECT` / `REJECT` / `PASS` / `COMPATIBLE` 或无可识别叶子，严格遵守 F1/F4 不变式绝不跟随，立即进入 fail-closed `REJECT` + 围栏守护阻断；设置页提供「智能跟随 Clash 当前节点」开关，关闭时保持严格锁定模式；`AppSettings` 采用全字段 `decodeIfPresent` 保持旧版 SQLite JSON 向后兼容。
  3. **切换期零本地泄漏屏障（Transition Barrier）与 Verge 脚本加固**：切换客户端、切换节点/订阅、规则修补重载以及 `outboundSafety` 不合规 / `lineDownBlocked` / 非 `Rule` 模式期间显式置位 `GuardianConfig.transitionBlocking = true`，强制 `RouteGuardDaemon` 持续保持 `.blocking` 直至全链路验证通过，并切断存量连接与按需刷新 DNS 缓存；同步加固 `ClashVergeConfigPatcher`（`Script.js`、`Merge.yaml`、`clash-verge.yaml`）并使 Service Mode `PUT /configs?force=false` 改用 `{"payload": ...}` 内联 YAML 规避 `SAFE_PATHS` HTTP 400，彻底消除切换订阅时的 `proxy [...] not found` 校验失败。
  4. **守护提权与 IPC 抗抖动加固**：`RouteGuardDaemon` 补充 `setuid(0)` real-UID 提升与非阻塞 IPC 状态快照；`AppCoordinator` 增加守护启动 socket 就绪等待、瞬时 IPC 失败单次重试与连续失败防抖，并由 `ProtectionEvaluator` 精确透传守护 `lastError`。

### A.8 v1.5.1 变更说明（开关与 VPN 状态机 2×2 加固）

- **2×2 开关 × VPN 状态转换与零延迟恢复保证**：修复启用/停用围栏总开关、单应用开关、专属线路开关及 VPN 开关交织时的「无法访问」与「仍连本地」竞态：
  1. **关闭功能立即恢复本地/默认连接**：`toggleMasterEnabled(false)`、最后应用关闭及 `setAppEnabled(..., false)` / `removeApp` 立即使守护进入 `.paused`（或移出对应应用）并刷新 DNS 缓存，再清理 Clash 规则、切断旧连接与同步预期规则数。
  2. **开启功能立即切断既有本地连接并验证规则生效**：`toggleMasterEnabled(true)`（`withTransitionBarrier` 护航）、`setAppEnabled(..., true)` 与 `addApp` 均强制切断目标应用在 Clash 内的既有 `DIRECT` 连接，并在 `syncRulesToClash(..., verifyAndAutoRepair: true)` 后主动查询 FlClash `/providers/rules` 校验实际 `ruleCount`（出现 `ruleCount: 0` 等未生效情况时立即回退执行全量 `FlClashConfigPatcher.applyAndReload` 自愈），并在释放守护前主动调用 `watchdog.pollOnce(forceDelayProbe: false)` 刷新最新健康度。
  3. **守护 `IDLE` 热备与无第二 TUN 干扰**：守护仅在 `.blocking` 态按需维护覆盖路由与断网引擎，`.paused` / `.yieldedToVPN`（`IDLE`）期间绝不以第二 TUN 抢占系统默认路由，确保 Clash/本地网络畅通无阻。
  4. **守护切入或改规则即 `DELETE /connections` + 批量路由极速接管**：进入/退出阻断、调整规则集与切出切换屏障时，均配合控制口连接清理与系统 DNS 缓存刷新，彻底消除陈旧 `DIRECT` 或 `REJECT` 套接字滞留，并以批量路由快速接管/释放。
  5. **VPN 开启零延迟自愈**：`handleWatchdogHealthUpdate` 追踪 `wasVPNActive` 与 `wasFullyProtected` 边沿转换；VPN 由开转关立即触发 `syncGuardianNow(forceFlushDNS: true)` 零等待封闭；VPN 由关转开立即切断预置陈旧连接，若规则或模式未合规立即异步触发 `applyAutoHealIfNeeded`，待 `isFullyProtected` 达成时立即清理旧连接并执行 `syncGuardianNow(forceFlushDNS: true)` 恢复专线通行。
