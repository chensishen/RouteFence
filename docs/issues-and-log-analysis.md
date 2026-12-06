# 已知问题与诊断日志分析（K1–K5）

本文档汇总 RouteFence（线路围栏）v0.1.0 实机运行中暴露的问题、崩溃日志分析及 v0.2.0（M3.6–M3.8）的修复记录。

## K1：Clash 侧规则集缺少进程名匹配（R1 缺口）

- **现象**：VPN 开启期间，部分多进程应用的短连接在 macOS 上解析不到完整 `processPath`，仅能解析出 `process` 进程名。若 Clash 侧规则集只包含 `PROCESS-PATH-REGEX`，此类连接会落入订阅原有分流规则甚至 `DIRECT`。
- **修复**：统一由 `AppPathMatcher.processNamePrefix(bundlePath:appName:)` 与 `AppPathMatcher.processNameRegex(for:)` 为每个围栏内应用同时生成 `PROCESS-PATH-REGEX` 与 `PROCESS-NAME-REGEX`，在 Clash 侧（`RuleGenerator`）与守护侧（`GuardianConfigGenerator`）保持完全一致的匹配口径。

## K2：后台旁路巡检导致主进程崩溃、菜单栏图标消失（R9）

- **崩溃特征**：`DiagnosticReports` 中两份崩溃报告（存活 62 分钟、153 分钟）均在后台 20s 旁路巡检读取 `activeTUNLocalIPs` 时发生 `SIGSEGV`（`swift_bridgeObjectRetain_n` 读取非法地址 `0x28`，数据读中止 `ESR.EC=0x24`），与系统合盖无直接因果。
- **加固措施**：
  1. 抽离独立的 `TUNInterfaceInspector`（`Sources/RouteGuardCore/Verification/TUNInterfaceInspector.swift`），在 `getifaddrs` 循环内将 `getnameinfo` C 缓冲显式 NUL 截断并立即解码为全新值类型 Swift `String`，绝不在 `freeifaddrs` 后引用任何指针。
  2. 对外部传入的 `configuredAddresses` 立即执行值类型快照复制，彻底避免跨任务共享引用或数据竞争。
  3. 保持严格 Swift 6 并发隔离检查；结合长时运行回归验证（建议 24 小时连续运行 + 反复开关 VPN）。

## K3：应用未显示在 Dock 与 ⌘Tab（R10）

- **成因**：v0.1.0 的 `scripts/build-app.sh` 在 `Info.plist` 中写入了 `LSUIElement=true`。
- **修复**：移除 `Info.plist` 中的 `LSUIElement` 键，使 RouteFence 作为常规 macOS 应用出现在 Dock 与 ⌘Tab；同时保留「关闭主窗口后菜单栏继续防护」与 `Cmd+Q` 洁净退出卸载路由的行为。

## K4：旁路巡检并发回归测试补齐

- 修复早期因 `@MainActor` 隔离导致的编译问题，使用 Swift Testing 编写正确的并发扫描回归测试，覆盖看门狗高频更新健康状态期间并发执行旁路扫描的场景。

## K5：彻底移除遗留 `quit` / `freeze` 策略并强制 WireGuard 叶子出站校验（R1、R2）

- **原因**：`freeze`（`SIGSTOP`）会冻结浏览器界面，`quit`（`SIGTERM`/`SIGKILL`）会中断用户工作流，均违反 R2 红线；同时，若目标出站被误选为 `Selector` / `Fallback` / `URLTest` 或 `DIRECT`，存在静默回退本地直连的风险。
- **修复**：
  - `CoreDownAction` 仅保留 `blockNetwork`（默认）与 `disconnectOnly`；解码旧配置中的 `"quit"` / `"freeze"` 时自动迁移为 `.blockNetwork`。
  - `ClashRuleValidator` 与看门狗严格校验目标出站必须为非策略组的 WireGuard 叶子节点，否则禁止选择并在运行期自动切入 `managed-apps-block -> REJECT` 封闭围栏。

## 守护侧历史故障排查要点

- **HTTP 401 端口冲突（`127.0.0.1:19099`）**：旧版异常退出遗留的孤儿 `mihomo` 占用控制口会导致新守护密钥校验返回 `401`。`GuardianDaemon` 启动与热刷新前均探测 `127.0.0.1:19099`，若检测到非当前子进程占口或 `401`，定向清理匹配 `routeguard-guardian` / `guard-mihomo-` 参数的孤儿 `mihomo` 后洁净重启。
- **移除应用后仍因旧 Fake-IP 卡死**：`GuardianDecisionEngine.shouldFlushDNS` 在进入/离开 `.blocking`、关闭 `masterEnabled`、停用或移除任意单个围栏内应用、以及 `flushDNSNonce` 递增时均返回 `true`，由 `RouteController.flushSystemDNSCache()` 立即执行 `dscacheutil -flushcache` 与 `killall -HUP mDNSResponder`。
- **Fail-Safe 兜底**：若守护 TUN 超时未就绪或内置 `mihomo` 在阻断态异常退出，`GuardianDaemon` 立即调用 `disengageAllRoutes()` 与 `flushSystemDNSCache()`，确保围栏外应用绝不会因守护故障而断网。
