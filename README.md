# RouteFence（线路围栏）

**RouteFence（线路围栏）** 是一款运行于 macOS 14+ 的零第三方依赖 Swift 6 桌面应用（工程包名 `RouteGuard`），用于为选定应用围出一条**不可回退**的专属 WireGuard 线路。

- **专线通行**：VPN 与专属 WireGuard 叶子出站正常时，围栏内应用全部流量（TCP、UDP/QUIC、DNS）仅经指定 WireGuard 节点通行。
- **失效即封闭**：关闭专属线路、关闭 / 未启动 VPN、Clash 内核退出、误切非 `Rule` 模式或置顶规则失效时，围栏内应用立即断网（不冻结窗口、不强退进程），围栏外应用与 Clash 客户端自身保持正常联网。
- **非驻留内置守护**：内置 `RouteGuardDaemon` + `mihomo`（`gvisor` TUN）随 `RouteGuard.app` 启停，不安装后台常驻 `LaunchDaemon`，`Cmd+Q` 退出时自动卸载覆盖路由并洁净退出。

## 核心架构

| 组件 | 路径 | 说明 |
| --- | --- | --- |
| `RouteGuardCore` | `Sources/RouteGuardCore/` | 核心模型、Clash API / 配置发现、双规则集与补丁器、Guardian 决策状态机与配置生成、Watchdog、流量统计、SQLite3 WAL 存储、出口/旁路验证 |
| `RouteGuard` | `Sources/RouteGuard/` | SwiftUI 主窗口 + 菜单栏应用（Dock 与 ⌘Tab 可见，关闭主窗口后菜单栏继续防护） |
| `RouteGuardDaemon` | `Sources/RouteGuardDaemon/` | 非驻留 `setuid` 内置断网守护进程（`PF_ROUTE` 毫秒级响应、+1 bit 非冲突拆分路由、UID/GID 鉴权 Unix Socket IPC、Fail-Safe 兜底） |
| `EgressProbe` | `Sources/EgressProbe/` | 独立出口 IP 探测辅助程序（路径自动写入 `managed-apps` 规则集） |

## 环境要求

- macOS 14.0+（Apple Silicon 默认构建，支持通过 `SWIFT_ARCHS` 构建通用二进制）
- Swift 6.0+ 工具链
- FlClash 或 Clash Verge Rev（底层均为 Mihomo 内核）

## 常用命令

```bash
# 运行全部 Swift Testing 单元测试
./scripts/test.sh

# 编译、生成图标、组装并由内而外签名 dist/RouteGuard.app
# （可选传入 MIHOMO_BIN=/path/to/mihomo 或放置于 packaging/mihomo）
./scripts/build-app.sh

# 打包压缩 DMG 与 SHA-256 校验文件
./scripts/build-dmg.sh --skip-build

# 构建通用二进制（arm64 + x86_64）
SWIFT_ARCHS="arm64 x86_64" ./scripts/build-app.sh
```

## 文档索引

- 开发规格总览：[RouteFence_线路围栏_开发文档.md](RouteFence_线路围栏_开发文档.md)
- M0 核心可行性验证：[docs/M0-verification.md](docs/M0-verification.md)
- 已知问题与诊断日志分析（K1–K5）：[docs/issues-and-log-analysis.md](docs/issues-and-log-analysis.md)
- `.app` 与 `.dmg` 打包分发及 GPL-3.0 合规说明：[docs/packaging-dmg.md](docs/packaging-dmg.md)
