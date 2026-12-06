# M0 核心可行性验证记录

本文档记录 RouteFence（线路围栏）M0 阶段对 FlClash / Clash Verge Rev（Mihomo 内核）关键防泄漏机制的实机验证结论。

## 1. 验证目标

1. 验证 Mihomo `rule-providers` 双规则集（`managed-apps-block` 与 `managed-apps`）热更新与置顶生效顺序。
2. 验证 TUN 模式下按进程规则捕获 TCP、UDP/QUIC 与 DNS 流量。
3. 验证关闭 IPv6（`ipv6: false`、`dns.ipv6: false`）与开启 `dns.respect-rules: true` 后不存在 DNS 抢先本地解析或 IPv6 泄漏。
4. 验证关闭专属线路后切换至 `managed-apps-block -> REJECT` 并主动关闭存量连接，围栏内应用立即断网而不回退本地。

## 2. 关键验证结果

| 验证项 | 验证方法 | 结论 |
| --- | --- | --- |
| 规则集热更新 | 更新 `routeguard-managed-apps*.yaml` 并调用 `PUT /providers/rules/<name>`（FlClash）或 `PUT /configs?force=false`（Verge inline） | 通过：新规则立即在 `/rules` 与 `/providers/rules` 生效 |
| 置顶优先级 | 检查 `/rules` 返回顺序：`RULE-SET,managed-apps-block,REJECT` 严格位于 `RULE-SET,managed-apps,<WG>` 之前，且仅允许 `/32` WG 服务端直连与可选 LAN 规则前置 | 通过：主动关闭线路或出站违规时立即命中 `REJECT` |
| 进程路径与子进程匹配 | 对多进程 `.app`（如 Chromium / Electron Helper）验证 `PROCESS-PATH-REGEX,^<escaped>(/|$)` | 通过（注：极少数路径无法解析的短连接由 K1 补齐 `PROCESS-NAME-REGEX` 覆盖） |
| DNS 与 IPv6 合规 | 核验 `mode: rule`、`find-process-mode: always`、`ipv6: false`、`dns.respect-rules: true`、`dns.ipv6: false`；Clash Verge 额外核验 `dns.proxy-server-nameserver` 非空 | 通过：未出现代理域名死锁或 IPv6 旁路泄漏 |
| 真实 `utun` 校验 | 对比 Clash `/configs` 中 `tun.enable` 与 `getifaddrs()` 实际活跃 `utun` 网卡 | 发现 FlClash 停用 VPN 时配置字段可能仍保留 `tun.enable: true`，因此必须结合 `TUNInterfaceInspector` 实测系统活跃 `utun` |

## 3. 技术边界结论

- 用户态进程路径与进程名匹配无法覆盖刻意绑定物理网卡绕过 TUN 的程序；对此由旁路巡检（`BypassInspector`）定期扫描告警。
- VPN 关闭 / 未启动时 Clash 自身不接管流量，因此引入 M3.5 内置无 VPN 断网守护（`RouteGuardDaemon` + `gvisor` TUN + +1 bit 非冲突拆分路由）补齐断网兜底。
