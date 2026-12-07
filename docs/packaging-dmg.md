# 应用构建、签名与 DMG 打包指南

本文档说明如何构建 `RouteFence.app`（内部 SwiftPM 主执行目标为 `RouteGuard`）与压缩 `.dmg` 分发镜像，以及捆绑 `mihomo` 时的开源协议合规要求。

## 1. 快速构建 `.app`

```bash
# 默认构建 arm64 Release 应用包（ad-hoc 签名）
./scripts/build-app.sh
```

脚本会依次执行：

1. 编译 Release 产物：`RouteGuard`、`RouteGuardDaemon`、`EgressProbe`。
2. 若存在 `Assets/Icons/*.png`，复制到 `Contents/Resources/Icons/`；并调用 `scripts/generate-icon.swift`（优先读取 `Assets/Icons/AppIcon.png`，缺失时回退内建矢量绘制）与 `iconutil` 生成 `Contents/Resources/AppIcon.icns`。
3. 组装 `dist/RouteFence.app`：
   - `Contents/MacOS/RouteFence`（由 SwiftPM `RouteGuard` 产物复制）
   - `Contents/Helpers/RouteGuardDaemon`
   - `Contents/Helpers/EgressProbe`
   - `Contents/Helpers/mihomo`（可选，见下文）
   - `Contents/Resources/Icons/*.png`（可选，存在 `Assets/Icons/*.png` 时自动打入）
   - `Contents/Info.plist`：`CFBundleExecutable` / `CFBundleDisplayName` / `CFBundleName` 为 `RouteFence`，`CFBundleIdentifier` 保持 `com.routeguard.app`，**不包含** `LSUIElement=true`（确保 Dock 与 ⌘Tab 可见）。
4. 执行由内而外代码签名（先签 Helpers，再签 `.app`）并运行 `codesign --verify --deep --strict`。

### 捆绑内置 `mihomo`

内建无 VPN 断网守护（`RouteGuardDaemon`）运行时需要 `Contents/Helpers/mihomo`。可通过以下任一方式提供：

- 设置环境变量：`MIHOMO_BIN=/path/to/mihomo ./scripts/build-app.sh`
- 或将二进制放置于 `packaging/mihomo`（该路径默认不入库）。

若未提供 `mihomo`，脚本会打印警告并继续完成构建，便于本地开发与 CI 验收。

### 通用二进制（Universal Binary）

```bash
SWIFT_ARCHS="arm64 x86_64" ./scripts/build-app.sh
```

脚本会分别编译两个架构并通过 `lipo -create` 合并。

## 2. 打包压缩 `.dmg` 与校验

```bash
# 复用刚构建好的 dist/RouteFence.app 打包 UDZO 压缩 DMG
./scripts/build-dmg.sh --skip-build

# 或一步完成构建 + 打包
./scripts/build-dmg.sh
```

输出文件位于 `dist/`：

- `dist/RouteFence-<version>-<arch>.dmg`（含 `RouteFence.app` 与 `/Applications` 快捷替身）
- `dist/RouteFence-<version>-<arch>.dmg.sha256`

可使用以下命令校验完整性：

```bash
hdiutil verify dist/RouteFence-0.2.0-arm64.dmg
(cd dist && shasum -a 256 -c RouteFence-0.2.0-arm64.dmg.sha256)
```

## 3. Developer ID 签名与 Apple 公证（可选）

对外分发时可传入 Apple Developer ID 证书与 `notarytool` 凭据配置：

```bash
CODESIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" \
NOTARY_PROFILE="AC_NOTARY_PROFILE" \
MIHOMO_BIN="/path/to/mihomo" \
./scripts/build-dmg.sh
```

当 `CODESIGN_IDENTITY` 不为 `-` 时，脚本自动启用 Hardened Runtime（`--options runtime --timestamp`），并对 DMG 进行签名、提交 `xcrun notarytool submit --wait` 及 `xcrun stapler staple`。

## 4. GPL-3.0 开源协议合规说明（捆绑 `mihomo`）

RouteFence 内置无 VPN 断网守护所调用的 `mihomo`（Clash.Meta）采用 **GNU General Public License v3.0 (GPL-3.0)** 许可协议。

- 仅个人本机自用构建不构成对外分发。
- **若对外公开发布包含 `mihomo` 二进制的 `.app` 或 `.dmg` 安装包**，分发者必须遵循 GPL-3.0 要求：
  1. 随分发包附带完整的 GPL-3.0 许可证文本以及 `mihomo` 的版权与来源声明。
  2. 明确标注所捆绑 `mihomo` 的精确版本号 / commit hash，并提供对应版本的完整源代码（或符合 GPL-3.0 第 6 条的书面源代码获取承诺与上游仓库链接）。
  3. 保持 `RouteGuardDaemon` 与 `mihomo` 的独立进程边界（通过子进程调用与本地配置/控制口通信）。
