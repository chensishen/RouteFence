import Foundation

/// Clash Verge Rev 修补与重载结果
public struct ClashVergePatchResult: Equatable, Sendable {
    public let mergeYAMLURL: URL
    public let scriptJSURL: URL
    public let dnsConfigURL: URL
    public let runtimeConfigURL: URL
    public let alignedTUNEnabled: Bool
    public let ruleValidation: RuleOrderValidation

    public init(
        mergeYAMLURL: URL,
        scriptJSURL: URL,
        dnsConfigURL: URL,
        runtimeConfigURL: URL,
        alignedTUNEnabled: Bool,
        ruleValidation: RuleOrderValidation
    ) {
        self.mergeYAMLURL = mergeYAMLURL
        self.scriptJSURL = scriptJSURL
        self.dnsConfigURL = dnsConfigURL
        self.runtimeConfigURL = runtimeConfigURL
        self.alignedTUNEnabled = alignedTUNEnabled
        self.ruleValidation = ruleValidation
    }
}

/// Clash Verge Rev 深度持久化与热重载修补器
/// - 首次修补各文件前仅保留单一 `.routeguard.bak` 初始备份（绝不覆盖）
/// - 幂等修补 4 份文件：
///   1. `profiles/Merge.yaml`（0 空格根缩进、inline rule-providers、自动补齐 `proxy-server-nameserver`）
///   2. `profiles/Script.js`（将原有 `main` 无损包装为 `__rgUserMain`，重跑不二次包装）
///   3. `dns_config.yaml`（`respect-rules: true`、`ipv6: false`、非空 `proxy-server-nameserver`）
///   4. `clash-verge.yaml`（对齐当前运行态 `tun.enable` 避免误开关 TUN）
/// - 通过 `PUT /configs?force=false` 热重载并执行重载后置顶规则校验
public struct ClashVergeConfigPatcher: Sendable {
    public static let scriptBeginMarker = "// === ROUTEGUARD_SCRIPT_BEGIN ==="
    public static let scriptEndMarker = "// === ROUTEGUARD_SCRIPT_END ==="
    public static let defaultProxyServerNameservers: [String] = ["223.5.5.5", "1.1.1.1"]

    public let vergeDirectory: URL
    public let managedProviderName: String
    public let blockProviderName: String
    public let defaultProxyServerNameservers: [String]

    public init(
        vergeDir: URL = RouteGuardPaths.clashVergeConfigDirectory,
        managedProviderName: String = "managed-apps",
        blockProviderName: String = "managed-apps-block",
        defaultProxyServerNameservers: [String] = ClashVergeConfigPatcher.defaultProxyServerNameservers
    ) {
        self.vergeDirectory = vergeDir
        self.managedProviderName = managedProviderName
        self.blockProviderName = blockProviderName
        self.defaultProxyServerNameservers = defaultProxyServerNameservers
    }

    public var profilesDirectory: URL {
        vergeDirectory.appendingPathComponent("profiles", isDirectory: true)
    }

    public var mergeYAMLURL: URL {
        profilesDirectory.appendingPathComponent("Merge.yaml")
    }

    public var scriptJSURL: URL {
        profilesDirectory.appendingPathComponent("Script.js")
    }

    public var dnsConfigURL: URL {
        vergeDirectory.appendingPathComponent("dns_config.yaml")
    }

    public var runtimeConfigURL: URL {
        vergeDirectory.appendingPathComponent("clash-verge.yaml")
    }

    // MARK: - Pure Patching Transformations (Idempotent)

    /// 1. 幂等修补 `profiles/Merge.yaml`（0 空格根缩进、inline 规则集、非空 proxy-server-nameserver，并清理残留冲突规则）
    public func patchMergeYAML(
        _ originalYAML: String,
        ruleSets: GeneratedRuleSets
    ) -> String {
        var yaml = stripRouteGuardRulesFromMergeYAML(originalYAML)
        yaml = YAMLConfigEditor.setTopLevelScalar(in: yaml, key: "mode", value: "rule")
        yaml = YAMLConfigEditor.setTopLevelScalar(in: yaml, key: "ipv6", value: "false")
        yaml = YAMLConfigEditor.setTopLevelScalar(in: yaml, key: "find-process-mode", value: "always")
        yaml = YAMLConfigEditor.patchDNSSection(
            in: yaml,
            ensureProxyServerNameserver: true,
            defaultNameservers: defaultProxyServerNameservers
        )
        yaml = YAMLConfigEditor.upsertRuleProviders(
            in: yaml,
            providers: [
                .inline(name: managedProviderName, payload: ruleSets.managedRules),
                .inline(name: blockProviderName, payload: ruleSets.blockRules)
            ]
        )
        return yaml
    }

    /// 2. 幂等修补 `profiles/Script.js`：将已有用户 `main` 包装为 `__rgUserMain`（重复执行绝不二次包装）
    public func patchScriptJS(
        _ originalJS: String,
        ruleSets: GeneratedRuleSets,
        wgOutboundName: String,
        allowLAN: Bool
    ) throws -> String {
        let outbound = wgOutboundName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !outbound.isEmpty else {
            throw ConfigPatchError.missingOutboundName
        }

        // 先剥离既有 RouteGuard 注入块（若存在）
        var userPart = stripExistingRouteGuardBlock(from: originalJS)
            .trimmingCharacters(in: .whitespacesAndNewlines)

        // 若尚未包装过 __rgUserMain，则将用户原有 main 包装为 __rgUserMain
        if !userPart.isEmpty && !containsRGUserMain(in: userPart) {
            userPart = wrapUserMainFunction(in: userPart)
        }

        let injectedBlock = renderScriptJSBlock(
            ruleSets: ruleSets,
            wgOutboundName: outbound,
            allowLAN: allowLAN
        )

        if userPart.isEmpty {
            return injectedBlock + "\n"
        }
        return userPart + "\n\n" + injectedBlock + "\n"
    }

    /// 3. 幂等修补 `dns_config.yaml`
    public func patchDNSConfigYAML(_ originalYAML: String) -> String {
        YAMLConfigEditor.patchFlatDNSYAML(
            in: originalYAML,
            defaultNameservers: defaultProxyServerNameservers
        )
    }

    /// 4. 幂等修补 `clash-verge.yaml`：对齐 `tun.enable`（为 `nil` 时保留原值）、写入 inline 规则集与置顶规则
    /// - 若配置文件声明了 `proxies` / `proxy-groups` 但不含 `wgOutboundName`，规则目标自动 fail-closed 回退为 `REJECT`，避免 Mihomo 重载时报 `proxy not found`
    public func patchRuntimeConfigYAML(
        _ originalYAML: String,
        ruleSets: GeneratedRuleSets,
        wgOutboundName: String,
        allowLAN: Bool,
        currentTUNEnabled: Bool? = nil
    ) throws -> String {
        let outbound = wgOutboundName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !outbound.isEmpty else {
            throw ConfigPatchError.missingOutboundName
        }

        let hasProxySchema = Self.yamlDeclaresProxySchema(originalYAML)
        let definedOutbounds = YAMLConfigEditor.extractDefinedOutboundNames(from: originalYAML)
        let isBuiltIn = ClashProxyInfo.builtInNonProxyNames.contains(outbound.uppercased())
        let effectiveOutbound = (!hasProxySchema || isBuiltIn || definedOutbounds.contains(outbound))
            ? outbound
            : "REJECT"

        var yaml = originalYAML
        yaml = YAMLConfigEditor.setTopLevelScalar(in: yaml, key: "mode", value: "rule")
        yaml = YAMLConfigEditor.setTopLevelScalar(in: yaml, key: "ipv6", value: "false")
        yaml = YAMLConfigEditor.setTopLevelScalar(in: yaml, key: "find-process-mode", value: "always")
        if let currentTUNEnabled {
            yaml = YAMLConfigEditor.patchTUNEnable(in: yaml, enabled: currentTUNEnabled)
        }
        yaml = YAMLConfigEditor.patchDNSSection(
            in: yaml,
            ensureProxyServerNameserver: true,
            defaultNameservers: defaultProxyServerNameservers
        )
        yaml = YAMLConfigEditor.upsertRuleProviders(
            in: yaml,
            providers: [
                .inline(name: managedProviderName, payload: ruleSets.managedRules),
                .inline(name: blockProviderName, payload: ruleSets.blockRules)
            ]
        )
        yaml = YAMLConfigEditor.patchRulesSection(
            in: yaml,
            blockProviderName: blockProviderName,
            managedProviderName: managedProviderName,
            wgOutboundName: effectiveOutbound,
            allowLAN: allowLAN
        )
        return yaml
    }

    // MARK: - Disk Patch + Reload + Post-Reload Validation

    /// 仅落盘修补全部 4 份 Verge 配置文件（首次修补前创建单一 `.routeguard.bak` 备份）
    public func patchFilesOnDisk(
        ruleSets: GeneratedRuleSets,
        wgOutboundName: String,
        allowLAN: Bool,
        currentTUNEnabled: Bool? = nil
    ) throws {
        _ = try patchFilesOnDiskReturningRuntimeYAML(
            ruleSets: ruleSets,
            wgOutboundName: wgOutboundName,
            allowLAN: allowLAN,
            currentTUNEnabled: currentTUNEnabled
        )
    }

    @discardableResult
    private func patchFilesOnDiskReturningRuntimeYAML(
        ruleSets: GeneratedRuleSets,
        wgOutboundName: String,
        allowLAN: Bool,
        currentTUNEnabled: Bool?
    ) throws -> String {
        let fm = FileManager.default
        try fm.createDirectory(at: vergeDirectory, withIntermediateDirectories: true)
        try fm.createDirectory(at: profilesDirectory, withIntermediateDirectories: true)

        // 1. profiles/Merge.yaml
        try FlClashConfigPatcher.createInitialBackupIfNeeded(for: mergeYAMLURL)
        let originalMerge = (try? String(contentsOf: mergeYAMLURL, encoding: .utf8)) ?? ""
        let patchedMerge = patchMergeYAML(originalMerge, ruleSets: ruleSets)
        try RuleGenerator.writeAtomic(content: patchedMerge, to: mergeYAMLURL)

        // 2. profiles/Script.js
        try FlClashConfigPatcher.createInitialBackupIfNeeded(for: scriptJSURL)
        let originalScript = (try? String(contentsOf: scriptJSURL, encoding: .utf8)) ?? ""
        let patchedScript = try patchScriptJS(
            originalScript,
            ruleSets: ruleSets,
            wgOutboundName: wgOutboundName,
            allowLAN: allowLAN
        )
        try RuleGenerator.writeAtomic(content: patchedScript, to: scriptJSURL)

        // 3. dns_config.yaml
        try FlClashConfigPatcher.createInitialBackupIfNeeded(for: dnsConfigURL)
        let originalDNS = (try? String(contentsOf: dnsConfigURL, encoding: .utf8)) ?? ""
        let patchedDNS = patchDNSConfigYAML(originalDNS)
        try RuleGenerator.writeAtomic(content: patchedDNS, to: dnsConfigURL)

        // 4. clash-verge.yaml
        try FlClashConfigPatcher.createInitialBackupIfNeeded(for: runtimeConfigURL)
        let originalRuntime = (try? String(contentsOf: runtimeConfigURL, encoding: .utf8)) ?? ""
        let patchedRuntime = try patchRuntimeConfigYAML(
            originalRuntime,
            ruleSets: ruleSets,
            wgOutboundName: wgOutboundName,
            allowLAN: allowLAN,
            currentTUNEnabled: currentTUNEnabled
        )
        try RuleGenerator.writeAtomic(content: patchedRuntime, to: runtimeConfigURL)
        return patchedRuntime
    }

    /// 修补全部 4 份持久化/运行态文件 -> `PUT /configs?force=false` (`{"payload": ...}`) 热重载 -> 重载后规则顺序校验
    public func applyAndReload(
        ruleSets: GeneratedRuleSets,
        wgOutboundName: String,
        allowLAN: Bool,
        currentTUNEnabled: Bool? = nil,
        client: any ClashAPIControlling
    ) async throws -> ClashVergePatchResult {
        let outbound = wgOutboundName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !outbound.isEmpty else {
            throw ConfigPatchError.missingOutboundName
        }

        // 查询运行中 TUN 状态，确保重载不会意外开关 TUN；若获取失败则保持 nil，保留 clash-verge.yaml 原有 tun.enable
        let resolvedTUNEnabled: Bool?
        if let explicit = currentTUNEnabled {
            resolvedTUNEnabled = explicit
        } else if let runningConfig = try? await client.getConfig(), let tunEnable = runningConfig.tun?.enable {
            resolvedTUNEnabled = tunEnable
        } else {
            resolvedTUNEnabled = nil
        }

        let patchedRuntimeYAML = try patchFilesOnDiskReturningRuntimeYAML(
            ruleSets: ruleSets,
            wgOutboundName: outbound,
            allowLAN: allowLAN,
            currentTUNEnabled: resolvedTUNEnabled
        )

        let alignedTUNEnabled: Bool
        if let resolvedTUNEnabled {
            alignedTUNEnabled = resolvedTUNEnabled
        } else if let diskTUNEnabled = Self.readTUNEnableFromYAML(patchedRuntimeYAML) {
            alignedTUNEnabled = diskTUNEnabled
        } else {
            alignedTUNEnabled = false
        }

        // Clash Verge Rev 必须使用 force=false 重载，避免重置 Service Mode TUN / 状态；
        // 优先使用 {"payload": ...} 直接通过控制通道下发配置正文，绕过 Service Mode SAFE_PATHS 限制。
        do {
            try await client.reloadConfig(payload: patchedRuntimeYAML, force: false)
        } catch where Self.isPayloadUnsupportedError(error) {
            try await client.reloadConfig(path: runtimeConfigURL.path, force: false)
        }

        // 重载后执行置顶规则顺序与规则集 provider 条数校验
        let rulesResponse = try await client.getRules()
        var validation = ClashRuleValidator.validateRuleOrder(
            rules: rulesResponse.rules,
            blockProviderName: blockProviderName,
            managedProviderName: managedProviderName,
            wgOutboundName: outbound,
            allowLAN: allowLAN
        )

        if let providersResponse = try? await client.getRuleProviders() {
            if let managedProvider = providersResponse.providers[managedProviderName] {
                let actualCount = managedProvider.ruleCount ?? ruleSets.managedRules.count
                if actualCount < ruleSets.managedRules.count {
                    validation.isValid = false
                    validation.issues.append(
                        "围栏规则集 \(managedProviderName) 重载后规则数不足（当前 \(actualCount)，预期至少 \(ruleSets.managedRules.count)）"
                    )
                }
            } else {
                validation.isValid = false
                validation.issues.append("缺少围栏规则集 provider：\(managedProviderName)")
            }

            if let blockProvider = providersResponse.providers[blockProviderName] {
                let actualBlockCount = blockProvider.ruleCount ?? ruleSets.blockRules.count
                if actualBlockCount < ruleSets.blockRules.count {
                    validation.isValid = false
                    validation.issues.append(
                        "阻断规则集 \(blockProviderName) 重载后规则数不足（当前 \(actualBlockCount)，预期至少 \(ruleSets.blockRules.count)）"
                    )
                }
            } else {
                validation.isValid = false
                validation.issues.append("缺少阻断规则集 provider：\(blockProviderName)")
            }
        }

        return ClashVergePatchResult(
            mergeYAMLURL: mergeYAMLURL,
            scriptJSURL: scriptJSURL,
            dnsConfigURL: dnsConfigURL,
            runtimeConfigURL: runtimeConfigURL,
            alignedTUNEnabled: alignedTUNEnabled,
            ruleValidation: validation
        )
    }

    // MARK: - Script.js Helpers

    private func stripExistingRouteGuardBlock(from content: String) -> String {
        guard let beginRange = content.range(of: Self.scriptBeginMarker),
              let endRange = content.range(of: Self.scriptEndMarker, range: beginRange.upperBound..<content.endIndex) else {
            return content
        }
        var stripped = content
        stripped.removeSubrange(beginRange.lowerBound..<endRange.upperBound)
        return stripped
    }

    private func containsRGUserMain(in content: String) -> Bool {
        content.range(of: #"\b__rgUserMain\b"#, options: .regularExpression) != nil
    }

    private func wrapUserMainFunction(in content: String) -> String {
        // 优先匹配标准 `function main(`
        if let range = content.range(of: #"\bfunction\s+main\s*\("#, options: .regularExpression) {
            return content.replacingCharacters(in: range, with: "function __rgUserMain(")
        }
        // 兼容 `const/let/var main =`
        if let range = content.range(of: #"\b(const|let|var)\s+main\s*="#, options: .regularExpression) {
            return content.replacingCharacters(in: range, with: "const __rgUserMain =")
        }
        return content
    }

    internal func renderScriptJSBlock(
        ruleSets: GeneratedRuleSets,
        wgOutboundName: String,
        allowLAN: Bool
    ) -> String {
        let managedNameJSON = Self.jsonLiteral(managedProviderName)
        let blockNameJSON = Self.jsonLiteral(blockProviderName)
        let outboundJSON = Self.jsonLiteral(wgOutboundName)
        let managedPayloadJSON = Self.jsonLiteral(ruleSets.managedRules)
        let blockPayloadJSON = Self.jsonLiteral(ruleSets.blockRules)
        let nameserversJSON = Self.jsonLiteral(defaultProxyServerNameservers)
        let allowLANLiteral = allowLAN ? "true" : "false"

        return """
        \(Self.scriptBeginMarker)
        function main(config, profileName) {
          if (typeof __rgUserMain === "function") {
            const nextConfig = __rgUserMain(config, profileName);
            if (nextConfig && typeof nextConfig === "object") {
              config = nextConfig;
            }
          }
          if (!config || typeof config !== "object") {
            config = {};
          }

          const rgManagedProvider = \(managedNameJSON);
          const rgBlockProvider = \(blockNameJSON);
          const rgOutbound = \(outboundJSON);
          const rgAllowLAN = \(allowLANLiteral);
          const rgDefaultProxyNS = \(nameserversJSON);

          config.mode = "rule";
          config.ipv6 = false;
          config["find-process-mode"] = "always";

          config.dns = (config.dns && typeof config.dns === "object") ? config.dns : {};
          config.dns["respect-rules"] = true;
          config.dns.ipv6 = false;
          if (!Array.isArray(config.dns["proxy-server-nameserver"]) || config.dns["proxy-server-nameserver"].length === 0) {
            config.dns["proxy-server-nameserver"] = rgDefaultProxyNS.slice();
          }

          config["rule-providers"] = (config["rule-providers"] && typeof config["rule-providers"] === "object")
            ? config["rule-providers"]
            : {};
          config["rule-providers"][rgManagedProvider] = {
            type: "inline",
            behavior: "classical",
            payload: \(managedPayloadJSON)
          };
          config["rule-providers"][rgBlockProvider] = {
            type: "inline",
            behavior: "classical",
            payload: \(blockPayloadJSON)
          };

          const isPrivateCIDR = (cidr) => {
            const prefixes = ["10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.2", "172.30.", "172.31.", "192.168.", "169.254.", "FC", "FD", "FE80:"];
            return prefixes.some((p) => cidr.startsWith(p));
          };

          const isAllowedPreceding = (ruleStr) => {
            const parts = String(ruleStr).split(",").map((s) => s.trim());
            if (parts.length < 3) return false;
            const typeUpper = parts[0].toUpperCase();
            const payloadUpper = parts[1].toUpperCase();
            const proxyUpper = parts[2].toUpperCase();
            if (proxyUpper !== "DIRECT") return false;
            if (typeUpper === "IP-CIDR" || typeUpper === "IPCIDR" || typeUpper === "IP-CIDR6" || typeUpper === "IPCIDR6") {
              if (payloadUpper.endsWith("/32") || payloadUpper.endsWith("/128")) return true;
              if (payloadUpper.startsWith("127.") || payloadUpper === "::1/128") return true;
              if (rgAllowLAN && isPrivateCIDR(payloadUpper)) return true;
            }
            if (rgAllowLAN) {
              if (typeUpper === "GEOIP" && (payloadUpper === "LAN" || payloadUpper === "PRIVATE")) return true;
              if (typeUpper === "GEOSITE" && (payloadUpper === "LAN" || payloadUpper === "PRIVATE")) return true;
              if ((typeUpper === "RULE-SET" || typeUpper === "RULESET") && (payloadUpper.includes("LAN") || payloadUpper.includes("PRIVATE"))) return true;
            }
            return false;
          };

          const isRGRule = (ruleStr) => {
            const parts = String(ruleStr).split(",").map((s) => s.trim());
            if (parts.length < 3) return false;
            const typeUpper = parts[0].toUpperCase();
            return (typeUpper === "RULE-SET" || typeUpper === "RULESET") &&
              (parts[1] === rgBlockProvider || parts[1] === rgManagedProvider);
          };

          const existingRules = Array.isArray(config.rules)
            ? config.rules.filter((r) => typeof r === "string" && r.trim().length > 0 && !isRGRule(r))
            : [];
          const leading = [];
          const rest = [];
          let inPrefix = true;
          for (const rule of existingRules) {
            if (inPrefix && isAllowedPreceding(rule)) {
              leading.push(rule);
            } else {
              inPrefix = false;
              rest.push(rule);
            }
          }

          const hasProxiesField = Object.prototype.hasOwnProperty.call(config, "proxies");
          const hasProxyGroupsField = Object.prototype.hasOwnProperty.call(config, "proxy-groups");
          const hasProxyProvidersField = Object.prototype.hasOwnProperty.call(config, "proxy-providers");
          const hasRuntimeProfileFields =
            Object.prototype.hasOwnProperty.call(config, "mixed-port") ||
            Object.prototype.hasOwnProperty.call(config, "port") ||
            Object.prototype.hasOwnProperty.call(config, "external-controller") ||
            Object.prototype.hasOwnProperty.call(config, "external-controller-unix") ||
            Object.prototype.hasOwnProperty.call(config, "tun");

          const proxyList = Array.isArray(config.proxies) ? config.proxies : [];
          const groupList = Array.isArray(config["proxy-groups"]) ? config["proxy-groups"] : [];
          const hasProxySchema =
            hasProxiesField || hasProxyGroupsField || hasProxyProvidersField || hasRuntimeProfileFields;

          const hasNamedOutbound = (name) => {
            if (typeof name !== "string" || name.length === 0) {
              return false;
            }
            const upper = name.toUpperCase();
            if (["DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"].includes(upper)) {
              return true;
            }
            if (proxyList.some((p) => p && typeof p === "object" && p.name === name)) {
              return true;
            }
            if (groupList.some((g) => g && typeof g === "object" && g.name === name)) {
              return true;
            }
            return false;
          };

          // 若配置声明了 proxies / proxy-groups / proxy-providers（含 null、空数组或纯 provider 配置）
          // 或为完整 Verge 运行配置，且目标节点不在 proxies / proxy-groups 中，则 fail-closed 回退为 REJECT：
          // 既遵守 F1/F4 防泄漏红线，也避免 Clash Verge 2.5.x 切换订阅校验 clash-verge-check.yaml 时报 proxy not found
          const effectiveOutbound = (!hasProxySchema || hasNamedOutbound(rgOutbound)) ? rgOutbound : "REJECT";

          config.rules = [
            ...leading,
            `RULE-SET,${rgBlockProvider},REJECT`,
            `RULE-SET,${rgManagedProvider},${effectiveOutbound}`,
            ...rest
          ];

          return config;
        }
        \(Self.scriptEndMarker)
        """
    }

    // MARK: - Merge & Runtime YAML Hardening Helpers

    /// 清理 Merge.yaml 中可能残留的 RouteGuard 置顶规则（`prepend-rules` / `append-rules` / `rules`），
    /// 避免在 Clash Verge 合并其他订阅时注入不存在的出站名或与 Script.js 冲突；清理后若节为空则移除该空节。
    private func stripRouteGuardRulesFromMergeYAML(_ yaml: String) -> String {
        var lines = YAMLConfigEditor.splitLines(yaml)
        let ruleSectionKeys = ["prepend-rules", "append-rules", "rules"]

        for key in ruleSectionKeys {
            guard let range = YAMLConfigEditor.findTopLevelSectionRange(key: key, in: lines) else {
                continue
            }
            let body = Array(lines[(range.lowerBound + 1)..<range.upperBound])
            var keptBody: [String] = []
            var removedAny = false
            var remainingRuleItems = 0

            for line in body {
                if YAMLConfigEditor.isSequenceItemLine(line),
                   isRouteGuardMergeRuleLine(line) {
                    removedAny = true
                    continue
                }
                if YAMLConfigEditor.isSequenceItemLine(line) {
                    remainingRuleItems += 1
                }
                keptBody.append(line)
            }

            guard removedAny else { continue }
            if remainingRuleItems == 0 {
                lines.removeSubrange(range)
            } else {
                lines.replaceSubrange(range, with: [lines[range.lowerBound]] + keptBody)
            }
        }

        return YAMLConfigEditor.joinLines(lines)
    }

    private func isRouteGuardMergeRuleLine(_ line: String) -> Bool {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        guard trimmed.hasPrefix("-") else { return false }
        let afterDash = String(trimmed.dropFirst()).trimmingCharacters(in: .whitespaces)
        let unquoted = YAMLConfigEditor.unquote(afterDash)
        let parts = unquoted.split(separator: ",", omittingEmptySubsequences: false)
            .map { $0.trimmingCharacters(in: .whitespaces) }
        guard parts.count >= 3 else { return false }
        let typeUpper = parts[0].uppercased()
        guard typeUpper == "RULE-SET" || typeUpper == "RULESET" else { return false }
        return parts[1] == managedProviderName || parts[1] == blockProviderName
    }

    private static func isPayloadUnsupportedError(_ error: Error) -> Bool {
        guard case ClashAPIError.httpError(statusCode: 400, let body) = error else {
            return false
        }
        let normalized = body.lowercased()
        return normalized.contains("payload")
            && (normalized.contains("unsupported") || normalized.contains("not support"))
    }

    private static func readTUNEnableFromYAML(_ yaml: String) -> Bool? {
        let lines = YAMLConfigEditor.splitLines(yaml)
        guard let range = YAMLConfigEditor.findTopLevelSectionRange(key: "tun", in: lines) else {
            return nil
        }
        let body = lines[(range.lowerBound + 1)..<range.upperBound]
        let childIndent = body.first(where: { !YAMLConfigEditor.isBlankOrComment($0) }).map(YAMLConfigEditor.leadingSpaces) ?? 2
        for line in body {
            guard YAMLConfigEditor.mappingKey(of: line, expectedIndent: childIndent) == "enable",
                  let colonIdx = line.firstIndex(of: ":") else {
                continue
            }
            let rawValue = String(line[line.index(after: colonIdx)...])
            let normalized = ClashConfigDiscovery.parseYAMLScalarValue(rawValue).lowercased()
            if normalized == "true" { return true }
            if normalized == "false" { return false }
        }
        return nil
    }

    private static func yamlDeclaresProxySchema(_ yaml: String) -> Bool {
        let lines = YAMLConfigEditor.splitLines(yaml)
        for key in ["proxies", "proxy-groups", "proxy-providers"] {
            if YAMLConfigEditor.findTopLevelSectionRange(key: key, in: lines) != nil {
                return true
            }
        }
        return false
    }

    private static func jsonLiteral<T: Encodable>(_ value: T) -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.withoutEscapingSlashes]
        guard let data = try? encoder.encode(value),
              let string = String(data: data, encoding: .utf8) else {
            return "null"
        }
        return string
    }
}
