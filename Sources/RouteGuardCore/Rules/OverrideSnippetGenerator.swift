import Foundation

/// 生成供用户复制的覆写配置片段（FlClash / 通用 Mihomo YAML 覆写片段 & Clash Verge Rev 全局脚本片段）
public enum OverrideSnippetGenerator {
    /// 生成 FlClash / 通用 Mihomo YAML 覆写片段
    public static func generateFlClashYAMLSnippet(
        wgOutboundName: String,
        allowLAN: Bool = false,
        managedProviderName: String = "managed-apps",
        blockProviderName: String = "managed-apps-block",
        managedProviderPath: String = "./routeguard-managed-apps.yaml",
        blockProviderPath: String = "./routeguard-managed-apps-block.yaml"
    ) -> String {
        let outbound = wgOutboundName.trimmingCharacters(in: .whitespacesAndNewlines)
        let displayOutbound = outbound.isEmpty ? "<YOUR_WG_OUTBOUND>" : outbound
        let lanRuleLine = allowLAN ? "  - GEOIP,LAN,DIRECT\n" : ""

        return """
        # RouteFence (线路围栏) FlClash / Mihomo 覆写片段
        mode: rule
        ipv6: false
        find-process-mode: always

        dns:
          enable: true
          ipv6: false
          respect-rules: true
          proxy-server-nameserver:
            - 223.5.5.5
            - 1.1.1.1

        rule-providers:
          \(managedProviderName):
            type: file
            behavior: classical
            path: \(RuleGenerator.yamlSingleQuoted(managedProviderPath))
          \(blockProviderName):
            type: file
            behavior: classical
            path: \(RuleGenerator.yamlSingleQuoted(blockProviderPath))

        rules:
        \(lanRuleLine)  - RULE-SET,\(blockProviderName),REJECT
          - RULE-SET,\(managedProviderName),\(displayOutbound)
        """
    }

    /// 生成 Clash Verge Rev 全局扩展脚本（Script.js）片段
    public static func generateClashVergeJSSnippet(
        wgOutboundName: String,
        allowLAN: Bool = false,
        managedProviderName: String = "managed-apps",
        blockProviderName: String = "managed-apps-block",
        managedRules: [String] = [],
        blockRules: [String] = []
    ) -> String {
        let outbound = wgOutboundName.trimmingCharacters(in: .whitespacesAndNewlines)
        let displayOutbound = outbound.isEmpty ? "<YOUR_WG_OUTBOUND>" : outbound
        let patcher = ClashVergeConfigPatcher(
            managedProviderName: managedProviderName,
            blockProviderName: blockProviderName
        )
        let ruleSets = GeneratedRuleSets(
            managedRules: managedRules,
            blockRules: blockRules,
            managedYAML: RuleGenerator.renderYAML(rules: managedRules),
            blockYAML: RuleGenerator.renderYAML(rules: blockRules)
        )
        return """
        // RouteFence (线路围栏) Clash Verge Rev 全局扩展脚本
        \(patcher.renderScriptJSBlock(ruleSets: ruleSets, wgOutboundName: displayOutbound, allowLAN: allowLAN))
        """
    }

    /// 便捷方法：直接基于 `AppSettings` 生成对应客户端的覆写片段
    public static func generateSnippet(
        for settings: AppSettings,
        ruleSets: GeneratedRuleSets? = nil
    ) -> String {
        switch settings.accessMode {
        case .vergeController:
            return generateClashVergeJSSnippet(
                wgOutboundName: settings.wgOutboundName,
                allowLAN: settings.allowLAN,
                managedProviderName: settings.ruleProviderName,
                blockProviderName: settings.blockRuleProviderName,
                managedRules: ruleSets?.managedRules ?? [],
                blockRules: ruleSets?.blockRules ?? []
            )
        case .flClashController, .standaloneCore:
            let managedPath = settings.ruleProviderPath.isEmpty
                ? RouteGuardPaths.flClashConfigDirectory.appendingPathComponent("routeguard-managed-apps.yaml").path
                : settings.ruleProviderPath
            let blockPath = settings.blockRuleProviderPath.isEmpty
                ? RouteGuardPaths.flClashConfigDirectory.appendingPathComponent("routeguard-managed-apps-block.yaml").path
                : settings.blockRuleProviderPath
            return generateFlClashYAMLSnippet(
                wgOutboundName: settings.wgOutboundName,
                allowLAN: settings.allowLAN,
                managedProviderName: settings.ruleProviderName,
                blockProviderName: settings.blockRuleProviderName,
                managedProviderPath: managedPath,
                blockProviderPath: blockPath
            )
        }
    }
}
