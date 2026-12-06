import Foundation

/// 置顶规则顺序校验与出站节点合规校验（K5 / v1.4：允许任意非策略组、非内建伪出站的独立代理叶子节点）
public enum ClashRuleValidator {
    /// 校验目标出站是否为合规的独立代理叶子节点（支持 WireGuard / VLESS / VMess / SS / Trojan / Hysteria2 等任意代理协议；
    /// 严格禁止策略组及 DIRECT / REJECT / PASS / COMPATIBLE 等内建伪出站）
    public static func validateOutboundSafety(
        outboundName: String,
        proxies: [String: ClashProxyInfo]
    ) -> OutboundSafetyStatus {
        let trimmed = outboundName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return .notConfigured
        }

        let upper = trimmed.uppercased()
        if ClashProxyInfo.builtInNonProxyNames.contains(upper) {
            return .builtInNonProxy(name: trimmed, type: upper)
        }

        guard let info = proxies[trimmed] else {
            return .missing(name: trimmed)
        }

        if info.isStrategyGroup {
            return .strategyGroup(name: trimmed, type: info.type)
        }

        guard info.isSelectableProxyLeaf else {
            return .builtInNonProxy(name: trimmed, type: info.type)
        }

        return .validProxyLeaf
    }

    /// 校验置顶规则顺序：
    /// 1. 前置仅允许 /32 WireGuard 服务端防自环 DIRECT 规则，以及（若 allowLAN=true）LAN/PRIVATE 规则
    /// 2. `RULE-SET,<blockProvider>,REJECT` 必须严格排在 `RULE-SET,<managedProvider>,<wgOutbound>` 之前
    public static func validateRuleOrder(
        rules: [ClashRule],
        blockProviderName: String = "managed-apps-block",
        managedProviderName: String = "managed-apps",
        wgOutboundName: String,
        allowLAN: Bool
    ) -> RuleOrderValidation {
        var issues: [String] = []
        var blockIdx: Int?
        var managedIdx: Int?

        for (index, rule) in rules.enumerated() {
            let typeUpper = rule.type.uppercased()
            let payload = rule.payload.trimmingCharacters(in: .whitespacesAndNewlines)
            let proxy = rule.proxy.trimmingCharacters(in: .whitespacesAndNewlines)

            if typeUpper == "RULE-SET" || typeUpper == "RULESET" {
                if payload == blockProviderName && proxy.uppercased() == "REJECT" && blockIdx == nil {
                    blockIdx = index
                } else if payload == managedProviderName && proxy == wgOutboundName && managedIdx == nil {
                    managedIdx = index
                }
            }
        }

        guard let bIdx = blockIdx else {
            issues.append("缺少置顶阻断规则：RULE-SET,\(blockProviderName),REJECT")
            if managedIdx == nil {
                issues.append("缺少置顶专线规则：RULE-SET,\(managedProviderName),\(wgOutboundName)")
            }
            return RuleOrderValidation(isValid: false, blockRuleIndex: nil, managedRuleIndex: managedIdx, issues: issues)
        }

        guard let mIdx = managedIdx else {
            issues.append("缺少置顶专线规则：RULE-SET,\(managedProviderName),\(wgOutboundName)")
            return RuleOrderValidation(isValid: false, blockRuleIndex: bIdx, managedRuleIndex: nil, issues: issues)
        }

        if bIdx >= mIdx {
            issues.append("规则顺序错误：\(blockProviderName)（索引 \(bIdx)）必须排在 \(managedProviderName)（索引 \(mIdx)）之前")
        }

        // 检查置顶规则之前是否存在不被允许的拦截规则
        for index in 0..<bIdx {
            let rule = rules[index]
            if !isAllowedPrecedingRule(rule, allowLAN: allowLAN) {
                issues.append("置顶规则前存在非白名单规则（索引 \(index)）：\(rule.type),\(rule.payload),\(rule.proxy)")
            }
        }

        // 检查 block 与 managed 之间是否插入了非白名单规则
        if mIdx > bIdx + 1 {
            for index in (bIdx + 1)..<mIdx {
                let rule = rules[index]
                if !isAllowedPrecedingRule(rule, allowLAN: allowLAN) {
                    issues.append("双规则集之间存在非白名单规则（索引 \(index)）：\(rule.type),\(rule.payload),\(rule.proxy)")
                }
            }
        }

        return RuleOrderValidation(
            isValid: issues.isEmpty,
            blockRuleIndex: bIdx,
            managedRuleIndex: mIdx,
            issues: issues
        )
    }

    /// 判断某条规则是否允许出现在围栏置顶规则之前：
    /// - `/32` WireGuard 服务端直连规则（IP-CIDR ... /32 -> DIRECT）
    /// - 回环地址直连（127.0.0.0/8, ::1/128 -> DIRECT）
    /// - 当 allowLAN == true 时，允许 LAN / PRIVATE / RFC1918 私网直连规则
    public static func isAllowedPrecedingRule(_ rule: ClashRule, allowLAN: Bool) -> Bool {
        let typeUpper = rule.type.uppercased()
        let payloadUpper = rule.payload.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        let proxyUpper = rule.proxy.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()

        guard proxyUpper == "DIRECT" else { return false }

        if typeUpper == "IP-CIDR" || typeUpper == "IPCIDR" || typeUpper == "IP-CIDR6" || typeUpper == "IPCIDR6" {
            let cidrPart = payloadUpper.split(separator: ",").first.map(String.init) ?? payloadUpper
            if cidrPart.hasSuffix("/32") || cidrPart.hasSuffix("/128") {
                return true
            }
            if cidrPart.hasPrefix("127.") || cidrPart == "::1/128" {
                return true
            }
            if allowLAN && isPrivateCIDR(cidrPart) {
                return true
            }
        }

        if allowLAN {
            if typeUpper == "GEOIP" && (payloadUpper == "LAN" || payloadUpper == "PRIVATE") {
                return true
            }
            if typeUpper == "GEOSITE" && (payloadUpper == "PRIVATE" || payloadUpper == "LAN") {
                return true
            }
            if (typeUpper == "RULE-SET" || typeUpper == "RULESET") && (payloadUpper.contains("LAN") || payloadUpper.contains("PRIVATE")) {
                return true
            }
        }

        return false
    }

    private static func isPrivateCIDR(_ cidr: String) -> Bool {
        let prefixes = ["10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.2", "172.30.", "172.31.", "192.168.", "169.254.", "FC", "FD", "FE80:"]
        return prefixes.contains { cidr.hasPrefix($0) }
    }
}
