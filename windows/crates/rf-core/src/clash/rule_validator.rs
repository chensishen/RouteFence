//! 置顶规则顺序校验与出站节点合规校验。
//!
//! 移植自 `Sources/RouteGuardCore/Clash/ClashRuleValidator.swift`（K5 / v1.4）。
//!
//! # 用途
//! 校验 mihomo 运行时 `/rules` 返回的实际规则是否符合围栏要求，以及目标出站是否为合规的
//! 独立代理叶子节点。校验的是内核实际生效的规则，而不是磁盘上的配置，所以能发现
//! 「配置已写入但未生效」「规则被订阅覆盖」这类问题。
//!
//! # 公开接口
//! - [`validate_outbound_safety`]：判断出站名称是否可用作专属出站。
//! - [`validate_rule_order`]：校验置顶双规则集的顺序与前置规则。
//! - [`is_allowed_preceding_rule`]：判断单条规则能否排在围栏规则之前。
//!
//! # 设计取舍
//! Swift 版用无参数标签的默认值（`blockProviderName: String = "managed-apps-block"`），
//! Rust 没有默认参数，因此规则集名称作为显式参数传入，调用方使用
//! `managed-apps` / `managed-apps-block` 这两个默认名称。
//!
//! # 校验口径（与 Swift 版一致）
//! 1. 前置只允许 `/32` 或 `/128` 的 `IP-CIDR` 直连规则（用于 WireGuard 服务端防自环）、
//!    回环地址直连，以及 `allow_lan` 为真时的 LAN / 私网直连规则。
//! 2. `RULE-SET,<block>,REJECT` 必须严格排在 `RULE-SET,<managed>,<outbound>` 之前。
//! 3. 两条规则之间不允许插入其他规则。
//!
//! # 已知局限（照原样移植，未修改行为）
//! - 私网判断用字符串前缀，因此 `172.2` 这一条同时覆盖 `172.20.*` 到 `172.29.*`，
//!   这些并非 RFC 1918 私网地址。
//! - 同样因为前缀匹配，任意 `/32` 的 `IP-CIDR` 直连规则都被视为「允许的前置规则」，
//!   包括并非 WireGuard 服务端的地址。
//! - 匹配到的第一条同名规则生效；如果用户配置里更靠前的位置另有一条指向不同出站的
//!   `managed-apps` 规则，校验不会报告。

use crate::models::{ClashProxyInfo, ClashRule, OutboundSafetyStatus, RuleOrderValidation};

/// 默认的围栏规则集名称。
pub const DEFAULT_MANAGED_PROVIDER_NAME: &str = "managed-apps";
/// 默认的阻断规则集名称。
pub const DEFAULT_BLOCK_PROVIDER_NAME: &str = "managed-apps-block";

/// 校验目标出站是否为合规的独立代理叶子节点。
///
/// 允许任意代理协议的具体节点（WireGuard / VLESS / VMess / SS / Trojan / Hysteria2 等）；
/// 策略组以及 `DIRECT` / `REJECT` / `PASS` / `COMPATIBLE` 等内建伪出站一律拒绝。
///
/// `proxies` 是 `/proxies` 响应中的名称到节点信息的映射。
pub fn validate_outbound_safety(
    outbound_name: &str,
    proxies: &std::collections::BTreeMap<String, ClashProxyInfo>,
) -> OutboundSafetyStatus {
    let trimmed = outbound_name.trim();
    if trimmed.is_empty() {
        return OutboundSafetyStatus::NotConfigured;
    }

    let upper = trimmed.to_uppercase();
    if ClashProxyInfo::BUILT_IN_NON_PROXY_NAMES.contains(&upper.as_str()) {
        return OutboundSafetyStatus::BuiltInNonProxy {
            name: trimmed.to_string(),
            type_: upper,
        };
    }

    let Some(info) = proxies.get(trimmed) else {
        return OutboundSafetyStatus::Missing(trimmed.to_string());
    };

    if info.is_strategy_group() {
        return OutboundSafetyStatus::StrategyGroup {
            name: trimmed.to_string(),
            type_: info.proxy_type.clone(),
        };
    }

    if !info.is_selectable_proxy_leaf() {
        return OutboundSafetyStatus::BuiltInNonProxy {
            name: trimmed.to_string(),
            type_: info.proxy_type.clone(),
        };
    }

    OutboundSafetyStatus::ValidProxyLeaf
}

/// 校验置顶规则的顺序。
///
/// 返回的 [`RuleOrderValidation`] 中，`issues` 为空表示通过；`block_rule_index` 与
/// `managed_rule_index` 是两条规则在 `rules` 中的下标，未找到时为 `None`。
pub fn validate_rule_order(
    rules: &[ClashRule],
    block_provider_name: &str,
    managed_provider_name: &str,
    wg_outbound_name: &str,
    allow_lan: bool,
) -> RuleOrderValidation {
    let mut issues: Vec<String> = Vec::new();
    let mut block_idx: Option<usize> = None;
    let mut managed_idx: Option<usize> = None;

    for (index, rule) in rules.iter().enumerate() {
        let type_upper = rule.rule_type.to_uppercase();
        let payload = rule.payload.trim();
        let proxy = rule.proxy.trim();

        if type_upper == "RULE-SET" || type_upper == "RULESET" {
            if payload == block_provider_name && proxy.to_uppercase() == "REJECT" && block_idx.is_none() {
                block_idx = Some(index);
            } else if payload == managed_provider_name
                && proxy == wg_outbound_name
                && managed_idx.is_none()
            {
                managed_idx = Some(index);
            }
        }
    }

    let Some(b_idx) = block_idx else {
        issues.push(format!(
            "缺少置顶阻断规则：RULE-SET,{block_provider_name},REJECT"
        ));
        if managed_idx.is_none() {
            issues.push(format!(
                "缺少置顶专线规则：RULE-SET,{managed_provider_name},{wg_outbound_name}"
            ));
        }
        return RuleOrderValidation {
            is_valid: false,
            block_rule_index: None,
            managed_rule_index: managed_idx,
            issues,
        };
    };

    let Some(m_idx) = managed_idx else {
        issues.push(format!(
            "缺少置顶专线规则：RULE-SET,{managed_provider_name},{wg_outbound_name}"
        ));
        return RuleOrderValidation {
            is_valid: false,
            block_rule_index: Some(b_idx),
            managed_rule_index: None,
            issues,
        };
    };

    if b_idx >= m_idx {
        issues.push(format!(
            "规则顺序错误：{block_provider_name}（索引 {b_idx}）必须排在 {managed_provider_name}（索引 {m_idx}）之前"
        ));
    }

    // 置顶规则之前不允许出现白名单以外的规则。
    for (index, rule) in rules.iter().enumerate().take(b_idx) {
        if !is_allowed_preceding_rule(rule, allow_lan) {
            issues.push(format!(
                "置顶规则前存在非白名单规则（索引 {index}）：{},{},{}",
                rule.rule_type, rule.payload, rule.proxy
            ));
        }
    }

    // 两条围栏规则之间不允许插入白名单以外的规则。
    if m_idx > b_idx + 1 {
        for (index, rule) in rules.iter().enumerate().take(m_idx).skip(b_idx + 1) {
            if !is_allowed_preceding_rule(rule, allow_lan) {
                issues.push(format!(
                    "双规则集之间存在非白名单规则（索引 {index}）：{},{},{}",
                    rule.rule_type, rule.payload, rule.proxy
                ));
            }
        }
    }

    RuleOrderValidation {
        is_valid: issues.is_empty(),
        block_rule_index: Some(b_idx),
        managed_rule_index: Some(m_idx),
        issues,
    }
}

/// 判断某条规则是否允许排在围栏置顶规则之前。
///
/// 允许的情况：
/// - `/32`（IPv4）或 `/128`（IPv6）的 `IP-CIDR` / `IP-CIDR6` 直连规则；
/// - 回环地址直连（`127.0.0.0/8`、`::1/128`）；
/// - `allow_lan` 为真时，LAN / PRIVATE / RFC 1918 私网的直连规则。
pub fn is_allowed_preceding_rule(rule: &ClashRule, allow_lan: bool) -> bool {
    let type_upper = rule.rule_type.to_uppercase();
    let payload_upper = rule.payload.trim().to_uppercase();
    let proxy_upper = rule.proxy.trim().to_uppercase();

    if proxy_upper != "DIRECT" {
        return false;
    }

    if matches!(type_upper.as_str(), "IP-CIDR" | "IPCIDR" | "IP-CIDR6" | "IPCIDR6") {
        let cidr_part = payload_upper
            .split(',')
            .next()
            .unwrap_or(payload_upper.as_str());
        if cidr_part.ends_with("/32") || cidr_part.ends_with("/128") {
            return true;
        }
        if cidr_part.starts_with("127.") || cidr_part == "::1/128" {
            return true;
        }
        if allow_lan && is_private_cidr(cidr_part) {
            return true;
        }
    }

    if allow_lan {
        if type_upper == "GEOIP" && (payload_upper == "LAN" || payload_upper == "PRIVATE") {
            return true;
        }
        if type_upper == "GEOSITE" && (payload_upper == "PRIVATE" || payload_upper == "LAN") {
            return true;
        }
        if (type_upper == "RULE-SET" || type_upper == "RULESET")
            && (payload_upper.contains("LAN") || payload_upper.contains("PRIVATE"))
        {
            return true;
        }
    }

    false
}

/// 判断 CIDR 是否属于私网地址段（对应 Swift `isPrivateCIDR`）。
///
/// 按字符串前缀匹配，与 Swift 版保持一致；`172.2` 一条同时覆盖 `172.20.*`–`172.29.*`，
/// 其中只有 `172.20.*`–`172.31.*` 是 RFC 1918 私网。
fn is_private_cidr(cidr: &str) -> bool {
    const PREFIXES: [&str; 13] = [
        "10.",
        "172.16.",
        "172.17.",
        "172.18.",
        "172.19.",
        "172.2",
        "172.30.",
        "172.31.",
        "192.168.",
        "169.254.",
        "FC",
        "FD",
        "FE80:",
    ];
    PREFIXES.iter().any(|prefix| cidr.starts_with(prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(rule_type: &str, payload: &str, proxy: &str) -> ClashRule {
        ClashRule {
            rule_type: rule_type.to_string(),
            payload: payload.to_string(),
            proxy: proxy.to_string(),
            size: None,
        }
    }

    fn check(rules: &[ClashRule], outbound: &str, allow_lan: bool) -> RuleOrderValidation {
        validate_rule_order(
            rules,
            DEFAULT_BLOCK_PROVIDER_NAME,
            DEFAULT_MANAGED_PROVIDER_NAME,
            outbound,
            allow_lan,
        )
    }

    #[test]
    fn accepts_wg_endpoint_and_lan_rules_when_allow_lan() {
        let rules = [
            rule("IP-CIDR", "203.0.113.10/32", "DIRECT"),
            rule("GEOIP", "LAN", "DIRECT"),
            rule("IP-CIDR", "192.168.0.0/16", "DIRECT"),
            rule("RULE-SET", "managed-apps-block", "REJECT"),
            rule("RULE-SET", "managed-apps", "US-Oregon-WG"),
            rule("MATCH", "", "DIRECT"),
        ];
        let valid = check(&rules, "US-Oregon-WG", true);
        assert!(valid.is_valid);
        assert_eq!(valid.block_rule_index, Some(3));
        assert_eq!(valid.managed_rule_index, Some(4));

        // allow_lan == false 时，前置的 LAN 规则不得放行。
        let invalid = check(&rules, "US-Oregon-WG", false);
        assert!(!invalid.is_valid);
        assert_eq!(invalid.issues.len(), 2);
    }

    #[test]
    fn accepts_only_wg_endpoint_when_allow_lan_is_off() {
        let rules = [
            rule("IP-CIDR", "203.0.113.10/32", "DIRECT"),
            rule("RULE-SET", "managed-apps-block", "REJECT"),
            rule("RULE-SET", "managed-apps", "US-Oregon-WG"),
            rule("MATCH", "", "DIRECT"),
        ];
        assert!(check(&rules, "US-Oregon-WG", false).is_valid);
    }

    #[test]
    fn rejects_reversed_hijacked_and_missing_rules() {
        // 顺序颠倒。
        let reversed = [
            rule("RULE-SET", "managed-apps", "US-Oregon-WG"),
            rule("RULE-SET", "managed-apps-block", "REJECT"),
        ];
        assert!(!check(&reversed, "US-Oregon-WG", false).is_valid);

        // 置顶规则前存在非白名单规则。
        let hijacked = [
            rule("DOMAIN-SUFFIX", "google.com", "DIRECT"),
            rule("RULE-SET", "managed-apps-block", "REJECT"),
            rule("RULE-SET", "managed-apps", "US-Oregon-WG"),
        ];
        assert!(!check(&hijacked, "US-Oregon-WG", true).is_valid);

        // 两条围栏规则之间插入规则。
        let interleaved = [
            rule("RULE-SET", "managed-apps-block", "REJECT"),
            rule("DOMAIN-SUFFIX", "google.com", "DIRECT"),
            rule("RULE-SET", "managed-apps", "US-Oregon-WG"),
        ];
        assert!(!check(&interleaved, "US-Oregon-WG", true).is_valid);

        // 缺少专线规则。
        let missing_managed = [rule("RULE-SET", "managed-apps-block", "REJECT")];
        let result = check(&missing_managed, "US-Oregon-WG", false);
        assert!(!result.is_valid);
        assert_eq!(result.block_rule_index, Some(0));
        assert_eq!(result.managed_rule_index, None);

        // 缺少阻断规则。
        let missing_block = [rule("RULE-SET", "managed-apps", "US-Oregon-WG")];
        let result = check(&missing_block, "US-Oregon-WG", false);
        assert!(!result.is_valid);
        assert_eq!(result.block_rule_index, None);
        assert_eq!(result.managed_rule_index, Some(0));
        assert_eq!(result.issues.len(), 1);
    }

    #[test]
    fn accepts_mihomo_hyphenless_rule_types() {
        // mihomo v1.19.x 的 /rules 响应使用不带连字符的类型名。
        let live = [
            rule("IPCIDR", "35.212.194.50/32", "DIRECT"),
            rule("IPCIDR", "127.0.0.0/8", "DIRECT"),
            rule("IPCIDR6", "::1/128", "DIRECT"),
            rule("RuleSet", "managed-apps-block", "REJECT"),
            rule("RuleSet", "managed-apps", "US-Oregon-Reality"),
            rule("Match", "", "PROXY"),
        ];
        let result = check(&live, "US-Oregon-Reality", false);
        assert!(result.is_valid);
        assert!(result.issues.is_empty());
        assert_eq!(result.block_rule_index, Some(3));
        assert_eq!(result.managed_rule_index, Some(4));

        let lan = [
            rule("IPCIDR", "35.212.194.50/32", "DIRECT"),
            rule("IPCIDR", "192.168.0.0/16", "DIRECT"),
            rule("RuleSet", "private-lan", "DIRECT"),
            rule("RuleSet", "managed-apps-block", "REJECT"),
            rule("RuleSet", "managed-apps", "US-Oregon-Reality"),
        ];
        assert!(check(&lan, "US-Oregon-Reality", true).is_valid);
        assert!(!check(&lan, "US-Oregon-Reality", false).is_valid);
    }

    #[test]
    fn outbound_safety_accepts_leaves_and_rejects_groups_and_builtins() {
        let info = |name: &str, proxy_type: &str| ClashProxyInfo {
            name: name.to_string(),
            proxy_type: proxy_type.to_string(),
            now: None,
            all: None,
            udp: None,
        };
        let group = |name: &str, proxy_type: &str, now: &str, all: &[&str]| ClashProxyInfo {
            name: name.to_string(),
            proxy_type: proxy_type.to_string(),
            now: Some(now.to_string()),
            all: Some(all.iter().map(|s| s.to_string()).collect()),
            udp: None,
        };
        let proxies: std::collections::BTreeMap<String, ClashProxyInfo> = [
            ("US-WG", info("US-WG", "WireGuard")),
            ("JP-WG-Lower", info("JP-WG-Lower", "wireguard")),
            ("US-Reality", info("US-Reality", "Vless")),
            ("SS-Leaf", info("SS-Leaf", "Shadowsocks")),
            ("Trojan-HK", info("Trojan-HK", "Trojan")),
            ("Hy2-SG", info("Hy2-SG", "Hysteria2")),
            (
                "SelectorGroup",
                group("SelectorGroup", "Selector", "US-WG", &["US-WG", "DIRECT"]),
            ),
            (
                "FallbackGroup",
                group("FallbackGroup", "Fallback", "US-WG", &["US-WG", "DIRECT"]),
            ),
            ("URLTestGroup", group("URLTestGroup", "URLTest", "US-WG", &["US-WG"])),
            ("LoadBalanceGroup", group("LoadBalanceGroup", "LoadBalance", "", &["US-WG"])),
            ("DIRECT", info("DIRECT", "Direct")),
            ("REJECT", info("REJECT", "Reject")),
            ("REJECT-DROP", info("REJECT-DROP", "RejectDrop")),
            ("PASS", info("PASS", "Pass")),
            ("COMPATIBLE", info("COMPATIBLE", "Compatible")),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();

        for leaf in ["US-WG", "JP-WG-Lower", "US-Reality", "SS-Leaf", "Trojan-HK", "Hy2-SG"] {
            assert_eq!(
                validate_outbound_safety(leaf, &proxies),
                OutboundSafetyStatus::ValidProxyLeaf,
                "{leaf}"
            );
        }
        assert_eq!(
            validate_outbound_safety("", &proxies),
            OutboundSafetyStatus::NotConfigured
        );
        assert_eq!(
            validate_outbound_safety("NonExistent", &proxies),
            OutboundSafetyStatus::Missing("NonExistent".to_string())
        );

        for name in ["SelectorGroup", "FallbackGroup", "URLTestGroup", "LoadBalanceGroup"] {
            let status = validate_outbound_safety(name, &proxies);
            assert!(!status.is_valid(), "{name}");
            assert!(
                matches!(status, OutboundSafetyStatus::StrategyGroup { .. }),
                "expected strategy group for {name}"
            );
        }

        for name in ["DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"] {
            let status = validate_outbound_safety(name, &proxies);
            assert!(!status.is_valid(), "{name}");
            assert!(
                matches!(status, OutboundSafetyStatus::BuiltInNonProxy { .. }),
                "expected built-in non-proxy for {name}"
            );
        }
    }

    #[test]
    fn preceding_rule_requires_direct_proxy() {
        assert!(is_allowed_preceding_rule(
            &rule("IP-CIDR", "203.0.113.10/32", "DIRECT"),
            false
        ));
        // 同样的网段指向代理时不放行。
        assert!(!is_allowed_preceding_rule(
            &rule("IP-CIDR", "203.0.113.10/32", "PROXY"),
            false
        ));
        // 非回环、非 /32 的网段在 allow_lan 关闭时不放行。
        assert!(!is_allowed_preceding_rule(
            &rule("IP-CIDR", "192.168.0.0/16", "DIRECT"),
            false
        ));
    }
}
