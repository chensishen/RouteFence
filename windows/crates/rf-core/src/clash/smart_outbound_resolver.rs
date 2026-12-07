//! 出站自动解析：从 Clash `/proxies` 快照中解析合规的独立代理叶子节点。
//!
//! 移植自 `Sources/RouteGuardCore/Clash/SmartOutboundResolver.swift`（v1.5）。
//!
//! # 用途
//! 决定围栏应用当前应该使用哪个出站节点。有两种模式：
//! - **跟随活跃节点**（`auto_follow_active_node == true`）：跟随用户在 Clash 主策略组里
//!   当前选中的节点，用户换节点时围栏线路随之切换。
//! - **严格锁定**（`auto_follow_active_node == false`）：固定使用配置的出站，不随策略组
//!   变化；仅在当前客户端切换时恢复该客户端上一次记住的节点。
//!
//! # 公开接口
//! - [`resolve`]：解析目标出站，返回 [`OutboundResolutionResult`]。
//! - [`resolve_active_selector_target`]：定位主策略组并展开其当前选中目标，返回
//!   [`ActiveSelectorTarget`]。
//! - [`OutboundResolutionResult`]、[`OutboundResolutionSource`]、[`ActiveSelectorTarget`]。
//!
//! # 设计取舍
//! 这是纯函数，不做 I/O：调用方传入 `/proxies` 的快照，拿到结果后自行决定是否写入
//! 配置并热重载。这样解析逻辑可以完整地用单元测试覆盖。
//!
//! # 安全约束（F1 / F4，与 Swift 版一致）
//! - 策略组、`DIRECT` / `REJECT` / `PASS` / `COMPATIBLE` 等内建伪出站绝不会被选为专属出站。
//!   用户在主策略组里选中这些节点时返回 [`OutboundResolutionResult::UnsafeActiveSelection`]，
//!   由调用方立即切入 fail-closed 阻断。
//! - 遍历策略组嵌套最多 [`MAX_TRAVERSAL_DEPTH`] 层，并带环路保护。
//! - 即便 `/proxies` 没有显式返回内建节点的条目，内建名称本身也会被拦截。

use std::collections::BTreeMap;

use crate::models::ClashProxyInfo;

/// 策略组嵌套的最大遍历深度（对应 Swift `maxTraversalDepth`）。
pub const MAX_TRAVERSAL_DEPTH: usize = 6;

/// 主策略组候选名称，按优先级排列，大小写不敏感匹配（对应 Swift `prioritySelectorNames`）。
pub const PRIORITY_SELECTOR_NAMES: [&str; 7] = [
    "PROXY",
    "Proxy",
    "节点选择",
    "代理",
    "选择节点",
    "Select",
    "Manual",
];

/// 出站自动解析的来源（对应 Swift `OutboundResolutionSource`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundResolutionSource {
    /// 与主策略组当前节点一致，无需切换。
    PinnedCurrent,
    /// 恢复该客户端上一次使用的节点。
    RememberedForClient,
    /// 跟随主策略组当前选中的叶子节点。
    ActiveSelectorLeaf,
    /// 配置里只有一个可用节点。
    SingleAvailableLeaf,
}

/// 出站自动解析的结果（对应 Swift `OutboundResolutionResult`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboundResolutionResult {
    /// 保持当前出站。
    KeepCurrent {
        name: String,
        proxy_type: String,
    },
    /// 切换到另一个出站。
    SwitchTo {
        name: String,
        proxy_type: String,
        source: OutboundResolutionSource,
        detail: String,
    },
    /// 主策略组当前选中的是内建直连或阻断节点，严禁跟随；调用方应保持 fail-closed 阻断。
    UnsafeActiveSelection {
        name: String,
        proxy_type: String,
        reason: String,
    },
    /// 没有可用的合规节点。
    Unavailable {
        reason: String,
    },
}

/// 主策略组当前选中目标的解析结果（对应 Swift `ActiveSelectorTarget`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActiveSelectorTarget {
    /// 当前选中一个合规的独立代理叶子节点。
    ValidLeaf {
        name: String,
        proxy_type: String,
        group_name: String,
    },
    /// 当前选中内建直连或阻断节点。
    UnsafeBuiltIn {
        name: String,
        proxy_type: String,
        group_name: String,
    },
}

/// 解析目标出站。
///
/// - `current_outbound`：当前配置的专属出站名称，可为空。
/// - `remembered_outbound`：该客户端上一次使用的出站名称；切换客户端时用它恢复。
/// - `proxies`：`/proxies` 响应中的名称到节点信息的映射。
/// - `auto_follow_active_node`：为真时跟随主策略组的当前节点，为假时严格锁定。
pub fn resolve(
    current_outbound: &str,
    remembered_outbound: Option<&str>,
    proxies: &BTreeMap<String, ClashProxyInfo>,
    auto_follow_active_node: bool,
) -> OutboundResolutionResult {
    let current = current_outbound.trim();
    let remembered = remembered_outbound.map(str::trim).unwrap_or("");

    if auto_follow_active_node {
        resolve_auto_follow(current, remembered, proxies)
    } else {
        resolve_strict_lock(current, remembered, proxies)
    }
}

/// 按优先级定位主 Selector 策略组，并沿 `now` 展开其当前选中目标。
///
/// 没有可用的主策略组，或展开过程中遇到环路、空指向、超过最大深度时返回 `None`。
pub fn resolve_active_selector_target(
    proxies: &BTreeMap<String, ClashProxyInfo>,
) -> Option<ActiveSelectorTarget> {
    ordered_selector_candidates(proxies)
        .into_iter()
        .find_map(|group| walk_selector_chain(&group, proxies))
}

// ---------------------------------------------------------------------------
// Resolution modes
// ---------------------------------------------------------------------------

fn resolve_auto_follow(
    current: &str,
    remembered: &str,
    proxies: &BTreeMap<String, ClashProxyInfo>,
) -> OutboundResolutionResult {
    // 1. 优先检查主策略组当前选中的节点。
    match resolve_active_selector_target(proxies) {
        Some(ActiveSelectorTarget::UnsafeBuiltIn {
            name,
            proxy_type,
            group_name,
        }) => {
            return OutboundResolutionResult::UnsafeActiveSelection {
                name: name.clone(),
                reason: format!(
                    "Clash 策略组「{group_name}」当前选中了内建直连/阻断节点 {name}（{proxy_type}），严禁跟随，已保持 fail-closed 阻断"
                ),
                proxy_type,
            };
        }
        Some(ActiveSelectorTarget::ValidLeaf {
            name,
            proxy_type,
            group_name,
        }) => {
            if name == current {
                return OutboundResolutionResult::KeepCurrent {
                    name,
                    proxy_type,
                };
            }
            return OutboundResolutionResult::SwitchTo {
                detail: format!(
                    "已智能跟随 Clash 策略组「{group_name}」当前节点：{name}（{proxy_type}）"
                ),
                source: OutboundResolutionSource::ActiveSelectorLeaf,
                name,
                proxy_type,
            };
        }
        None => {}
    }

    // 2. 没有可用的主策略组（扁平或单节点配置，或策略组无有效指向）时的降级解析。
    if !current.is_empty() {
        if let Some(info) = lookup_proxy(current, proxies) {
            if info.is_selectable_proxy_leaf() {
                return OutboundResolutionResult::KeepCurrent {
                    name: info.name.clone(),
                    proxy_type: info.proxy_type.clone(),
                };
            }
        }
    }

    if !remembered.is_empty() {
        if let Some(info) = lookup_proxy(remembered, proxies) {
            if info.is_selectable_proxy_leaf() {
                if info.name == current {
                    return OutboundResolutionResult::KeepCurrent {
                        name: info.name.clone(),
                        proxy_type: info.proxy_type.clone(),
                    };
                }
                return OutboundResolutionResult::SwitchTo {
                    name: info.name.clone(),
                    proxy_type: info.proxy_type.clone(),
                    source: OutboundResolutionSource::RememberedForClient,
                    detail: format!(
                        "已恢复该客户端上次使用的合规代理节点：{}（{}）",
                        info.name, info.proxy_type
                    ),
                };
            }
        }
    }

    let mut selectable_leaves: Vec<&ClashProxyInfo> = proxies
        .values()
        .filter(|info| info.is_selectable_proxy_leaf())
        .collect();
    selectable_leaves.sort_by(|a, b| a.name.cmp(&b.name));

    if selectable_leaves.len() == 1 {
        let sole = selectable_leaves[0];
        if sole.name == current {
            return OutboundResolutionResult::KeepCurrent {
                name: sole.name.clone(),
                proxy_type: sole.proxy_type.clone(),
            };
        }
        return OutboundResolutionResult::SwitchTo {
            name: sole.name.clone(),
            proxy_type: sole.proxy_type.clone(),
            source: OutboundResolutionSource::SingleAvailableLeaf,
            detail: format!(
                "当前配置仅有唯一可用代理节点，已自动切换至：{}（{}）",
                sole.name, sole.proxy_type
            ),
        };
    }

    if selectable_leaves.is_empty() {
        return OutboundResolutionResult::Unavailable {
            reason: String::from("Clash 当前未返回任何合规的独立代理叶子节点"),
        };
    }
    OutboundResolutionResult::Unavailable {
        reason: format!(
            "未识别到活跃主策略组，且存在 {count} 个候选代理节点无法唯一确定，请手动指定专属出站",
            count = selectable_leaves.len()
        ),
    }
}

fn resolve_strict_lock(
    current: &str,
    remembered: &str,
    proxies: &BTreeMap<String, ClashProxyInfo>,
) -> OutboundResolutionResult {
    if !current.is_empty() {
        if let Some(info) = lookup_proxy(current, proxies) {
            if info.is_selectable_proxy_leaf() {
                return OutboundResolutionResult::KeepCurrent {
                    name: info.name.clone(),
                    proxy_type: info.proxy_type.clone(),
                };
            }
            if info.is_built_in_non_proxy() {
                return OutboundResolutionResult::Unavailable {
                    reason: format!(
                        "已锁定出站 {} 为内建非代理节点（{}），禁止使用",
                        info.name, info.proxy_type
                    ),
                };
            }
            return OutboundResolutionResult::Unavailable {
                reason: format!(
                    "已锁定出站 {} 为策略组（{}），禁止使用",
                    info.name, info.proxy_type
                ),
            };
        }

        // 当前出站在这个客户端中不存在（常见于 FlClash 与 Clash Verge 之间切换）：
        // 允许恢复该客户端记住的节点。
        if !remembered.is_empty() {
            if let Some(info) = lookup_proxy(remembered, proxies) {
                if info.is_selectable_proxy_leaf() {
                    return OutboundResolutionResult::SwitchTo {
                        name: info.name.clone(),
                        proxy_type: info.proxy_type.clone(),
                        source: OutboundResolutionSource::RememberedForClient,
                        detail: format!(
                            "当前节点「{current}」不存在，已恢复该客户端记忆的锁定节点：{}（{}）",
                            info.name, info.proxy_type
                        ),
                    };
                }
            }
        }

        return OutboundResolutionResult::Unavailable {
            reason: format!("严格锁定模式下找不到指定出站节点：{current}"),
        };
    }

    // 当前出站为空时，尝试恢复该客户端记住的节点。
    if !remembered.is_empty() {
        if let Some(info) = lookup_proxy(remembered, proxies) {
            if info.is_selectable_proxy_leaf() {
                return OutboundResolutionResult::SwitchTo {
                    name: info.name.clone(),
                    proxy_type: info.proxy_type.clone(),
                    source: OutboundResolutionSource::RememberedForClient,
                    detail: format!(
                        "已恢复该客户端记忆的锁定节点：{}（{}）",
                        info.name, info.proxy_type
                    ),
                };
            }
        }
    }

    OutboundResolutionResult::Unavailable {
        reason: String::from("严格锁定模式下尚未配置可用的独立代理叶子出站"),
    }
}

// ---------------------------------------------------------------------------
// Selector discovery and traversal
// ---------------------------------------------------------------------------

/// 按优先级排列可作为主策略组的 Selector：
/// 1. 名称匹配 [`PRIORITY_SELECTOR_NAMES`] 的策略组（大小写不敏感）；
/// 2. 其余非 `GLOBAL` 的 Selector，要求至少能到达一个独立代理叶子节点；直接包含代理叶子
///    的组排在只引用子组的组之前，同为前者或后者时按名称排序；
/// 3. `GLOBAL`。
fn ordered_selector_candidates(proxies: &BTreeMap<String, ClashProxyInfo>) -> Vec<ClashProxyInfo> {
    let mut result: Vec<ClashProxyInfo> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();

    let mut all_selectors: Vec<&ClashProxyInfo> =
        proxies.values().filter(|info| is_selector_group(info)).collect();
    all_selectors.sort_by(|a, b| a.name.cmp(&b.name));

    for candidate_name in PRIORITY_SELECTOR_NAMES {
        let lowered = candidate_name.to_lowercase();
        for selector in &all_selectors {
            if selector.name.to_lowercase() == lowered && seen.insert(selector.name.clone()) {
                result.push((*selector).clone());
            }
        }
    }

    let mut non_global: Vec<(&ClashProxyInfo, usize)> = all_selectors
        .iter()
        .filter(|group| group.name.to_uppercase() != "GLOBAL" && !seen.contains(&group.name))
        .filter_map(|group| {
            let direct_count = direct_selectable_leaf_count(group, proxies);
            if direct_count > 0 || can_reach_selectable_leaf(group, proxies) {
                Some((*group, direct_count))
            } else {
                None
            }
        })
        .collect();
    non_global.sort_by(|(lhs, lhs_count), (rhs, rhs_count)| {
        let lhs_has_direct = *lhs_count > 0;
        let rhs_has_direct = *rhs_count > 0;
        // 优先直接包含真实代理叶子的主选择组，而不是仅引用子组的辅助规则组。
        lhs_has_direct
            .cmp(&rhs_has_direct)
            .reverse()
            .then_with(|| lhs_count.cmp(rhs_count).reverse())
            .then_with(|| lhs.name.cmp(&rhs.name))
    });

    for (group, _) in non_global {
        if seen.insert(group.name.clone()) {
            result.push(group.clone());
        }
    }

    for group in all_selectors {
        if group.name.to_uppercase() == "GLOBAL" && seen.insert(group.name.clone()) {
            result.push(group.clone());
        }
    }

    result
}

/// 沿 `now` 展开策略组当前选中的目标，最多遍历 [`MAX_TRAVERSAL_DEPTH`] 层。
fn walk_selector_chain(
    root_group: &ClashProxyInfo,
    proxies: &BTreeMap<String, ClashProxyInfo>,
) -> Option<ActiveSelectorTarget> {
    let mut current_name = root_group.now.as_deref().map(str::trim)?;
    if current_name.is_empty() {
        return None;
    }

    let mut visited: std::collections::HashSet<String> = std::collections::HashSet::new();
    visited.insert(root_group.name.clone());

    for _ in 0..MAX_TRAVERSAL_DEPTH {
        if current_name.is_empty() {
            return None;
        }
        // 检测到环路，安全终止。
        if !visited.insert(current_name.to_string()) {
            return None;
        }

        if let Some(info) = lookup_proxy(current_name, proxies) {
            if info.is_built_in_non_proxy() {
                return Some(ActiveSelectorTarget::UnsafeBuiltIn {
                    name: info.name.clone(),
                    proxy_type: info.proxy_type.clone(),
                    group_name: root_group.name.clone(),
                });
            }
            if info.is_selectable_proxy_leaf() {
                return Some(ActiveSelectorTarget::ValidLeaf {
                    name: info.name.clone(),
                    proxy_type: info.proxy_type.clone(),
                    group_name: root_group.name.clone(),
                });
            }
            if info.is_strategy_group() {
                let next = info.now.as_deref().map(str::trim).filter(|n| !n.is_empty())?;
                current_name = next;
                continue;
            }
            return None;
        }

        // 即使 `/proxies` 中没有显式返回内建节点条目，也对已知内建伪出站名执行 F1/F4 拦截。
        let upper = current_name.to_uppercase();
        if ClashProxyInfo::BUILT_IN_NON_PROXY_NAMES.contains(&upper.as_str()) {
            return Some(ActiveSelectorTarget::UnsafeBuiltIn {
                name: current_name.to_string(),
                proxy_type: upper,
                group_name: root_group.name.clone(),
            });
        }
        return None;
    }

    // 超过最大遍历深度，安全终止。
    None
}

fn is_selector_group(info: &ClashProxyInfo) -> bool {
    info.proxy_type.trim().to_lowercase() == "selector"
}

fn direct_selectable_leaf_count(
    group: &ClashProxyInfo,
    proxies: &BTreeMap<String, ClashProxyInfo>,
) -> usize {
    let Some(members) = group.all.as_ref() else {
        return 0;
    };
    members
        .iter()
        .filter(|member| {
            lookup_proxy(member, proxies).is_some_and(|info| info.is_selectable_proxy_leaf())
        })
        .count()
}

fn can_reach_selectable_leaf(
    group: &ClashProxyInfo,
    proxies: &BTreeMap<String, ClashProxyInfo>,
) -> bool {
    let mut visited: std::collections::HashSet<String> = std::collections::HashSet::new();
    visited.insert(group.name.clone());

    let mut frontier: Vec<String> = group.all.clone().unwrap_or_default();
    if let Some(now) = group.now.as_ref().filter(|now| !now.is_empty()) {
        frontier.push(now.clone());
    }

    let mut depth = 0;
    while !frontier.is_empty() && depth < MAX_TRAVERSAL_DEPTH {
        let mut next_frontier: Vec<String> = Vec::new();
        for member_name in &frontier {
            let trimmed = member_name.trim();
            if trimmed.is_empty() || !visited.insert(trimmed.to_string()) {
                continue;
            }
            let Some(info) = lookup_proxy(trimmed, proxies) else {
                continue;
            };
            if info.is_selectable_proxy_leaf() {
                return true;
            }
            if info.is_strategy_group() {
                if let Some(sub_members) = info.all.as_ref() {
                    next_frontier.extend(sub_members.iter().cloned());
                }
                if let Some(sub_now) = info.now.as_ref().filter(|now| !now.is_empty()) {
                    next_frontier.push(sub_now.clone());
                }
            }
        }
        frontier = next_frontier;
        depth += 1;
    }
    false
}

/// 先按映射键查找，找不到再按节点的 `name` 字段查找（对应 Swift `lookupProxy`）。
fn lookup_proxy<'a>(
    name: &str,
    proxies: &'a BTreeMap<String, ClashProxyInfo>,
) -> Option<&'a ClashProxyInfo> {
    proxies.get(name).or_else(|| proxies.values().find(|info| info.name == name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(name: &str, proxy_type: &str) -> ClashProxyInfo {
        ClashProxyInfo {
            name: name.to_string(),
            proxy_type: proxy_type.to_string(),
            now: None,
            all: None,
            udp: None,
        }
    }

    fn group(name: &str, proxy_type: &str, now: &str, all: &[&str]) -> ClashProxyInfo {
        ClashProxyInfo {
            name: name.to_string(),
            proxy_type: proxy_type.to_string(),
            now: Some(now.to_string()),
            all: Some(all.iter().map(|s| s.to_string()).collect()),
            udp: None,
        }
    }

    fn map(entries: &[(&str, ClashProxyInfo)]) -> BTreeMap<String, ClashProxyInfo> {
        entries
            .iter()
            .map(|(key, info)| (key.to_string(), info.clone()))
            .collect()
    }

    fn switch_to(result: &OutboundResolutionResult) -> Option<(&str, &str, OutboundResolutionSource)> {
        match result {
            OutboundResolutionResult::SwitchTo {
                name,
                proxy_type,
                source,
                ..
            } => Some((name, proxy_type, *source)),
            _ => None,
        }
    }

    #[test]
    fn auto_follow_resolves_nested_selectors_and_follows_node_change() {
        let proxies = map(&[
            (
                "GLOBAL",
                group(
                    "GLOBAL",
                    "Selector",
                    "PROXY",
                    &["PROXY", "DIRECT", "US-Oregon-WG", "US-Oregon-Reality"],
                ),
            ),
            (
                "PROXY",
                group(
                    "PROXY",
                    "Selector",
                    "US-Oregon-Reality",
                    &["US-Oregon-WG", "US-Oregon-Reality", "DIRECT"],
                ),
            ),
            ("US-Oregon-WG", leaf("US-Oregon-WG", "WireGuard")),
            ("US-Oregon-Reality", leaf("US-Oregon-Reality", "VLESS")),
            ("DIRECT", leaf("DIRECT", "Direct")),
        ]);

        let switched = resolve("US-Oregon-WG", None, &proxies, true);
        assert_eq!(
            switch_to(&switched),
            Some((
                "US-Oregon-Reality",
                "VLESS",
                OutboundResolutionSource::ActiveSelectorLeaf
            ))
        );
        assert!(
            matches!(&switched, OutboundResolutionResult::SwitchTo { detail, .. } if detail.contains("PROXY"))
        );

        // 已与主策略组当前节点一致，保持不变。
        let kept = resolve("US-Oregon-Reality", None, &proxies, true);
        assert_eq!(
            kept,
            OutboundResolutionResult::KeepCurrent {
                name: "US-Oregon-Reality".to_string(),
                proxy_type: "VLESS".to_string(),
            }
        );
    }

    #[test]
    fn auto_follow_walks_url_test_groups_and_prefers_main_selector() {
        let proxies = map(&[
            (
                "Apple",
                group("Apple", "Selector", "DIRECT", &["DIRECT", "MyMainNodes"]),
            ),
            (
                "MyMainNodes",
                group(
                    "MyMainNodes",
                    "Selector",
                    "AutoFast",
                    &["AutoFast", "JP-Tokyo-Hysteria2", "SG-Reality"],
                ),
            ),
            (
                "AutoFast",
                group(
                    "AutoFast",
                    "URLTest",
                    "JP-Tokyo-Hysteria2",
                    &["JP-Tokyo-Hysteria2", "SG-Reality"],
                ),
            ),
            ("JP-Tokyo-Hysteria2", leaf("JP-Tokyo-Hysteria2", "Hysteria2")),
            ("SG-Reality", leaf("SG-Reality", "VLESS")),
            ("DIRECT", leaf("DIRECT", "Direct")),
        ]);

        let result = resolve("SG-Reality", None, &proxies, true);
        assert_eq!(
            switch_to(&result),
            Some((
                "JP-Tokyo-Hysteria2",
                "Hysteria2",
                OutboundResolutionSource::ActiveSelectorLeaf
            ))
        );
    }

    #[test]
    fn built_in_active_selection_is_never_followed() {
        for (built_in, proxy_type) in [
            ("DIRECT", "Direct"),
            ("REJECT", "Reject"),
            ("PASS", "Pass"),
            ("COMPATIBLE", "Compatible"),
        ] {
            let proxies = map(&[
                (
                    "PROXY",
                    group("PROXY", "Selector", built_in, &["US-Oregon-WG", built_in]),
                ),
                ("US-Oregon-WG", leaf("US-Oregon-WG", "WireGuard")),
                (built_in, leaf(built_in, proxy_type)),
            ]);

            let result = resolve("US-Oregon-WG", Some("US-Oregon-WG"), &proxies, true);
            match &result {
                OutboundResolutionResult::UnsafeActiveSelection {
                    name,
                    proxy_type: actual_type,
                    reason,
                } => {
                    assert_eq!(name, built_in);
                    assert_eq!(actual_type, proxy_type);
                    assert!(!reason.is_empty());
                }
                other => panic!("expected UnsafeActiveSelection for {built_in}, got {other:?}"),
            }
        }
    }

    #[test]
    fn built_in_selection_is_blocked_even_without_a_proxy_entry() {
        // /proxies 中没有 DIRECT 条目时，主策略组指向 DIRECT 仍须拦截。
        let proxies = map(&[(
            "PROXY",
            group("PROXY", "Selector", "DIRECT", &["US-Oregon-WG"]),
        )]);
        assert_eq!(
            resolve_active_selector_target(&proxies),
            Some(ActiveSelectorTarget::UnsafeBuiltIn {
                name: "DIRECT".to_string(),
                proxy_type: "DIRECT".to_string(),
                group_name: "PROXY".to_string(),
            })
        );
    }

    #[test]
    fn cycles_and_excessive_depth_terminate_safely() {
        let cyclic = map(&[
            ("PROXY", group("PROXY", "Selector", "GroupA", &["GroupA"])),
            ("GroupA", group("GroupA", "Selector", "GroupB", &["GroupB"])),
            ("GroupB", group("GroupB", "Selector", "GroupA", &["GroupA"])),
        ]);
        assert_eq!(resolve_active_selector_target(&cyclic), None);
        assert!(matches!(
            resolve("US-Oregon-WG", None, &cyclic, true),
            OutboundResolutionResult::Unavailable { .. }
        ));

        // 七层嵌套超过 MAX_TRAVERSAL_DEPTH（6），安全终止。
        let deep = map(&[
            ("PROXY", group("PROXY", "Selector", "G1", &["G1"])),
            ("G1", group("G1", "URLTest", "G2", &["G2"])),
            ("G2", group("G2", "URLTest", "G3", &["G3"])),
            ("G3", group("G3", "URLTest", "G4", &["G4"])),
            ("G4", group("G4", "URLTest", "G5", &["G5"])),
            ("G5", group("G5", "URLTest", "G6", &["G6"])),
            ("G6", group("G6", "URLTest", "DeepLeaf", &["DeepLeaf"])),
            ("DeepLeaf", leaf("DeepLeaf", "WireGuard")),
        ]);
        assert_eq!(resolve_active_selector_target(&deep), None);
    }

    #[test]
    fn flat_config_restores_remembered_outbound_and_falls_back_to_sole_leaf() {
        let multi_leaf = map(&[
            ("AWS-Stockholm-Reality", leaf("AWS-Stockholm-Reality", "VLESS")),
            ("JP-Tokyo-WG", leaf("JP-Tokyo-WG", "WireGuard")),
            ("DIRECT", leaf("DIRECT", "Direct")),
        ]);

        // 当前出站在该客户端中不存在，恢复该客户端记住的节点。
        let restored = resolve(
            "US-Oregon-WG",
            Some("AWS-Stockholm-Reality"),
            &multi_leaf,
            true,
        );
        assert_eq!(
            switch_to(&restored),
            Some((
                "AWS-Stockholm-Reality",
                "VLESS",
                OutboundResolutionSource::RememberedForClient
            ))
        );

        // 没有策略组且有多个候选节点时无法唯一确定。
        let ambiguous = resolve("US-Oregon-WG", None, &multi_leaf, true);
        assert!(matches!(ambiguous, OutboundResolutionResult::Unavailable { .. }));

        // 只有一个可用节点时自动选用它。
        let single_leaf = map(&[
            ("AWS-Stockholm-Reality", leaf("AWS-Stockholm-Reality", "VLESS")),
            ("DIRECT", leaf("DIRECT", "Direct")),
            ("REJECT", leaf("REJECT", "Reject")),
        ]);
        let fallback = resolve("US-Oregon-WG", None, &single_leaf, true);
        assert_eq!(
            switch_to(&fallback),
            Some((
                "AWS-Stockholm-Reality",
                "VLESS",
                OutboundResolutionSource::SingleAvailableLeaf
            ))
        );
    }

    #[test]
    fn strict_lock_stays_pinned_and_restores_remembered_node_on_client_switch() {
        let proxies = map(&[
            (
                "PROXY",
                group(
                    "PROXY",
                    "Selector",
                    "US-Oregon-Reality",
                    &["US-Oregon-WG", "US-Oregon-Reality", "DIRECT"],
                ),
            ),
            ("US-Oregon-WG", leaf("US-Oregon-WG", "WireGuard")),
            ("US-Oregon-Reality", leaf("US-Oregon-Reality", "VLESS")),
            ("DIRECT", leaf("DIRECT", "Direct")),
        ]);

        // 主策略组已切到另一个节点，严格锁定仍保持原出站。
        assert_eq!(
            resolve("US-Oregon-WG", None, &proxies, false),
            OutboundResolutionResult::KeepCurrent {
                name: "US-Oregon-WG".to_string(),
                proxy_type: "WireGuard".to_string(),
            }
        );

        // 锁定的节点在当前客户端中不存在，恢复该客户端记住的节点。
        let client_switched = resolve("Old-FlClash-Node", Some("US-Oregon-Reality"), &proxies, false);
        assert_eq!(
            switch_to(&client_switched),
            Some((
                "US-Oregon-Reality",
                "VLESS",
                OutboundResolutionSource::RememberedForClient
            ))
        );

        // 锁定的节点不存在且没有可恢复的节点，保持 fail-closed。
        let missing = resolve("Disappeared-Node", None, &proxies, false);
        assert!(matches!(missing, OutboundResolutionResult::Unavailable { .. }));

        // 锁定到策略组或 DIRECT 同样保持 fail-closed。
        let unsafe_group = resolve("PROXY", Some("US-Oregon-WG"), &proxies, false);
        assert!(matches!(unsafe_group, OutboundResolutionResult::Unavailable { .. }));
        let unsafe_direct = resolve("DIRECT", None, &proxies, false);
        assert!(matches!(unsafe_direct, OutboundResolutionResult::Unavailable { .. }));
    }
}
