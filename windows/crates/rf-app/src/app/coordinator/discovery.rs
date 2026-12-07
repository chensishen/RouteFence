//! Clash 客户端发现与出站列表（对应 macOS 版协调器的"Discovery & Clash Client"部分）。

use std::collections::BTreeMap;

use rf_core::models::{
    AccessMode, ClashDiscoveryResult, ClashProxyInfo, OutboundSafetyStatus,
};

use super::AppCoordinator;

/// 排序用的等级：可选的独立代理节点在前，内建节点其次，策略组最后。
fn proxy_sort_rank(proxy: &ClashProxyInfo) -> u8 {
    if proxy.is_selectable_proxy_leaf() {
        0
    } else if proxy.is_built_in_non_proxy() {
        1
    } else {
        2
    }
}

/// 对出站节点排序：先按等级，再按名称（不区分大小写）。
pub fn sort_proxies(mut proxies: Vec<ClashProxyInfo>) -> Vec<ClashProxyInfo> {
    proxies.sort_by(|left, right| {
        proxy_sort_rank(left)
            .cmp(&proxy_sort_rank(right))
            .then_with(|| left.name.to_lowercase().cmp(&right.name.to_lowercase()))
    });
    proxies
}

/// 探测结果对应的传输方式说明，用于"已自动读取"提示。
// 目前仅在单元测试中使用；保留以对齐 macOS 版发现逻辑，避免与 `formatting::transport_label` 重复实现。
#[allow(dead_code)]
pub fn discovery_description(result: &ClashDiscoveryResult) -> String {
    let transport = if result.is_service_mode {
        "Service Socket"
    } else if result.api_url.starts_with("unix://") {
        "Unix Socket"
    } else {
        return result.access_mode.display_name().to_string();
    };
    format!("{}（{transport}）", result.access_mode.display_name())
}

/// 合并 `/proxies` 与代理集合中的节点，名称为空的条目被忽略，已有名称不被覆盖。
// 后端 `fetch_proxies` 已返回合并后的节点，此函数仅用于单元测试保持行为对齐。
#[allow(dead_code)]
pub fn merge_proxies(
    base: BTreeMap<String, ClashProxyInfo>,
    extra: Vec<ClashProxyInfo>,
) -> BTreeMap<String, ClashProxyInfo> {
    let mut merged = base;
    for proxy in extra {
        let key = proxy.name.trim().to_string();
        if key.is_empty() || merged.contains_key(&key) {
            continue;
        }
        merged.insert(key, proxy);
    }
    merged
}

impl AppCoordinator {
    /// 自动发现本机 Clash 客户端并应用结果。
    ///
    /// `preferred_mode` 为 `None` 时接受任意可用的客户端。找不到配置时显示错误并返回 `false`。
    pub fn run_auto_discovery(&mut self, preferred_mode: Option<AccessMode>) -> bool {
        let Some(result) = self
            .backends
            .clash
            .discover(preferred_mode)
            .or_else(|| self.backends.clash.discover(None))
        else {
            self.state.last_error_message = Some(String::from(
                "未在本机检测到 FlClash 或 Clash Verge Rev 配置文件，请确认客户端已安装并至少运行过一次。",
            ));
            return false;
        };

        self.state.discovery_results = self.backends.clash.discover_all();
        let mode_changed = self.state.settings.access_mode != result.access_mode;
        if mode_changed {
            self.remember_current_outbound();
            self.state.proxies_map.clear();
            self.state.available_proxies.clear();
            self.state.is_smart_node_unsafe_selection = false;
            self.state.smart_node_unsafe_reason = None;
            if let Some(remembered) = self.remembered_outbound(result.access_mode) {
                self.state.settings.wg_outbound_name = remembered;
            }
        }

        self.state.last_discovery = Some(result.clone());
        self.state.settings.access_mode = result.access_mode;
        self.state.settings.clash_api_url = result.api_url.clone();
        self.discovered_secret = result.secret.clone();
        self.sync_rule_provider_paths();
        self.persist_settings();
        self.refresh_proxies(false);
        self.backends.watchdog.configure(
            &self.watchdog_context(),
            self.state.settings.has_configured_outbound(),
        );
        true
    }

    /// 按"切换客户端"的规则切换到 `mode`：清空旧客户端的节点缓存并恢复该客户端记忆的出站。
    pub fn switch_access_mode(&mut self, mode: AccessMode) {
        if self.state.settings.access_mode == mode {
            return;
        }
        self.remember_current_outbound();
        self.state.settings.access_mode = mode;
        self.state.proxies_map.clear();
        self.state.available_proxies.clear();
        self.state.is_smart_node_unsafe_selection = false;
        self.state.smart_node_unsafe_reason = None;
        if let Some(remembered) = self.remembered_outbound(mode) {
            self.state.settings.wg_outbound_name = remembered;
        }
        self.sync_rule_provider_paths();
        if let Some(discovered) = self.backends.clash.discover(Some(mode)) {
            self.state.settings.clash_api_url = discovered.api_url.clone();
            self.discovered_secret = discovered.secret.clone();
            self.state.last_discovery = Some(discovered);
        } else {
            self.discovered_secret = self.backends.clash.read_secret(mode);
        }
    }

    /// 当前客户端下记住了的合规出站名称。
    pub fn remembered_outbound(&self, mode: AccessMode) -> Option<String> {
        let name = self.state.settings.outbound_by_client.get(&mode_key(mode))?;
        let trimmed = name.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    }

    /// 把当前出站名称记为当前客户端的上次选择（仅在合规时）。
    pub fn remember_current_outbound(&mut self) {
        let name = self.state.settings.wg_outbound_name.clone();
        self.record_valid_outbound(&name);
    }

    /// 名称合规时把它记为当前客户端的上次选择。
    pub fn record_valid_outbound(&mut self, name: &str) {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return;
        }
        let safe = if self.state.proxies_map.is_empty() {
            !ClashProxyInfo::BUILT_IN_NON_PROXY_NAMES
                .contains(&trimmed.to_uppercase().as_str())
        } else {
            self.state.outbound_safety(trimmed).is_valid()
        };
        if safe {
            let mode = self.state.settings.access_mode;
            self.state.settings.outbound_by_client.insert(mode_key(mode), trimmed.to_string());
        }
    }

    /// Verge 模式使用内联规则集，需要清空遗留的规则集文件路径。
    fn sync_rule_provider_paths(&mut self) {
        if self.state.settings.access_mode == AccessMode::VergeController {
            self.state.settings.rule_provider_path.clear();
            self.state.settings.block_rule_provider_path.clear();
        }
    }

    /// 读取当前出站列表；`silent` 为 `true` 时不显示错误。
    pub fn refresh_proxies(&mut self, silent: bool) {
        match self.backends.clash.fetch_proxies() {
            Ok(proxies) => {
                self.state.available_proxies = sort_proxies(proxies.values().cloned().collect());
                self.state.proxies_map = proxies;
                if !silent {
                    self.state.last_error_message = None;
                }
            }
            Err(error) => {
                if !silent {
                    let url = &self.state.settings.clash_api_url;
                    self.state.last_error_message =
                        Some(format!("读取 Clash 代理列表失败（{url}）：{error}"));
                }
            }
        }
    }

    /// 指定出站名称的合规状态。
    pub fn outbound_safety(&self, outbound_name: &str) -> OutboundSafetyStatus {
        self.state.outbound_safety(outbound_name)
    }
}

/// `outboundByClient` 的键：接入模式的序列化值（与 `AppSettings` 落盘格式一致）。
fn mode_key(mode: AccessMode) -> String {
    match serde_json::to_value(mode) {
        Ok(serde_json::Value::String(key)) => key,
        _ => String::from("flclash_controller"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(name: &str) -> ClashProxyInfo {
        ClashProxyInfo {
            name: String::from(name),
            proxy_type: String::from("wireguard"),
            now: None,
            all: None,
            udp: None,
        }
    }

    fn group(name: &str) -> ClashProxyInfo {
        ClashProxyInfo {
            name: String::from(name),
            proxy_type: String::from("selector"),
            now: None,
            all: Some(vec![String::from("b")]),
            udp: None,
        }
    }

    #[test]
    fn proxies_are_sorted_leaves_first_then_by_name() {
        let sorted = sort_proxies(vec![
            group("PROXY"),
            leaf("zeta"),
            ClashProxyInfo {
                name: String::from("DIRECT"),
                proxy_type: String::from("direct"),
                now: None,
                all: None,
                udp: None,
            },
            leaf("Alpha"),
        ]);
        let names: Vec<&str> = sorted.iter().map(|proxy| proxy.name.as_str()).collect();
        assert_eq!(names, vec!["Alpha", "zeta", "DIRECT", "PROXY"]);
    }

    #[test]
    fn merging_ignores_blank_and_existing_names() {
        let mut base = BTreeMap::new();
        base.insert(String::from("a"), leaf("a"));
        let merged = merge_proxies(base, vec![leaf("a"), leaf("  "), leaf("b")]);

        let names: Vec<String> = merged.keys().cloned().collect();
        assert_eq!(names, vec!["a", "b"]);
        assert_eq!(merged["a"].proxy_type, "wireguard");
    }

    #[test]
    fn discovery_description_names_the_transport() {
        let mut result = ClashDiscoveryResult::default();
        assert_eq!(discovery_description(&result), "FlClash 控制接口");

        result.api_url = String::from("unix:///run/verge.sock");
        assert_eq!(discovery_description(&result), "FlClash 控制接口（Unix Socket）");

        result.is_service_mode = true;
        result.access_mode = AccessMode::VergeController;
        assert_eq!(
            discovery_description(&result),
            "Clash Verge Rev 控制接口（Service Socket）"
        );
    }

    #[test]
    fn mode_keys_match_the_serialized_settings_format() {
        assert_eq!(mode_key(AccessMode::VergeController), "verge_controller");
        assert_eq!(mode_key(AccessMode::FlClashController), "flclash_controller");
    }
}
