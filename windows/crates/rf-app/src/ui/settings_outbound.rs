//! 专属代理叶子出站选择器（移植自 macOS 版 `WireGuardOutboundPickerSection`，设置页与向导共用）。

use egui::{Color32, RichText, Ui};

use rf_core::models::{ClashProxyInfo, OutboundSafetyStatus};

use crate::app::AppCoordinator;
use crate::ui::{widgets, UiState};

/// 出站名称的合规状态对应的颜色：合规为绿，未配置为橙，缺失或不合规为红。
pub fn safety_rgb(status: &OutboundSafetyStatus, proxies_known: bool) -> [u8; 3] {
    match status {
        OutboundSafetyStatus::ValidProxyLeaf => [52, 199, 89],
        OutboundSafetyStatus::NotConfigured => [255, 149, 0],
        OutboundSafetyStatus::Missing(_) => {
            if proxies_known {
                [255, 59, 48]
            } else {
                [142, 142, 147]
            }
        }
        OutboundSafetyStatus::StrategyGroup { .. } | OutboundSafetyStatus::BuiltInNonProxy { .. } => {
            [255, 59, 48]
        }
    }
}

/// 出站名称的状态说明文字：出站列表为空且名称缺失时，提示"离线待校验"。
pub fn safety_detail(status: &OutboundSafetyStatus, outbound: &str, proxies_known: bool) -> String {
    match status {
        OutboundSafetyStatus::Missing(_) if !proxies_known => {
            format!("已填写「{outbound}」（离线待校验：连接 Clash 后将自动核验是否为独立代理叶子节点）")
        }
        other => other.summary(),
    }
}

/// 单个出站节点的说明文字。
pub fn proxy_reason(proxy: &ClashProxyInfo) -> String {
    if proxy.is_selectable_proxy_leaf() {
        format!("独立代理叶子节点（{} · 合规可选）", proxy.proxy_type)
    } else if proxy.is_strategy_group() {
        format!("可回退策略组（{}）· 禁止选择", proxy.proxy_type)
    } else {
        format!("内建直连/阻断节点（{}）· 禁止选择", proxy.proxy_type)
    }
}

/// 绘制出站名称输入、合规状态、可选节点列表与两个保存按钮。
pub fn draw(ui: &mut Ui, coordinator: &mut AppCoordinator, ui_state: &mut UiState) {
    ui.horizontal(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut ui_state.outbound_input)
                .desired_width(ui.available_width() - 90.0)
                .hint_text("输入或从下方选择独立代理叶子出站"),
        );
        if ui.button("刷新出站").clicked() {
            coordinator.refresh_proxies(false);
        }
    });

    let proxies_known = !coordinator.state.proxies_map.is_empty();
    let status = coordinator.state.outbound_safety(&ui_state.outbound_input);
    let rgb = safety_rgb(&status, proxies_known);
    widgets::pill(ui, &safety_detail(&status, &ui_state.outbound_input, proxies_known), rgb);

    if coordinator.state.available_proxies.is_empty() {
        ui.label(widgets::muted(
            "尚未从 Clash 控制口获取到代理列表（请确认 FlClash / Clash Verge Rev 正在运行后点击「刷新出站」）。",
        ));
    } else {
        let valid_count = coordinator.state.available_proxies.iter().filter(|proxy| proxy.is_selectable_proxy_leaf()).count();
        ui.label(widgets::muted(format!(
            "检测到的出站节点（绿色独立代理节点均可选）：可选 {valid_count} / 共 {}",
            coordinator.state.available_proxies.len()
        )));
        let proxies = coordinator.state.available_proxies.clone();
        let mut chosen: Option<String> = None;
        egui::ScrollArea::vertical().max_height(180.0).show(ui, |ui| {
            for proxy in &proxies {
                let valid = proxy.is_selectable_proxy_leaf();
                let selected = proxy.name.trim() == ui_state.outbound_input.trim();
                let color = if valid { [52, 199, 89] } else { [255, 59, 48] };
                let text = RichText::new(format!("{}　{}", proxy.name, proxy_reason(proxy)))
                    .size(11.5)
                    .color(Color32::from_rgb(color[0], color[1], color[2]));
                if ui.selectable_label(selected, text).clicked() && valid {
                    chosen = Some(proxy.name.clone());
                }
            }
        });
        if let Some(name) = chosen {
            ui_state.outbound_input = name.clone();
            if let Err(message) = coordinator.update_outbound(name.clone(), false) {
                coordinator.state.last_error_message = Some(message);
            } else {
                coordinator.show_notice(format!("已选择专属代理线路：{name}"));
            }
        }
    }

    ui.horizontal(|ui| {
        if ui.button("保存出站名称").clicked() {
            let trimmed = ui_state.outbound_input.trim().to_string();
            match coordinator.update_outbound(trimmed.clone(), false) {
                Ok(()) => coordinator.show_notice(format!("已保存专属线路名称：{trimmed}")),
                Err(message) => coordinator.state.last_error_message = Some(message),
            }
        }
        if ui.button("保存并一键修复 Clash 规则").clicked() {
            let trimmed = ui_state.outbound_input.trim().to_string();
            match coordinator.update_outbound(trimmed, true) {
                Ok(()) => {}
                Err(message) => coordinator.state.last_error_message = Some(message),
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(name: &str) -> ClashProxyInfo {
        ClashProxyInfo { name: String::from(name), proxy_type: String::from("wireguard"), now: None, all: None, udp: None }
    }

    fn group(name: &str) -> ClashProxyInfo {
        ClashProxyInfo { name: String::from(name), proxy_type: String::from("selector"), now: None, all: Some(vec![String::from("a")]), udp: None }
    }

    #[test]
    fn safety_colors_follow_the_state() {
        assert_eq!(safety_rgb(&OutboundSafetyStatus::ValidProxyLeaf, true), [52, 199, 89]);
        assert_eq!(safety_rgb(&OutboundSafetyStatus::NotConfigured, true), [255, 149, 0]);
        assert_eq!(safety_rgb(&OutboundSafetyStatus::Missing(String::from("x")), true), [255, 59, 48]);
        assert_eq!(safety_rgb(&OutboundSafetyStatus::Missing(String::from("x")), false), [142, 142, 147]);
        assert_eq!(
            safety_rgb(&OutboundSafetyStatus::StrategyGroup { name: String::from("g"), type_: String::from("selector") }, true),
            [255, 59, 48]
        );
    }

    #[test]
    fn missing_outbound_shows_offline_hint_when_proxies_unknown() {
        let status = OutboundSafetyStatus::Missing(String::from("WG"));
        assert!(safety_detail(&status, "WG", false).contains("离线待校验"));
        assert_eq!(safety_detail(&status, "WG", true), status.summary());
    }

    #[test]
    fn proxy_reason_distinguishes_leaf_and_group() {
        assert!(proxy_reason(&leaf("wg")).contains("合规可选"));
        assert!(proxy_reason(&group("PROXY")).contains("禁止选择"));
    }
}
