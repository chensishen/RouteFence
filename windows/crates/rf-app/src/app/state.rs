//! 应用状态：界面读取的全部数据，以及不涉及后端的纯逻辑。

use std::collections::BTreeMap;

use rf_core::models::{
    AlertRecord, AppSettings, ClashDiscoveryResult, ClashProxyInfo, HealthStatus, HostStat,
    LiveConnection, ManagedApp, StatsRange, TrafficBucket, TrafficDailyBucket, TrafficSummary,
};
use rf_proto::GuardianStatus;

use crate::integration::{BypassFinding, GuardianInstallState, LiveVPNStatus};

use super::protection::{app_badge, evaluate, ProtectionEvaluation, ProtectionInputs};
use super::wizard::WizardState;

/// 侧边栏导航标签页。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MainTab {
    Apps,
    Stats,
    Diagnostics,
    Settings,
}

impl MainTab {
    pub const ALL: [MainTab; 4] = [MainTab::Apps, MainTab::Stats, MainTab::Diagnostics, MainTab::Settings];

    pub fn title(self) -> &'static str {
        match self {
            MainTab::Apps => "应用",
            MainTab::Stats => "统计",
            MainTab::Diagnostics => "验证与告警",
            MainTab::Settings => "设置",
        }
    }
}

/// 单个应用的统计明细。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AppDetailMetrics {
    pub summary: TrafficSummary,
    pub hourly_buckets: Vec<TrafficBucket>,
    pub daily_buckets: Vec<TrafficDailyBucket>,
    pub top_hosts: Vec<HostStat>,
}

/// 顶部横幅的级别，决定颜色。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BannerTone {
    Info,
    Success,
    Warning,
    Danger,
}

/// 顶部横幅的内容。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Banner {
    pub tone: BannerTone,
    pub title: String,
    pub message: String,
}

/// 应用状态。
#[derive(Debug, Clone)]
pub struct AppState {
    pub settings: AppSettings,
    pub apps: Vec<ManagedApp>,
    pub available_proxies: Vec<ClashProxyInfo>,
    pub proxies_map: BTreeMap<String, ClashProxyInfo>,
    pub discovery_results: Vec<ClashDiscoveryResult>,
    pub last_discovery: Option<ClashDiscoveryResult>,
    /// 是否已手动保存 Clash 控制口密钥。
    pub has_manual_secret: bool,

    pub health: HealthStatus,
    pub live_vpn: LiveVPNStatus,
    pub guardian_install_state: GuardianInstallState,
    pub guardian_status: Option<GuardianStatus>,

    pub live_connections: Vec<LiveConnection>,
    pub per_app_active_counts: BTreeMap<String, usize>,
    pub today_app_summaries: BTreeMap<String, TrafficSummary>,
    pub off_route_app_ids: Vec<String>,

    pub selected_tab: MainTab,
    pub selected_app_id: Option<String>,
    pub wizard: WizardState,

    pub selected_stats_range: StatsRange,
    pub global_stats_summary: TrafficSummary,
    pub per_app_stats_summaries: BTreeMap<String, TrafficSummary>,
    pub stats_hourly_buckets: Vec<TrafficBucket>,
    pub stats_daily_buckets: Vec<TrafficDailyBucket>,

    pub last_probe_result: Option<rf_core::models::EgressProbeResult>,
    pub bypass_findings: Vec<BypassFinding>,
    /// Unix 秒。
    pub last_bypass_scan_at: Option<i64>,
    pub alerts: Vec<AlertRecord>,

    pub is_busy: bool,
    pub is_transition_blocking: bool,
    pub is_smart_node_unsafe_selection: bool,
    pub smart_node_unsafe_reason: Option<String>,
    pub banner_notice: Option<String>,
    pub last_error_message: Option<String>,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            settings: AppSettings::default(),
            apps: Vec::new(),
            available_proxies: Vec::new(),
            proxies_map: BTreeMap::new(),
            discovery_results: Vec::new(),
            last_discovery: None,
            has_manual_secret: false,
            health: HealthStatus::default(),
            live_vpn: LiveVPNStatus::default(),
            guardian_install_state: GuardianInstallState::NotInstalled,
            guardian_status: None,
            live_connections: Vec::new(),
            per_app_active_counts: BTreeMap::new(),
            today_app_summaries: BTreeMap::new(),
            off_route_app_ids: Vec::new(),
            selected_tab: MainTab::Apps,
            selected_app_id: None,
            wizard: WizardState::default(),
            selected_stats_range: StatsRange::Today,
            global_stats_summary: TrafficSummary::default(),
            per_app_stats_summaries: BTreeMap::new(),
            stats_hourly_buckets: Vec::new(),
            stats_daily_buckets: Vec::new(),
            last_probe_result: None,
            bypass_findings: Vec::new(),
            last_bypass_scan_at: None,
            alerts: Vec::new(),
            is_busy: false,
            is_transition_blocking: false,
            is_smart_node_unsafe_selection: false,
            smart_node_unsafe_reason: None,
            banner_notice: None,
            last_error_message: None,
        }
    }
}

impl AppState {
    /// 重新评估保护状态与状态灯。
    pub fn protection(&self) -> ProtectionEvaluation {
        let mut result = evaluate(&ProtectionInputs {
            settings: &self.settings,
            health: &self.health,
            guardian_status: self.guardian_status.as_ref(),
            live: &self.live_vpn,
            smart_node_unsafe_selection: self.is_smart_node_unsafe_selection,
            transition_blocking: self.is_transition_blocking,
            has_off_route_or_bypass_alert: self.has_any_anomaly(),
        });
        // 智能节点不合规导致的封闭，用具体原因替换通用说明。
        let reason = match self.smart_node_unsafe_reason.clone() {
            Some(reason) if self.is_smart_node_unsafe_selection => Some(reason),
            _ => None,
        };
        if let Some(reason) = reason {
            if matches!(result.state, super::ProtectionState::LineDownBlocked { .. }) {
                result.state = super::ProtectionState::LineDownBlocked { reason: reason.clone() };
                result.detail = reason;
            }
        }
        result
    }

    fn has_any_anomaly(&self) -> bool {
        !self.off_route_app_ids.is_empty() || !self.bypass_findings.is_empty()
    }

    /// 单个应用的状态徽章。
    pub fn badge(&self, app: &ManagedApp) -> rf_core::models::AppProtectionBadge {
        let has_app_anomaly = self.off_route_app_ids.contains(&app.id)
            || self.bypass_findings.iter().any(|finding| finding.app_id == app.id);
        app_badge(app, &self.protection().state, &self.settings, has_app_anomaly)
    }

    /// 当前选中的应用；没有选中或已不存在时退回列表中的第一个。
    pub fn selected_app(&self) -> Option<&ManagedApp> {
        let by_selection = self
            .selected_app_id
            .as_deref()
            .and_then(|id| self.apps.iter().find(|app| app.id == id));
        by_selection.or_else(|| self.apps.first())
    }

    /// "验证与告警"标签页上显示的告警数量角标。
    pub fn diagnostics_badge_count(&self) -> usize {
        self.bypass_findings.len() + self.off_route_app_ids.len()
    }

    /// 是否应在启动时显示配置向导。
    pub fn should_show_wizard(&self) -> bool {
        !self.settings.onboarding_completed && !self.wizard.completed
    }

    /// 顶部横幅列表，按显示顺序排列。
    ///
    /// 红色横幅只表示保护失效且守护未接管，其中不提供任何"临时放行"入口。
    pub fn banners(&self) -> Vec<Banner> {
        let mut banners = Vec::new();
        let evaluation = self.protection();

        if !self.settings.master_enabled {
            banners.push(Banner {
                tone: BannerTone::Warning,
                title: String::from("围栏已暂停"),
                message: String::from("围栏总开关已关闭，所有应用均已恢复默认网络通行。"),
            });
        } else {
            match evaluation.status_light {
                rf_core::models::StatusLightColor::Purple => banners.push(Banner {
                    tone: BannerTone::Danger,
                    title: evaluation.headline.clone(),
                    message: evaluation.detail.clone(),
                }),
                rf_core::models::StatusLightColor::Red => {
                    banners.push(Banner {
                        tone: BannerTone::Danger,
                        title: format!("保护失效 · {}", evaluation.headline),
                        message: evaluation.detail.clone(),
                    })
                }
                _ => {}
            }
        }

        if let Some(notice) = &self.banner_notice {
            banners.push(Banner {
                tone: BannerTone::Success,
                title: String::from("操作完成"),
                message: notice.clone(),
            });
        }
        if let Some(error) = &self.last_error_message {
            banners.push(Banner {
                tone: BannerTone::Danger,
                title: String::from("操作提示"),
                message: error.clone(),
            });
        }
        banners
    }

    /// 应用列表的工具栏摘要文字。
    pub fn apps_summary(&self) -> String {
        let enabled = self.apps.iter().filter(|app| app.enabled).count();
        format!("共 {} 个应用 · 已加入围栏 {} 个", self.apps.len(), enabled)
    }

    /// 从当前出站列表计算指定名称的合规状态；名称为空表示尚未配置。
    pub fn outbound_safety(&self, outbound_name: &str) -> rf_core::models::OutboundSafetyStatus {
        let trimmed = outbound_name.trim();
        if trimmed.is_empty() {
            return rf_core::models::OutboundSafetyStatus::NotConfigured;
        }
        if rf_core::models::ClashProxyInfo::BUILT_IN_NON_PROXY_NAMES
            .contains(&trimmed.to_uppercase().as_str())
        {
            return rf_core::models::OutboundSafetyStatus::BuiltInNonProxy {
                name: trimmed.to_string(),
                type_: trimmed.to_uppercase(),
            };
        }
        match self.proxies_map.get(trimmed) {
            None => rf_core::models::OutboundSafetyStatus::Missing(trimmed.to_string()),
            Some(info) if info.is_strategy_group() => {
                rf_core::models::OutboundSafetyStatus::StrategyGroup {
                    name: trimmed.to_string(),
                    type_: info.proxy_type.clone(),
                }
            }
            Some(info) if !info.is_selectable_proxy_leaf() => {
                rf_core::models::OutboundSafetyStatus::BuiltInNonProxy {
                    name: trimmed.to_string(),
                    type_: info.proxy_type.clone(),
                }
            }
            Some(_) => rf_core::models::OutboundSafetyStatus::ValidProxyLeaf,
        }
    }
}
