//! `GuardianAppEntry` 与 `GuardianConfig`（守护配置，含 IPC 边界消毒）。
//!
//! 移植自 `Sources/RouteGuardCore/Guardian/GuardianModels.swift`。

use rf_core::models::ManagedApp;
use rf_core::rules::app_path_matcher::AppPathMatcher;

use serde::{Deserialize, Serialize};

/// 对应 Swift `GuardianAppEntry`。
///
/// `bundlePath` 在 Windows 上表示应用主可执行文件路径或应用目录；JSON 键保持
/// `bundlePath` 不变以兼容帧格式。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct GuardianAppEntry {
    pub id: String,
    pub name: String,
    #[serde(rename = "bundlePath")]
    pub bundle_path: String,
    #[serde(rename = "extraPaths")]
    pub extra_paths: Vec<String>,
    pub enabled: bool,
}

impl Default for GuardianAppEntry {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            bundle_path: String::new(),
            extra_paths: Vec::new(),
            enabled: true,
        }
    }
}

impl<'de> Deserialize<'de> for GuardianAppEntry {
    /// 与 Swift 一致：五个字段缺一不可（缺失或 `null` 均为错误），未知字段忽略。
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(field_identifier, rename_all = "camelCase")]
        enum Field {
            Id,
            Name,
            BundlePath,
            ExtraPaths,
            Enabled,
            #[serde(other)]
            Other,
        }

        struct EntryVisitor;

        impl<'de> serde::de::Visitor<'de> for EntryVisitor {
            type Value = GuardianAppEntry;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a GuardianAppEntry object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut id: Option<String> = None;
                let mut name: Option<String> = None;
                let mut bundle_path: Option<String> = None;
                let mut extra_paths: Option<Vec<String>> = None;
                let mut enabled: Option<bool> = None;
                while let Some(key) = map.next_key()? {
                    match key {
                        Field::Id => id = Some(map.next_value()?),
                        Field::Name => name = Some(map.next_value()?),
                        Field::BundlePath => bundle_path = Some(map.next_value()?),
                        Field::ExtraPaths => extra_paths = Some(map.next_value()?),
                        Field::Enabled => enabled = Some(map.next_value()?),
                        Field::Other => {
                            map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                let missing = |f: &'static str| serde::de::Error::missing_field(f);
                Ok(GuardianAppEntry {
                    id: id.ok_or_else(|| missing("id"))?,
                    name: name.ok_or_else(|| missing("name"))?,
                    bundle_path: bundle_path.ok_or_else(|| missing("bundlePath"))?,
                    extra_paths: extra_paths.ok_or_else(|| missing("extraPaths"))?,
                    enabled: enabled.ok_or_else(|| missing("enabled"))?,
                })
            }
        }

        deserializer.deserialize_map(EntryVisitor)
    }
}

impl GuardianAppEntry {
    /// 对应 Swift `GuardianAppEntry(id:name:bundlePath:extraPaths:enabled:)`。
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        bundle_path: impl Into<String>,
        extra_paths: Vec<String>,
        enabled: bool,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            bundle_path: bundle_path.into(),
            extra_paths,
            enabled,
        }
    }
}

impl From<&ManagedApp> for GuardianAppEntry {
    /// 等价于 Swift `GuardianAppEntry(from: ManagedApp)`。
    fn from(app: &ManagedApp) -> Self {
        Self {
            id: app.id.clone(),
            name: app.name.clone(),
            bundle_path: app.exe_path.clone(),
            extra_paths: app.extra_paths.clone(),
            enabled: app.enabled,
        }
    }
}

impl From<ManagedApp> for GuardianAppEntry {
    fn from(app: ManagedApp) -> Self {
        Self::from(&app)
    }
}

/// 对应 Swift `GuardianConfig`。JSON 键与 Swift 版一致。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GuardianConfig {
    #[serde(rename = "masterEnabled")]
    pub master_enabled: bool,
    #[serde(rename = "allowLAN")]
    pub allow_lan: bool,
    pub apps: Vec<GuardianAppEntry>,
    #[serde(rename = "vpnHealthy")]
    pub vpn_healthy: bool,
    #[serde(rename = "clashAPIURL")]
    pub clash_api_url: String,
    #[serde(rename = "expectedRuleProvidersHealthy")]
    pub expected_rule_providers_healthy: bool,
    #[serde(rename = "flushDNSNonce")]
    pub flush_dns_nonce: i64,
    #[serde(rename = "transitionBlocking")]
    pub transition_blocking: bool,
}

impl Default for GuardianConfig {
    /// 对应 Swift `GuardianConfig()` 默认构造。
    fn default() -> Self {
        Self {
            master_enabled: true,
            allow_lan: false,
            apps: Vec::new(),
            vpn_healthy: false,
            clash_api_url: String::new(),
            expected_rule_providers_healthy: false,
            flush_dns_nonce: 0,
            transition_blocking: false,
        }
    }
}

impl GuardianConfig {
    /// 对应 Swift `GuardianConfig(...)` 完整构造。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        master_enabled: bool,
        allow_lan: bool,
        apps: Vec<GuardianAppEntry>,
        vpn_healthy: bool,
        clash_api_url: impl Into<String>,
        expected_rule_providers_healthy: bool,
        flush_dns_nonce: i64,
        transition_blocking: bool,
    ) -> Self {
        Self {
            master_enabled,
            allow_lan,
            apps,
            vpn_healthy,
            clash_api_url: clash_api_url.into(),
            expected_rule_providers_healthy,
            flush_dns_nonce,
            transition_blocking,
        }
    }

    /// 对应 Swift `enabledApps`。
    pub fn enabled_apps(&self) -> Vec<GuardianAppEntry> {
        self.apps.iter().filter(|a| a.enabled).cloned().collect()
    }

    /// 去除控制字符（NUL、CR、LF）并去除首尾空白（对应 Swift 内部 `cleanString`）。
    fn clean_string(value: &str) -> String {
        value.replace(['\0', '\r', '\n'], "").trim().to_string()
    }

    /// IPC 边界配置消毒：剔除换行、空字节、非绝对路径，以及系统/Clash 受保护路径
    /// （对应 Swift `GuardianConfig.sanitized()`，按 Windows 语义实现）。
    pub fn sanitized(&self) -> GuardianConfig {
        fn valid_path(raw: &str) -> Option<String> {
            if raw.contains(['\0', '\r', '\n']) {
                return None;
            }
            let normalized = AppPathMatcher::normalize_path(raw);
            // Windows 绝对路径：`C:\...`（盘符 + 冒号 + 分隔符）。
            let bytes = normalized.as_bytes();
            let is_absolute = bytes.len() >= 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && bytes[2] == b'\\';
            if !is_absolute || normalized.chars().count() <= 3 {
                return None;
            }
            if AppPathMatcher::is_protected_system_or_clash_path(&normalized) {
                return None;
            }
            Some(normalized)
        }

        let sanitized_apps: Vec<GuardianAppEntry> = self
            .apps
            .iter()
            .filter_map(|entry| {
                let clean_bundle = valid_path(&entry.bundle_path)?;
                let mut clean_extras: Vec<String> = entry.extra_paths.iter().filter_map(|p| valid_path(p)).collect();
                clean_extras.sort();
                clean_extras.dedup();
                let clean_id = Self::clean_string(&entry.id);
                let clean_name = Self::clean_string(&entry.name);
                if clean_id.is_empty() || clean_name.is_empty() {
                    return None;
                }
                Some(GuardianAppEntry {
                    id: clean_id,
                    name: clean_name,
                    bundle_path: clean_bundle,
                    extra_paths: clean_extras,
                    enabled: entry.enabled,
                })
            })
            .collect();

        let clean_api = Self::clean_string(&self.clash_api_url);
        let validated_api = if clean_api.is_empty() {
            String::new()
        } else if rf_core::models::ClashEndpoint::parse(&clean_api).is_ok() {
            clean_api
        } else {
            String::new()
        };

        GuardianConfig {
            master_enabled: self.master_enabled,
            allow_lan: self.allow_lan,
            apps: sanitized_apps,
            vpn_healthy: self.vpn_healthy,
            clash_api_url: validated_api,
            expected_rule_providers_healthy: self.expected_rule_providers_healthy,
            flush_dns_nonce: self.flush_dns_nonce.max(0),
            transition_blocking: self.transition_blocking,
        }
    }
}

impl<'de> Deserialize<'de> for GuardianConfig {
    /// 与 Swift 一致：除 `transitionBlocking` 外的字段缺一不可（缺失或 `null` 均为错误），
    /// `transitionBlocking` 缺省为 `false`，未知字段忽略。
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(field_identifier, rename_all = "camelCase")]
        enum Field {
            MasterEnabled,
            #[serde(rename = "allowLAN")]
            AllowLan,
            Apps,
            VpnHealthy,
            #[serde(rename = "clashAPIURL")]
            ClashApiUrl,
            ExpectedRuleProvidersHealthy,
            #[serde(rename = "flushDNSNonce")]
            FlushDnsNonce,
            TransitionBlocking,
            #[serde(other)]
            Other,
        }

        struct ConfigVisitor;

        impl<'de> serde::de::Visitor<'de> for ConfigVisitor {
            type Value = GuardianConfig;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a GuardianConfig object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut master_enabled: Option<bool> = None;
                let mut allow_lan: Option<bool> = None;
                let mut apps: Option<Vec<GuardianAppEntry>> = None;
                let mut vpn_healthy: Option<bool> = None;
                let mut clash_api_url: Option<String> = None;
                let mut expected_rule_providers_healthy: Option<bool> = None;
                let mut flush_dns_nonce: Option<i64> = None;
                let mut transition_blocking: Option<bool> = None;
                while let Some(key) = map.next_key()? {
                    match key {
                        Field::MasterEnabled => master_enabled = Some(map.next_value()?),
                        Field::AllowLan => allow_lan = Some(map.next_value()?),
                        Field::Apps => apps = Some(map.next_value()?),
                        Field::VpnHealthy => vpn_healthy = Some(map.next_value()?),
                        Field::ClashApiUrl => clash_api_url = Some(map.next_value()?),
                        Field::ExpectedRuleProvidersHealthy => expected_rule_providers_healthy = Some(map.next_value()?),
                        Field::FlushDnsNonce => flush_dns_nonce = Some(map.next_value()?),
                        Field::TransitionBlocking => transition_blocking = Some(map.next_value()?),
                        Field::Other => {
                            map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                let missing = |f: &'static str| serde::de::Error::missing_field(f);
                Ok(GuardianConfig {
                    master_enabled: master_enabled.ok_or_else(|| missing("masterEnabled"))?,
                    allow_lan: allow_lan.ok_or_else(|| missing("allowLAN"))?,
                    apps: apps.ok_or_else(|| missing("apps"))?,
                    vpn_healthy: vpn_healthy.ok_or_else(|| missing("vpnHealthy"))?,
                    clash_api_url: clash_api_url.ok_or_else(|| missing("clashAPIURL"))?,
                    expected_rule_providers_healthy: expected_rule_providers_healthy
                        .ok_or_else(|| missing("expectedRuleProvidersHealthy"))?,
                    flush_dns_nonce: flush_dns_nonce.ok_or_else(|| missing("flushDNSNonce"))?,
                    transition_blocking: transition_blocking.unwrap_or(false),
                })
            }
        }

        deserializer.deserialize_map(ConfigVisitor)
    }
}
