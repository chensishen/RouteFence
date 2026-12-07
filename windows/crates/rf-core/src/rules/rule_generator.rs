//! 围栏双规则集生成器（含 K1：为每个围栏内应用同时生成 `PROCESS-PATH-REGEX` 与 `PROCESS-NAME-REGEX`）。
//!
//! 移植自 `Sources/RouteGuardCore/Rules/RuleGenerator.swift`。原子写文件
//! （`writeAtomic` / `writeRuleSets`）未移植：macOS 版用 POSIX `rename`，Windows 的等价
//! 原子替换由后续 `storage` 任务实现。

use crate::models::ManagedApp;
use crate::rules::app_path_matcher::AppPathMatcher;

/// 双规则集（`managed-apps` 与 `managed-apps-block`）生成结果（对应 Swift `GeneratedRuleSets`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedRuleSets {
    pub managed_rules: Vec<String>,
    pub block_rules: Vec<String>,
    pub managed_yaml: String,
    pub block_yaml: String,
}

impl GeneratedRuleSets {
    pub fn new(
        managed_rules: Vec<String>,
        block_rules: Vec<String>,
        managed_yaml: String,
        block_yaml: String,
    ) -> Self {
        Self {
            managed_rules,
            block_rules,
            managed_yaml,
            block_yaml,
        }
    }
}

/// 围栏双规则集生成器（对应 Swift `RuleGenerator`）。
pub struct RuleGenerator;

impl RuleGenerator {
    /// 生成双规则集（原始规则数组 + YAML 文本）。
    ///
    /// - `apps`：围栏应用列表（仅 `enabled == true` 且非受保护路径的应用生效）
    /// - `master_enabled`：围栏总开关；关闭时清空用户应用规则（仅保留常驻探针）
    /// - `block_all_managed`：专属线路关闭（`!lineEnabled`）时全部围栏内应用切入
    ///   `managed-apps-block`
    /// - `force_block_all`：线路异常/策略组回退触发的强制断网（`lineDownBlocked`）
    /// - `egress_probe_path`：独立出口 IP 探针可执行文件路径；提供时始终写入 `managed-apps`
    #[allow(clippy::too_many_arguments)]
    pub fn generate(
        apps: &[ManagedApp],
        master_enabled: bool,
        block_all_managed: bool,
        force_block_all: bool,
        egress_probe_path: Option<&str>,
    ) -> GeneratedRuleSets {
        let probe_rules = Self::build_probe_rules(egress_probe_path);

        if !master_enabled {
            let managed = Self::deduplicate_preserving_order(probe_rules);
            let block: Vec<String> = Vec::new();
            return GeneratedRuleSets::new(
                managed.clone(),
                block,
                Self::render_yaml(&managed),
                Self::render_yaml(&Vec::new()),
            );
        }

        let app_rules = Self::build_app_rules(apps);
        let should_block = block_all_managed || force_block_all;

        let (block_rules, managed_rules) = if should_block {
            // managed-apps-block 严格排在 managed-apps 之前触发 REJECT；
            // managed-apps 保留探针常驻及围栏内应用规则（纵深防御）
            (app_rules.clone(), Self::deduplicate_preserving_order(probe_rules.into_iter().chain(app_rules).collect()))
        } else {
            (Vec::new(), Self::deduplicate_preserving_order(app_rules.into_iter().chain(probe_rules).collect()))
        };

        GeneratedRuleSets::new(
            managed_rules.clone(),
            block_rules.clone(),
            Self::render_yaml(&managed_rules),
            Self::render_yaml(&block_rules),
        )
    }

    /// 为已启用的围栏内应用构建规则列表：
    /// 1. `PROCESS-PATH-REGEX,^<escaped>(\\|$)`（覆盖 `exe_path` 与每个 `extra_path`）
    /// 2. `PROCESS-NAME-REGEX,^<escaped>( |$)`（K1：补齐路径无法解析时的进程名匹配缺口）
    pub fn build_app_rules(apps: &[ManagedApp]) -> Vec<String> {
        let mut rules: Vec<String> = Vec::new();
        for app in apps.iter().filter(|a| a.enabled) {
            if !Self::is_safe_rule_input(&app.exe_path) {
                continue;
            }
            let normalized_exe = AppPathMatcher::normalize_path(&app.exe_path);
            if normalized_exe.is_empty()
                || AppPathMatcher::is_protected_system_or_clash_path(&normalized_exe)
            {
                continue;
            }

            for raw_path in app.all_match_paths() {
                if !Self::is_safe_rule_input(&raw_path) {
                    continue;
                }
                let normalized = AppPathMatcher::normalize_path(&raw_path);
                if normalized.is_empty()
                    || AppPathMatcher::is_protected_system_or_clash_path(&normalized)
                {
                    continue;
                }
                let regex = AppPathMatcher::process_path_regex(&normalized);
                rules.push(format!("PROCESS-PATH-REGEX,{regex}"));
            }

            // K1：为每个围栏内应用同步生成 PROCESS-NAME-REGEX
            if let Some(prefix) = AppPathMatcher::process_name_prefix(&normalized_exe, Some(&app.name)) {
                if Self::is_safe_rule_input(&prefix) && !prefix.is_empty() {
                    let name_regex = AppPathMatcher::process_name_regex(&prefix);
                    rules.push(format!("PROCESS-NAME-REGEX,{name_regex}"));
                }
            }
        }
        Self::deduplicate_preserving_order(rules)
    }
}

impl RuleGenerator {
    /// 将规则数组渲染为 mihomo classical rule-provider YAML（对应 Swift `renderYAML`）。
    pub fn render_yaml(rules: &[String]) -> String {
        let cleaned: Vec<String> = rules
            .iter()
            .filter(|r| Self::is_safe_rule_input(r) && !r.is_empty())
            .cloned()
            .collect();
        if cleaned.is_empty() {
            return String::from("payload: []\n");
        }
        let mut lines = vec![String::from("payload:")];
        for rule in &cleaned {
            lines.push(format!("  - {}", Self::yaml_single_quoted(rule)));
        }
        let mut out = lines.join("\n");
        out.push('\n');
        out
    }

    /// 严格 YAML 单引号转义（`'` → `''`，剔除换行与 NUL 字符以防注入）。
    pub fn yaml_single_quoted(value: &str) -> String {
        let sanitized = value.replace(['\0', '\r', '\n'], "");
        let escaped = sanitized.replace('\'', "''");
        format!("'{escaped}'")
    }

    /// `writeAtomic` / `writeRuleSets` 的实现留给后续 storage 任务。
    pub fn is_safe_rule_input(value: &str) -> bool {
        !value.contains('\n') && !value.contains('\r') && !value.contains('\0')
    }

    /// 去重并保持首次出现顺序（对应 Swift `deduplicatePreservingOrder`）。
    pub fn deduplicate_preserving_order(items: Vec<String>) -> Vec<String> {
        let mut seen = std::collections::HashSet::new();
        let mut result = Vec::with_capacity(items.len());
        for item in items {
            if seen.insert(item.clone()) {
                result.push(item);
            }
        }
        result
    }

    /// 对应 Swift 私有函数 `buildProbeRules`。
    fn build_probe_rules(egress_probe_path: Option<&str>) -> Vec<String> {
        let Some(raw_path) = egress_probe_path else {
            return Vec::new();
        };
        if !Self::is_safe_rule_input(raw_path) {
            return Vec::new();
        }
        let normalized = AppPathMatcher::normalize_path(raw_path);
        if normalized.is_empty() {
            return Vec::new();
        }
        vec![format!(
            "PROCESS-PATH-REGEX,{}",
            AppPathMatcher::process_path_regex(&normalized)
        )]
    }
}
