//! 生成供用户手动复制到 Clash 客户端的覆写配置片段。
//!
//! 移植自 `Sources/RouteGuardCore/Rules/OverrideSnippetGenerator.swift`。
//!
//! # 用途
//! 自动修补之外，用户可以自己把围栏规则粘贴到客户端里。本模块生成两种片段：
//! - FlClash 或通用 mihomo 的 YAML 覆写片段：`type: file` 的双规则集与置顶规则。
//! - Clash Verge Rev 的全局扩展脚本片段：写入 Script.js 的 JavaScript，置顶双规则集。
//!
//! # 公开接口
//! - [`generate_fl_clash_yaml_snippet`]：生成 YAML 覆写片段。
//! - [`generate_clash_verge_js_snippet`]：生成 Clash Verge Rev 的 Script.js 片段。
//! - [`generate_snippet`]：按 [`AppSettings`] 的接入模式生成对应片段。
//!
//! # 设计取舍
//! JS 片段直接复用 [`ClashVergeConfigPatcher::render_script_js_block`]，与自动修补写入
//! Script.js 的内容完全一致；用户手动粘贴的片段和自动修补的结果因此不会有差异。
//!
//! # 与 Swift 版的差异
//! Swift 版在规则集路径为空时，默认使用 macOS 上 FlClash 数据目录下的绝对路径。Windows 版
//! 改用 [`crate::clash::config_discovery::default_fl_clash_directory`]，即
//! `%APPDATA%\com.follow\clash`。当 `%APPDATA%` 不可用时，该目录回退为临时目录，此时生成
//! 的路径不可用于实际部署，调用方应当提示用户填写路径。
//!
//! # 占位符
//! 未配置专属出站时，片段中写入 `<YOUR_WG_OUTBOUND>` 作为占位符；用户粘贴后需要替换它。

use crate::clash::config_discovery::default_fl_clash_directory;
use crate::clash::verge_patcher::ClashVergeConfigPatcher;
use crate::models::{AccessMode, AppSettings};
use crate::rules::rule_generator::{GeneratedRuleSets, RuleGenerator};

/// 未配置专属出站时写入片段的占位符。
pub const OUTBOUND_PLACEHOLDER: &str = "<YOUR_WG_OUTBOUND>";

/// 生成 FlClash 或通用 mihomo 的 YAML 覆写片段（对应 Swift `generateFlClashYAMLSnippet`）。
///
/// `managed_provider_path` 与 `block_provider_path` 是规则集文件在磁盘上的路径，会以单引号
/// 写入配置；它们是 `type: file` 的规则集，所以必须是 mihomo 进程能够读取的绝对路径。
#[allow(clippy::too_many_arguments)]
pub fn generate_fl_clash_yaml_snippet(
    outbound_name: &str,
    allow_lan: bool,
    managed_provider_name: &str,
    block_provider_name: &str,
    managed_provider_path: &str,
    block_provider_path: &str,
) -> String {
    let outbound = outbound_name.trim();
    let display_outbound = if outbound.is_empty() {
        OUTBOUND_PLACEHOLDER
    } else {
        outbound
    };
    let lan_rule_line = if allow_lan { "  - GEOIP,LAN,DIRECT\n" } else { "" };

    format!(
        "# RouteFence (线路围栏) FlClash / Mihomo 覆写片段\n\
         mode: rule\n\
         ipv6: false\n\
         find-process-mode: always\n\
         \n\
         dns:\n\
         \x20 enable: true\n\
         \x20 ipv6: false\n\
         \x20 respect-rules: true\n\
         \x20 proxy-server-nameserver:\n\
         \x20 \x20 - 223.5.5.5\n\
         \x20 \x20 - 1.1.1.1\n\
         \n\
         rule-providers:\n\
         \x20 {managed_provider_name}:\n\
         \x20 \x20 type: file\n\
         \x20 \x20 behavior: classical\n\
         \x20 \x20 path: {managed_path}\n\
         \x20 {block_provider_name}:\n\
         \x20 \x20 type: file\n\
         \x20 \x20 behavior: classical\n\
         \x20 \x20 path: {block_path}\n\
         \n\
         rules:\n\
         {lan_rule_line}  - RULE-SET,{block_provider_name},REJECT\n\
         \x20 - RULE-SET,{managed_provider_name},{display_outbound}\n",
        managed_path = RuleGenerator::yaml_single_quoted(managed_provider_path),
        block_path = RuleGenerator::yaml_single_quoted(block_provider_path),
    )
}

/// 生成 Clash Verge Rev 的全局扩展脚本片段（对应 Swift `generateClashVergeJSSnippet`）。
///
/// `managed_rules` 与 `block_rules` 是写入 inline 规则集的规则，通常来自
/// [`RuleGenerator::generate`] 的结果。未配置专属出站时写入 [`OUTBOUND_PLACEHOLDER`]。
pub fn generate_clash_verge_js_snippet(
    outbound_name: &str,
    allow_lan: bool,
    managed_provider_name: &str,
    block_provider_name: &str,
    managed_rules: &[String],
    block_rules: &[String],
) -> String {
    let outbound = outbound_name.trim();
    let display_outbound = if outbound.is_empty() {
        OUTBOUND_PLACEHOLDER
    } else {
        outbound
    };
    let patcher = ClashVergeConfigPatcher::with_provider_names(
        default_fl_clash_directory(),
        managed_provider_name,
        block_provider_name,
    );
    let rule_sets = GeneratedRuleSets::new(
        managed_rules.to_vec(),
        block_rules.to_vec(),
        RuleGenerator::render_yaml(managed_rules),
        RuleGenerator::render_yaml(block_rules),
    );

    format!(
        "// RouteFence (线路围栏) Clash Verge Rev 全局扩展脚本\n{}\n",
        patcher.render_script_js_block(&rule_sets, display_outbound, allow_lan)
    )
}

/// 按 [`AppSettings`] 的接入模式生成对应客户端的覆写片段（对应 Swift `generateSnippet`）。
///
/// - `settings.rule_provider_path` 或 `settings.block_rule_provider_path` 为空时，使用
///   FlClash 数据目录下 `routeguard-managed-apps.yaml` 与
///   `routeguard-managed-apps-block.yaml` 的默认路径。
/// - `rule_sets` 为 `None` 时使用空的规则集。应用列表不在 [`AppSettings`] 里，
///   调用方需要规则时先用 [`RuleGenerator::generate`] 生成，再传进来。
pub fn generate_snippet(settings: &AppSettings, rule_sets: Option<&GeneratedRuleSets>) -> String {
    let empty = GeneratedRuleSets::new(Vec::new(), Vec::new(), String::new(), String::new());
    let rule_sets = rule_sets.cloned().unwrap_or(empty);

    match settings.access_mode {
        AccessMode::VergeController => generate_clash_verge_js_snippet(
            &settings.wg_outbound_name,
            settings.allow_lan,
            &settings.rule_provider_name,
            &settings.block_rule_provider_name,
            &rule_sets.managed_rules,
            &rule_sets.block_rules,
        ),
        AccessMode::FlClashController | AccessMode::StandaloneCore => {
            let directory = default_fl_clash_directory();
            let managed_path = if settings.rule_provider_path.is_empty() {
                directory
                    .join("routeguard-managed-apps.yaml")
                    .to_string_lossy()
                    .into_owned()
            } else {
                settings.rule_provider_path.clone()
            };
            let block_path = if settings.block_rule_provider_path.is_empty() {
                directory
                    .join("routeguard-managed-apps-block.yaml")
                    .to_string_lossy()
                    .into_owned()
            } else {
                settings.block_rule_provider_path.clone()
            };
            generate_fl_clash_yaml_snippet(
                &settings.wg_outbound_name,
                settings.allow_lan,
                &settings.rule_provider_name,
                &settings.block_rule_provider_name,
                &managed_path,
                &block_path,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fl_clash_snippet_contains_fence_rules() {
        let yaml = generate_fl_clash_yaml_snippet(
            "US-Oregon-WG",
            true,
            "custom-apps",
            "custom-block",
            r"C:\Users\me\AppData\Roaming\com.follow\clash\routeguard-managed-apps.yaml",
            r"C:\rules.yaml",
        );
        assert!(yaml.contains("mode: rule"));
        assert!(yaml.contains("GEOIP,LAN,DIRECT"));
        assert!(yaml.contains("RULE-SET,custom-block,REJECT"));
        assert!(yaml.contains("RULE-SET,custom-apps,US-Oregon-WG"));
        // 阻断规则集排在专线规则集之前。
        let block = yaml.find("RULE-SET,custom-block,REJECT").expect("block");
        let managed = yaml.find("RULE-SET,custom-apps,US-Oregon-WG").expect("managed");
        assert!(block < managed);
        // 路径以单引号写入，反斜杠保持原样。
        assert!(yaml.contains(r"path: 'C:\rules.yaml'"));
    }

    #[test]
    fn fl_clash_snippet_omits_lan_rule_when_allow_lan_is_off() {
        let yaml = generate_fl_clash_yaml_snippet(
            "US-WG",
            false,
            "managed-apps",
            "managed-apps-block",
            "./managed.yaml",
            "./block.yaml",
        );
        assert!(!yaml.contains("GEOIP,LAN,DIRECT"));
        let rules_at = yaml.find("rules:\n").expect("rules");
        assert!(
            yaml[rules_at..].starts_with("rules:\n  - RULE-SET,managed-apps-block,REJECT\n"),
            "{}",
            &yaml[rules_at..]
        );
    }

    #[test]
    fn snippets_use_placeholder_when_outbound_is_empty() {
        let yaml = generate_fl_clash_yaml_snippet(
            "  ",
            false,
            "managed-apps",
            "managed-apps-block",
            "./m.yaml",
            "./b.yaml",
        );
        assert!(yaml.contains("RULE-SET,managed-apps,<YOUR_WG_OUTBOUND>"));

        let js = generate_clash_verge_js_snippet(
            "",
            false,
            "managed-apps",
            "managed-apps-block",
            &["PROCESS-NAME-REGEX,^Chrome( |$)".to_string()],
            &[],
        );
        assert!(js.contains(OUTBOUND_PLACEHOLDER));
    }

    #[test]
    fn clash_verge_js_snippet_matches_patcher_output() {
        let managed = vec!["PROCESS-NAME-REGEX,^Chrome( |$)".to_string()];
        let js = generate_clash_verge_js_snippet(
            "US-Oregon-WG",
            false,
            "managed-apps",
            "managed-apps-block",
            &managed,
            &[],
        );
        assert!(js.contains("function main(config, profileName)"));
        assert!(js.contains("US-Oregon-WG"));
        assert!(js.contains("PROCESS-NAME-REGEX,^Chrome( |$)"));
        // 片段与自动修补写入 Script.js 的注入块一致，便于用户对照。
        let patcher = ClashVergeConfigPatcher::new(".");
        let rule_sets = GeneratedRuleSets::new(
            managed,
            Vec::new(),
            RuleGenerator::render_yaml(&[]),
            String::new(),
        );
        let patched = patcher
            .patch_script_js("", &rule_sets, "US-Oregon-WG", false)
            .expect("patch");
        let block = patched.trim_end();
        assert!(
            js.contains(block),
            "generated snippet must contain the same injected block as the patcher writes"
        );
    }

    #[test]
    fn yaml_snippet_paths_are_quoted_to_prevent_injection() {
        // 路径中的单引号会被转义为两个单引号，换行符被剔除，无法借此注入其他 YAML 键。
        let yaml = generate_fl_clash_yaml_snippet(
            "US-WG",
            false,
            "managed-apps",
            "managed-apps-block",
            "a'b\r\nmode: global",
            "./b.yaml",
        );
        assert!(yaml.contains("path: 'a''bmode: global'"));
        assert!(!yaml.contains("\nmode: global"));
        assert_eq!(yaml.matches("mode: rule").count(), 1);
    }

    fn settings(access_mode: AccessMode) -> AppSettings {
        AppSettings {
            access_mode,
            ..AppSettings::default()
        }
    }

    #[test]
    fn generate_snippet_selects_format_by_access_mode() {
        let rule_sets = GeneratedRuleSets::new(
            vec!["PROCESS-NAME-REGEX,^Chrome( |$)".to_string()],
            Vec::new(),
            String::new(),
            String::new(),
        );

        let js = generate_snippet(&settings(AccessMode::VergeController), Some(&rule_sets));
        assert!(js.contains("function main(config, profileName)"));

        let yaml = generate_snippet(&settings(AccessMode::FlClashController), Some(&rule_sets));
        assert!(yaml.contains("type: file"));

        // 独立内核与 FlClash 使用同一种 YAML 片段。
        let standalone = generate_snippet(&settings(AccessMode::StandaloneCore), Some(&rule_sets));
        assert!(standalone.contains("rule-providers:"));
    }

    #[test]
    fn generate_snippet_defaults_to_fl_clash_rule_file_paths() {
        let yaml = generate_snippet(&settings(AccessMode::FlClashController), None);
        // 未提供规则集时使用空规则集，生成的 YAML 片段里没有应用规则。
        assert!(yaml.contains("RULE-SET,managed-apps,<YOUR_WG_OUTBOUND>"));
        let directory = default_fl_clash_directory();
        assert!(yaml.contains(&RuleGenerator::yaml_single_quoted(
            &directory.join("routeguard-managed-apps.yaml").to_string_lossy()
        )));
        assert!(yaml.contains(&RuleGenerator::yaml_single_quoted(
            &directory
                .join("routeguard-managed-apps-block.yaml")
                .to_string_lossy()
        )));
    }
}
