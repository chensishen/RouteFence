//! Clash Verge Rev 的深度持久化与热重载修补器。
//!
//! 移植自 `Sources/RouteGuardCore/Rules/ClashVergeConfigPatcher.swift`。
//!
//! # 用途
//! 把围栏规则持久化到 Clash Verge Rev 的配置中，使订阅更新、切换 profile 或重启应用后
//! 围栏规则仍然生效。Clash Verge Rev 的配置由多个文件组成，本模块修补其中四个
//! （订阅本身不改动）：
//!
//! 1. `profiles/Merge.yaml`：全局合并配置。写入 inline 的双规则集与 DNS 约束。Clash Verge
//!    Rev 在生成运行时配置时把它合并进来，所以订阅更新后规则仍然存在。
//! 2. `profiles/Script.js`：全局扩展脚本。把用户已有的 `main` 函数包装为 `__rgUserMain`，
//!    再注入一个置顶双规则集的 `main`；重复执行不会二次包装。
//! 3. `dns_config.yaml`：独立的 DNS 覆写设置。写入 `respect-rules: true`、`ipv6: false`，
//!    并保证 `proxy-server-nameserver` 非空。
//! 4. `clash-verge.yaml`：运行时配置。修补后立即生效。
//!
//! # 公开接口
//! - [`ClashVergeConfigPatcher`]：纯文本变换方法 `patch_merge_yaml`、`patch_script_js`、
//!   `patch_dns_config_yaml`、`patch_runtime_config_yaml`；落盘方法 `patch_files_on_disk`；
//!   落盘并热重载的 `apply_and_reload`。
//! - [`ClashVergePatchResult`]：一次 `apply_and_reload` 的结果。
//! - [`SCRIPT_BEGIN_MARKER`]、[`SCRIPT_END_MARKER`]：Script.js 中注入块的起止标记。
//!
//! # 设计取舍
//!
//! ## YAML 处理
//! 与 FlClash 修补器共用 [`crate::clash::flclash_patcher::YamlConfigEditor`]，按行做幂等
//! 编辑，保留注释、键顺序与缩进。详见该模块文档中「YAML 处理」一节。
//!
//! ## 配置是多文件结构
//! Clash Verge Rev 不是单个 YAML，而是 `config.yaml`（内核基础设置）、`verge.yaml`（应用
//! 设置）、`profiles.yaml`（订阅索引）、`profiles/<uid>.yaml`（订阅）以及全局的
//! `profiles/Merge.yaml`、`profiles/Script.js`、`dns_config.yaml` 与运行时
//! `clash-verge.yaml`。本模块按这个结构处理，不改动订阅文件本身，所以订阅更新不会
//! 覆盖围栏规则。
//!
//! ## 专属出站不存在时的 fail-closed
//! 如果配置里声明了 `proxies` / `proxy-groups` / `proxy-providers`，却不包含目标出站，
//! 规则目标自动回退为 `REJECT`。这既遵守防泄漏的要求，也避免 mihomo 重载时报
//! `proxy not found`。
//!
//! ## 热重载方式
//! 通过 `PUT /configs?force=false` 重载，请求体为 `{"payload": <yaml>}`。Clash Verge Rev
//! 必须用 `force=false`，否则会重置 Service 模式的 TUN 与状态。优先下发配置正文而不是
//! 文件路径，因为 Service 模式只允许内核读取白名单目录内的文件。内核不支持
//! `payload`（返回 HTTP 400 且消息包含 payload 与 unsupported 或 not support）时，
//! 回退为按路径重载。其他错误直接返回，不重试。
//!
//! # 安全校验（与 Swift 版一致）
//! - 首次修补前为四个文件各保留单一 `.routeguard.bak` 备份；备份已存在时绝不覆盖。
//! - 专属出站名称为空时拒绝修补。
//! - 重载前读取内核当前的 `tun.enable`，写入磁盘的运行时配置与它保持一致，避免重载时
//!   意外开关 TUN。
//! - 用户 Script.js 里的 `main` 只包装一次；RouteFence 之前注入的块会先被移除再重新写入。
//! - `Merge.yaml` 里残留的、指向围栏双规则集的置顶规则会被清理，避免与 Script.js
//!   冲突或引用不存在的出站。

use std::path::PathBuf;

use crate::clash::api_client::ClashAPIClient;
use crate::clash::flclash_patcher::{
    ClashError, ConfigPatchError, YamlConfigEditor, YamlRuleProviderSpec,
    create_initial_backup_if_needed, default_proxy_server_nameservers, extract_defined_outbound_names,
    parse_yaml_scalar_value, read_text_or_empty, write_atomic,
};
use crate::clash::rule_validator::validate_rule_order;
use crate::models::{ClashAPIError, RuleOrderValidation};
use crate::rules::rule_generator::GeneratedRuleSets;

/// Script.js 中 RouteFence 注入块的起始标记（对应 Swift `scriptBeginMarker`）。
pub const SCRIPT_BEGIN_MARKER: &str = "// === ROUTEGUARD_SCRIPT_BEGIN ===";
/// Script.js 中 RouteFence 注入块的结束标记（对应 Swift `scriptEndMarker`）。
pub const SCRIPT_END_MARKER: &str = "// === ROUTEGUARD_SCRIPT_END ===";

/// Clash Verge Rev 修补与重载的结果（对应 Swift `ClashVergePatchResult`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClashVergePatchResult {
    pub merge_yaml_path: PathBuf,
    pub script_js_path: PathBuf,
    pub dns_config_path: PathBuf,
    pub runtime_config_path: PathBuf,
    /// 写入运行时配置并对齐后的 `tun.enable`。
    pub aligned_tun_enabled: bool,
    pub rule_validation: RuleOrderValidation,
}

/// Clash Verge Rev 深度持久化与热重载修补器（对应 Swift `ClashVergeConfigPatcher`）。
#[derive(Debug, Clone)]
pub struct ClashVergeConfigPatcher {
    /// Clash Verge Rev 数据目录，默认是 `%APPDATA%\io.github.clash-verge-rev.clash-verge-rev`。
    pub verge_directory: PathBuf,
    pub managed_provider_name: String,
    pub block_provider_name: String,
    pub default_proxy_server_nameservers: Vec<String>,
}

impl Default for ClashVergeConfigPatcher {
    fn default() -> Self {
        Self::new(crate::clash::config_discovery::default_clash_verge_directory())
    }
}

impl ClashVergeConfigPatcher {
    /// 用指定数据目录构造，规则集名称与 DNS 服务器使用默认值。
    pub fn new(verge_directory: impl Into<PathBuf>) -> Self {
        Self::with_provider_names(
            verge_directory,
            crate::clash::rule_validator::DEFAULT_MANAGED_PROVIDER_NAME,
            crate::clash::rule_validator::DEFAULT_BLOCK_PROVIDER_NAME,
        )
    }

    /// 用指定数据目录与规则集名称构造，DNS 服务器使用默认值。
    pub fn with_provider_names(
        verge_directory: impl Into<PathBuf>,
        managed_provider_name: &str,
        block_provider_name: &str,
    ) -> Self {
        Self {
            verge_directory: verge_directory.into(),
            managed_provider_name: managed_provider_name.to_string(),
            block_provider_name: block_provider_name.to_string(),
            default_proxy_server_nameservers: default_proxy_server_nameservers(),
        }
    }

    /// `profiles` 目录。
    pub fn profiles_directory(&self) -> PathBuf {
        self.verge_directory.join("profiles")
    }

    /// `profiles/Merge.yaml` 的路径。
    pub fn merge_yaml_path(&self) -> PathBuf {
        self.profiles_directory().join("Merge.yaml")
    }

    /// `profiles/Script.js` 的路径。
    pub fn script_js_path(&self) -> PathBuf {
        self.profiles_directory().join("Script.js")
    }

    /// `dns_config.yaml` 的路径。
    pub fn dns_config_path(&self) -> PathBuf {
        self.verge_directory.join("dns_config.yaml")
    }

    /// `clash-verge.yaml`（运行时配置）的路径。
    pub fn runtime_config_path(&self) -> PathBuf {
        self.verge_directory.join("clash-verge.yaml")
    }

    /// 修补 `dns_config.yaml`，保持幂等（对应 Swift `patchDNSConfigYAML`）。
    pub fn patch_dns_config_yaml(&self, original_yaml: &str) -> String {
        YamlConfigEditor::patch_flat_dns_yaml(original_yaml, &self.default_proxy_server_nameservers)
    }

    /// 修补 `profiles/Merge.yaml`：清理残留的围栏规则，写入 inline 双规则集，并保证
    /// `proxy-server-nameserver` 非空（对应 Swift `patchMergeYAML`）。
    pub fn patch_merge_yaml(&self, original_yaml: &str, rule_sets: &GeneratedRuleSets) -> String {
        let mut yaml = self.strip_route_guard_rules_from_merge_yaml(original_yaml);
        yaml = YamlConfigEditor::set_top_level_scalar(&yaml, "mode", "rule");
        yaml = YamlConfigEditor::set_top_level_scalar(&yaml, "ipv6", "false");
        yaml = YamlConfigEditor::set_top_level_scalar(&yaml, "find-process-mode", "always");
        yaml = YamlConfigEditor::patch_dns_section(&yaml, true, &self.default_proxy_server_nameservers);
        YamlConfigEditor::upsert_rule_providers(
            &yaml,
            &[
                YamlRuleProviderSpec::Inline {
                    name: self.managed_provider_name.clone(),
                    payload: rule_sets.managed_rules.clone(),
                },
                YamlRuleProviderSpec::Inline {
                    name: self.block_provider_name.clone(),
                    payload: rule_sets.block_rules.clone(),
                },
            ],
        )
    }

    /// 修补 `profiles/Script.js`：把用户已有的 `main` 包装为 `__rgUserMain`（重复执行不会
    /// 二次包装），然后写入 RouteFence 的注入块（对应 Swift `patchScriptJS`）。
    ///
    /// 专属出站名称为空白时返回 [`ConfigPatchError::MissingOutboundName`]。
    pub fn patch_script_js(
        &self,
        original_js: &str,
        rule_sets: &GeneratedRuleSets,
        outbound_name: &str,
        allow_lan: bool,
    ) -> Result<String, ConfigPatchError> {
        let outbound = outbound_name.trim();
        if outbound.is_empty() {
            return Err(ConfigPatchError::MissingOutboundName);
        }

        // 先移除已有的 RouteFence 注入块。
        let mut user_part = strip_existing_route_guard_block(original_js).trim().to_string();

        // 尚未包装过 __rgUserMain 时，把用户原有的 main 包装为 __rgUserMain。
        if !user_part.is_empty() && !contains_rg_user_main(&user_part) {
            user_part = wrap_user_main_function(&user_part);
        }

        let injected_block = self.render_script_js_block(rule_sets, outbound, allow_lan);
        if user_part.is_empty() {
            return Ok(injected_block + "\n");
        }
        Ok(format!("{user_part}\n\n{injected_block}\n"))
    }

    /// 修补 `clash-verge` 运行时配置，保持幂等（对应 Swift `patchRuntimeConfigYAML`）。
    ///
    /// - `current_tun_enabled`：为 `Some` 时把 `tun.enable` 写成该值；为 `None` 时保留原值。
    /// - 配置声明了 `proxies` / `proxy-groups` 却不含目标出站时，规则目标回退为 `REJECT`。
    ///
    /// 专属出站名称为空白时返回 [`ConfigPatchError::MissingOutboundName`]。
    pub fn patch_runtime_config_yaml(
        &self,
        original_yaml: &str,
        rule_sets: &GeneratedRuleSets,
        outbound_name: &str,
        allow_lan: bool,
        current_tun_enabled: Option<bool>,
    ) -> Result<String, ConfigPatchError> {
        let outbound = outbound_name.trim();
        if outbound.is_empty() {
            return Err(ConfigPatchError::MissingOutboundName);
        }

        let has_proxy_schema = yaml_declares_proxy_schema(original_yaml);
        let defined_outbounds = extract_defined_outbound_names(original_yaml);
        let is_built_in =
            crate::models::ClashProxyInfo::BUILT_IN_NON_PROXY_NAMES.contains(&outbound.to_uppercase().as_str());
        let effective_outbound = if !has_proxy_schema || is_built_in || defined_outbounds.contains(outbound) {
            outbound
        } else {
            "REJECT"
        };

        let mut yaml = original_yaml.to_string();
        yaml = YamlConfigEditor::set_top_level_scalar(&yaml, "mode", "rule");
        yaml = YamlConfigEditor::set_top_level_scalar(&yaml, "ipv6", "false");
        yaml = YamlConfigEditor::set_top_level_scalar(&yaml, "find-process-mode", "always");
        if let Some(enabled) = current_tun_enabled {
            yaml = YamlConfigEditor::patch_tun_enable(&yaml, enabled);
        }
        yaml = YamlConfigEditor::patch_dns_section(&yaml, true, &self.default_proxy_server_nameservers);
        yaml = YamlConfigEditor::upsert_rule_providers(
            &yaml,
            &[
                YamlRuleProviderSpec::Inline {
                    name: self.managed_provider_name.clone(),
                    payload: rule_sets.managed_rules.clone(),
                },
                YamlRuleProviderSpec::Inline {
                    name: self.block_provider_name.clone(),
                    payload: rule_sets.block_rules.clone(),
                },
            ],
        );
        Ok(YamlConfigEditor::patch_rules_section(
            &yaml,
            &self.block_provider_name,
            &self.managed_provider_name,
            effective_outbound,
            allow_lan,
        ))
    }

}

// ---------------------------------------------------------------------------
// Script.js helpers
// ---------------------------------------------------------------------------

impl ClashVergeConfigPatcher {
    /// 清理 `Merge.yaml` 中残留的围栏置顶规则（`prepend-rules` / `append-rules` /
    /// `rules`）。清理后如果某个节变空，则移除该节（对应 Swift
    /// `stripRouteGuardRulesFromMergeYAML`）。
    ///
    /// 残留的规则会在 Clash Verge Rev 合并其他订阅时引用不存在的出站，或与 Script.js
    /// 冲突，所以需要清理。
    fn strip_route_guard_rules_from_merge_yaml(&self, yaml: &str) -> String {
        let mut lines = YamlConfigEditor::split_lines(yaml);
        for key in ["prepend-rules", "append-rules", "rules"] {
            let Some(range) = YamlConfigEditor::find_top_level_section_range(key, &lines) else {
                continue;
            };
            let body = &lines[range.start + 1..range.end];
            let mut kept_body: Vec<String> = Vec::new();
            let mut removed_any = false;
            let mut remaining_rule_items = 0usize;
            for line in body {
                if YamlConfigEditor::is_sequence_item_line(line)
                    && self.is_route_guard_merge_rule_line(line)
                {
                    removed_any = true;
                    continue;
                }
                if YamlConfigEditor::is_sequence_item_line(line) {
                    remaining_rule_items += 1;
                }
                kept_body.push(line.clone());
            }
            if !removed_any {
                continue;
            }
            if remaining_rule_items == 0 {
                lines.drain(range);
            } else {
                let header = lines[range.start].clone();
                let mut replacement = vec![header];
                replacement.extend(kept_body);
                lines.splice(range, replacement);
            }
        }
        YamlConfigEditor::join_lines(&lines)
    }

    /// 判断 `Merge.yaml` 的一条序列条目是否为指向围栏双规则集的 `RULE-SET` 规则
    /// （对应 Swift `isRouteGuardMergeRuleLine`）。
    fn is_route_guard_merge_rule_line(&self, line: &str) -> bool {
        let trimmed = line.trim();
        let Some(after_dash) = trimmed.strip_prefix('-') else {
            return false;
        };
        let after_dash = after_dash.trim();
        let unquoted = YamlConfigEditor::unquote(after_dash);
        let parts: Vec<&str> = unquoted.split(',').map(str::trim).collect();
        if parts.len() < 3 {
            return false;
        }
        let type_upper = parts[0].to_uppercase();
        if type_upper != "RULE-SET" && type_upper != "RULESET" {
            return false;
        }
        parts[1] == self.managed_provider_name || parts[1] == self.block_provider_name
    }
}

/// 移除 Script.js 中已有的 RouteFence 注入块；没有注入块时原样返回（对应 Swift
/// `stripExistingRouteGuardBlock`）。
fn strip_existing_route_guard_block(content: &str) -> String {
    let Some(begin) = content.find(SCRIPT_BEGIN_MARKER) else {
        return content.to_string();
    };
    let Some(end) = content[begin + SCRIPT_BEGIN_MARKER.len()..].find(SCRIPT_END_MARKER) else {
        return content.to_string();
    };
    let end = begin + SCRIPT_BEGIN_MARKER.len() + end + SCRIPT_END_MARKER.len();
    let mut out = String::with_capacity(content.len());
    out.push_str(&content[..begin]);
    out.push_str(&content[end..]);
    out
}

/// 文本中是否出现 `__rgUserMain` 这个标识符（对应 Swift `containsRGUserMain`）。
fn contains_rg_user_main(content: &str) -> bool {
    is_word_present(content, "__rgUserMain")
}

/// 把用户脚本里的 `main` 改名为 `__rgUserMain`。优先匹配 `function main(`，其次匹配
/// `const` / `let` / `var main =`；都不匹配时原样返回（对应 Swift `wrapUserMainFunction`）。
///
/// 只替换第一处匹配，与 Swift 版的 `range(of:options:)` 一致。
fn wrap_user_main_function(content: &str) -> String {
    // `function main(`
    let mut from = 0;
    while let Some(at) = find_keyword(content, "function", &mut from) {
        let Some((name_start, after_name)) = ident_after_ws(content, at + "function".len()) else {
            continue;
        };
        let rest = content[after_name..].trim_start();
        if &content[name_start..after_name] == "main" && rest.starts_with('(') {
            let mut out = String::with_capacity(content.len() + 6);
            out.push_str(&content[..name_start]);
            out.push_str("__rgUserMain");
            out.push_str(&content[after_name..]);
            return out;
        }
    }

    // `const main =` / `let main =` / `var main =`
    for keyword in ["const", "let", "var"] {
        let mut from = 0;
        while let Some(at) = find_keyword(content, keyword, &mut from) {
            let Some((name_start, after_name)) = ident_after_ws(content, at + keyword.len()) else {
                continue;
            };
            let rest = content[after_name..].trim_start();
            if &content[name_start..after_name] == "main" && rest.starts_with('=') {
                let mut out = String::with_capacity(content.len());
                out.push_str(&content[..at]);
                out.push_str("const __rgUserMain =");
                out.push_str(rest.strip_prefix('=').unwrap_or(rest));
                return out;
            }
        }
    }
    content.to_string()
}

/// 从 `from` 开始查找 `keyword`，要求它作为完整的词出现（前后都不是标识符字符）。
/// 找到时返回其起始下标，并把 `from` 移到该词之后以便继续查找。
fn find_keyword(content: &str, keyword: &str, from: &mut usize) -> Option<usize> {
    while let Some(relative) = content[*from..].find(keyword) {
        let at = *from + relative;
        *from = at + keyword.len();
        let before_ok = is_word_boundary_before(&content[..at]);
        let after_ok = content[*from..]
            .chars()
            .next()
            .is_none_or(|c| !is_ident_char(c));
        if before_ok && after_ok {
            return Some(at);
        }
    }
    None
}

/// 返回 `from` 处（跳过空白后）的标识符的起止下标；`from` 处没有标识符时返回 `None`。
fn ident_after_ws(content: &str, from: usize) -> Option<(usize, usize)> {
    let rest = content.get(from..)?;
    let ws = rest.len() - rest.trim_start().len();
    let start = from + ws;
    let mut end = start;
    for (offset, ch) in content[start..].char_indices() {
        if !is_ident_char(ch) {
            break;
        }
        end = start + offset + ch.len_utf8();
    }
    (end > start).then_some((start, end))
}

fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || !c.is_ascii()
}

/// `text` 的末尾不是标识符字符，即 `text` 之后可以开始一个新的标识符。
fn is_word_boundary_before(text: &str) -> bool {
    !text.ends_with(is_ident_char)
}

/// `needle` 是否作为完整的标识符出现在 `content` 中（前后都不是标识符字符）。
fn is_word_present(content: &str, needle: &str) -> bool {
    let mut from = 0;
    while let Some(relative) = content[from..].find(needle) {
        let at = from + relative;
        let end = at + needle.len();
        let before_ok = is_word_boundary_before(&content[..at]);
        let after_ok = content[end..]
            .chars()
            .next()
            .is_none_or(|c| !is_ident_char(c));
        if before_ok && after_ok {
            return true;
        }
        from = end;
    }
    false
}

// ---------------------------------------------------------------------------
// Script.js block rendering
// ---------------------------------------------------------------------------

impl ClashVergeConfigPatcher {
    /// 生成写入 Script.js 的 RouteFence 注入块（对应 Swift `renderScriptJSBlock`）。
    ///
    /// 注入的 `main` 先调用用户自己的 `__rgUserMain`（如果存在），再写入围栏配置。
    /// 目标出站不在当前 profile 的 `proxies` / `proxy-groups` 中时，规则目标回退为
    /// `REJECT`。
    pub fn render_script_js_block(
        &self,
        rule_sets: &GeneratedRuleSets,
        outbound_name: &str,
        allow_lan: bool,
    ) -> String {
        let managed_name = json_literal(&self.managed_provider_name);
        let block_name = json_literal(&self.block_provider_name);
        let outbound = json_literal(outbound_name);
        let managed_payload = json_literal(&rule_sets.managed_rules);
        let block_payload = json_literal(&rule_sets.block_rules);
        let nameservers = json_literal(&self.default_proxy_server_nameservers);
        let allow_lan_literal = if allow_lan { "true" } else { "false" };

        format!(
            r#"{SCRIPT_BEGIN_MARKER}
function main(config, profileName) {{
  if (typeof __rgUserMain === "function") {{
    const nextConfig = __rgUserMain(config, profileName);
    if (nextConfig && typeof nextConfig === "object") {{
      config = nextConfig;
    }}
  }}
  if (!config || typeof config !== "object") {{
    config = {{}};
  }}

  const rgManagedProvider = {managed_name};
  const rgBlockProvider = {block_name};
  const rgOutbound = {outbound};
  const rgAllowLAN = {allow_lan_literal};
  const rgDefaultProxyNS = {nameservers};

  config.mode = "rule";
  config.ipv6 = false;
  config["find-process-mode"] = "always";

  config.dns = (config.dns && typeof config.dns === "object") ? config.dns : {{}};
  config.dns["respect-rules"] = true;
  config.dns.ipv6 = false;
  if (!Array.isArray(config.dns["proxy-server-nameserver"]) || config.dns["proxy-server-nameserver"].length === 0) {{
    config.dns["proxy-server-nameserver"] = rgDefaultProxyNS.slice();
  }}

  config["rule-providers"] = (config["rule-providers"] && typeof config["rule-providers"] === "object")
    ? config["rule-providers"]
    : {{}};
  config["rule-providers"][rgManagedProvider] = {{
    type: "inline",
    behavior: "classical",
    payload: {managed_payload}
  }};
  config["rule-providers"][rgBlockProvider] = {{
    type: "inline",
    behavior: "classical",
    payload: {block_payload}
  }};

  const isPrivateCIDR = (cidr) => {{
    const prefixes = ["10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.2", "172.30.", "172.31.", "192.168.", "169.254.", "FC", "FD", "FE80:"];
    return prefixes.some((p) => cidr.startsWith(p));
  }};

  const isAllowedPreceding = (ruleStr) => {{
    const parts = String(ruleStr).split(",").map((s) => s.trim());
    if (parts.length < 3) return false;
    const typeUpper = parts[0].toUpperCase();
    const payloadUpper = parts[1].toUpperCase();
    const proxyUpper = parts[2].toUpperCase();
    if (proxyUpper !== "DIRECT") return false;
    if (typeUpper === "IP-CIDR" || typeUpper === "IPCIDR" || typeUpper === "IP-CIDR6" || typeUpper === "IPCIDR6") {{
      if (payloadUpper.endsWith("/32") || payloadUpper.endsWith("/128")) return true;
      if (payloadUpper.startsWith("127.") || payloadUpper === "::1/128") return true;
      if (rgAllowLAN && isPrivateCIDR(payloadUpper)) return true;
    }}
    if (rgAllowLAN) {{
      if (typeUpper === "GEOIP" && (payloadUpper === "LAN" || payloadUpper === "PRIVATE")) return true;
      if (typeUpper === "GEOSITE" && (payloadUpper === "LAN" || payloadUpper === "PRIVATE")) return true;
      if ((typeUpper === "RULE-SET" || typeUpper === "RULESET") && (payloadUpper.includes("LAN") || payloadUpper.includes("PRIVATE"))) return true;
    }}
    return false;
  }};

  const isRGRule = (ruleStr) => {{
    const parts = String(ruleStr).split(",").map((s) => s.trim());
    if (parts.length < 3) return false;
    const typeUpper = parts[0].toUpperCase();
    return (typeUpper === "RULE-SET" || typeUpper === "RULESET") &&
      (parts[1] === rgBlockProvider || parts[1] === rgManagedProvider);
  }};

  const existingRules = Array.isArray(config.rules)
    ? config.rules.filter((r) => typeof r === "string" && r.trim().length > 0 && !isRGRule(r))
    : [];
  const leading = [];
  const rest = [];
  let inPrefix = true;
  for (const rule of existingRules) {{
    if (inPrefix && isAllowedPreceding(rule)) {{
      leading.push(rule);
    }} else {{
      inPrefix = false;
      rest.push(rule);
    }}
  }}

  const hasProxiesField = Object.prototype.hasOwnProperty.call(config, "proxies");
  const hasProxyGroupsField = Object.prototype.hasOwnProperty.call(config, "proxy-groups");
  const hasProxyProvidersField = Object.prototype.hasOwnProperty.call(config, "proxy-providers");
  const hasRuntimeProfileFields =
    Object.prototype.hasOwnProperty.call(config, "mixed-port") ||
    Object.prototype.hasOwnProperty.call(config, "port") ||
    Object.prototype.hasOwnProperty.call(config, "external-controller") ||
    Object.prototype.hasOwnProperty.call(config, "external-controller-unix") ||
    Object.prototype.hasOwnProperty.call(config, "tun");

  const proxyList = Array.isArray(config.proxies) ? config.proxies : [];
  const groupList = Array.isArray(config["proxy-groups"]) ? config["proxy-groups"] : [];
  const hasProxySchema =
    hasProxiesField || hasProxyGroupsField || hasProxyProvidersField || hasRuntimeProfileFields;

  const hasNamedOutbound = (name) => {{
    if (typeof name !== "string" || name.length === 0) {{
      return false;
    }}
    const upper = name.toUpperCase();
    if (["DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"].includes(upper)) {{
      return true;
    }}
    if (proxyList.some((p) => p && typeof p === "object" && p.name === name)) {{
      return true;
    }}
    if (groupList.some((g) => g && typeof g === "object" && g.name === name)) {{
      return true;
    }}
    return false;
  }};

  // 配置声明了 proxies / proxy-groups / proxy-providers，或本身是完整的运行配置，而目标
  // 节点不在其中时，回退为 REJECT：既遵守防泄漏的要求，也避免校验配置时报
  // proxy not found。
  const effectiveOutbound = (!hasProxySchema || hasNamedOutbound(rgOutbound)) ? rgOutbound : "REJECT";

  config.rules = [
    ...leading,
    `RULE-SET,${{rgBlockProvider}},REJECT`,
    `RULE-SET,${{rgManagedProvider}},${{effectiveOutbound}}`,
    ...rest
  ];

  return config;
}}
{SCRIPT_END_MARKER}"#
        )
    }
}

/// 把值序列化为 JSON 字面量（对应 Swift `jsonLiteral`）；序列化失败时返回 `null`。
fn json_literal<T: serde::Serialize + ?Sized>(value: &T) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| String::from("null"))
}

// ---------------------------------------------------------------------------
// Disk patch, reload and post-reload validation
// ---------------------------------------------------------------------------

impl ClashVergeConfigPatcher {
    /// 把补丁落盘到全部四个 Verge 配置文件，并返回写入的运行时配置 YAML（对应 Swift
    /// `patchFilesOnDiskReturningRuntimeYAML`）。
    ///
    /// 首次修补前为每个已存在的文件保留单一 `.routeguard.bak` 备份。
    fn patch_files_on_disk_returning_runtime_yaml(
        &self,
        rule_sets: &GeneratedRuleSets,
        outbound_name: &str,
        allow_lan: bool,
        current_tun_enabled: Option<bool>,
    ) -> Result<String, ConfigPatchError> {
        std::fs::create_dir_all(&self.verge_directory)
            .map_err(|error| ConfigPatchError::InvalidConfiguration(error.to_string()))?;
        std::fs::create_dir_all(self.profiles_directory())
            .map_err(|error| ConfigPatchError::InvalidConfiguration(error.to_string()))?;

        // 1. profiles/Merge.yaml
        let merge_path = self.merge_yaml_path();
        create_initial_backup_if_needed(&merge_path)
            .map_err(|error| ConfigPatchError::InvalidConfiguration(error.to_string()))?;
        let original_merge = read_text_or_empty(&merge_path);
        let patched_merge = self.patch_merge_yaml(&original_merge, rule_sets);
        write_atomic(&patched_merge, &merge_path, false)
            .map_err(|error| ConfigPatchError::InvalidConfiguration(error.to_string()))?;

        // 2. profiles/Script.js
        let script_path = self.script_js_path();
        create_initial_backup_if_needed(&script_path)
            .map_err(|error| ConfigPatchError::InvalidConfiguration(error.to_string()))?;
        let original_script = read_text_or_empty(&script_path);
        let patched_script = self.patch_script_js(&original_script, rule_sets, outbound_name, allow_lan)?;
        write_atomic(&patched_script, &script_path, false)
            .map_err(|error| ConfigPatchError::InvalidConfiguration(error.to_string()))?;

        // 3. dns_config.yaml
        let dns_path = self.dns_config_path();
        create_initial_backup_if_needed(&dns_path)
            .map_err(|error| ConfigPatchError::InvalidConfiguration(error.to_string()))?;
        let original_dns = read_text_or_empty(&dns_path);
        let patched_dns = self.patch_dns_config_yaml(&original_dns);
        write_atomic(&patched_dns, &dns_path, false)
            .map_err(|error| ConfigPatchError::InvalidConfiguration(error.to_string()))?;

        // 4. clash-verge.yaml
        let runtime_path = self.runtime_config_path();
        create_initial_backup_if_needed(&runtime_path)
            .map_err(|error| ConfigPatchError::InvalidConfiguration(error.to_string()))?;
        let original_runtime = read_text_or_empty(&runtime_path);
        let patched_runtime = self.patch_runtime_config_yaml(
            &original_runtime,
            rule_sets,
            outbound_name,
            allow_lan,
            current_tun_enabled,
        )?;
        write_atomic(&patched_runtime, &runtime_path, false)
            .map_err(|error| ConfigPatchError::InvalidConfiguration(error.to_string()))?;
        Ok(patched_runtime)
    }

    /// 修补全部四个持久化与运行时文件，通过 `PUT /configs?force=false` 热重载，并在重载后
    /// 校验置顶规则的顺序与规则集条数（对应 Swift `applyAndReload`）。
    pub fn apply_and_reload(
        &self,
        rule_sets: &GeneratedRuleSets,
        outbound_name: &str,
        allow_lan: bool,
        current_tun_enabled: Option<bool>,
        client: &ClashAPIClient,
    ) -> Result<ClashVergePatchResult, ClashError> {
        let outbound = outbound_name.trim();
        if outbound.is_empty() {
            return Err(ConfigPatchError::MissingOutboundName.into());
        }

        // 查询内核当前的 TUN 状态，保证重载不会意外开关 TUN；查询失败时保留磁盘上的
        // `tun.enable`。
        let resolved_tun_enabled = match current_tun_enabled {
            Some(explicit) => Some(explicit),
            None => client
                .get_config()
                .ok()
                .and_then(|config| config.tun).and_then(|tun| tun.enable),
        };

        let patched_runtime_yaml = self.patch_files_on_disk_returning_runtime_yaml(
            rule_sets,
            outbound,
            allow_lan,
            resolved_tun_enabled,
        )?;

        let aligned_tun_enabled = resolved_tun_enabled
            .or_else(|| read_tun_enable_from_yaml(&patched_runtime_yaml))
            .unwrap_or(false);

        // Clash Verge Rev 必须用 force=false 重载。优先下发配置正文，绕过 Service 模式对
        // 内核可读路径的限制。
        if let Err(error) = client.reload_config_with_payload(&patched_runtime_yaml, false) {
            if is_payload_unsupported_error(&error) {
                client.reload_config_with_path(&self.runtime_config_path().to_string_lossy(), false)?;
            } else {
                return Err(error.into());
            }
        }

        // 重载后校验置顶规则的顺序与规则集 provider 的条数。
        let rules_response = client.get_rules()?;
        let mut validation = validate_rule_order(
            &rules_response.rules,
            &self.block_provider_name,
            &self.managed_provider_name,
            outbound,
            allow_lan,
        );

        if let Ok(providers_response) = client.get_rule_providers() {
            if let Some(managed) = providers_response.providers.get(&self.managed_provider_name) {
                let actual_count = managed.rule_count.unwrap_or(rule_sets.managed_rules.len() as i64);
                if actual_count < rule_sets.managed_rules.len() as i64 {
                    validation.is_valid = false;
                    validation.issues.push(format!(
                        "围栏规则集 {} 重载后规则数不足（当前 {actual_count}，预期至少 {}）",
                        self.managed_provider_name,
                        rule_sets.managed_rules.len()
                    ));
                }
            } else {
                validation.is_valid = false;
                validation.issues.push(format!("缺少围栏规则集 provider：{}", self.managed_provider_name));
            }

            if let Some(block) = providers_response.providers.get(&self.block_provider_name) {
                let actual_block_count = block.rule_count.unwrap_or(rule_sets.block_rules.len() as i64);
                if actual_block_count < rule_sets.block_rules.len() as i64 {
                    validation.is_valid = false;
                    validation.issues.push(format!(
                        "阻断规则集 {} 重载后规则数不足（当前 {actual_block_count}，预期至少 {}）",
                        self.block_provider_name,
                        rule_sets.block_rules.len()
                    ));
                }
            } else {
                validation.is_valid = false;
                validation.issues.push(format!("缺少阻断规则集 provider：{}", self.block_provider_name));
            }
        }

        Ok(ClashVergePatchResult {
            merge_yaml_path: self.merge_yaml_path(),
            script_js_path: self.script_js_path(),
            dns_config_path: self.dns_config_path(),
            runtime_config_path: self.runtime_config_path(),
            aligned_tun_enabled,
            rule_validation: validation,
        })
    }
}

/// 内核不支持 `payload` 重载时返回的 HTTP 400（状态码为 400，消息同时包含 payload 与
/// unsupported 或 not support），对应 Swift `isPayloadUnsupportedError`。
fn is_payload_unsupported_error(error: &ClashAPIError) -> bool {
    let ClashAPIError::HttpError { status_code, body } = error else {
        return false;
    };
    if *status_code != 400 {
        return false;
    }
    let normalized = body.to_lowercase();
    normalized.contains("payload")
        && (normalized.contains("unsupported") || normalized.contains("not support"))
}

/// 从 YAML 文本读取 `tun.enable`，读不到或值不是布尔量时返回 `None`（对应 Swift
/// `readTUNEnableFromYAML`）。
fn read_tun_enable_from_yaml(yaml: &str) -> Option<bool> {
    let lines = YamlConfigEditor::split_lines(yaml);
    let range = YamlConfigEditor::find_top_level_section_range("tun", &lines)?;
    let body = &lines[range.start + 1..range.end];
    let child_indent = body
        .iter()
        .find(|line| !YamlConfigEditor::is_blank_or_comment(line))
        .map(|line| YamlConfigEditor::leading_spaces(line))
        .unwrap_or(2);
    for line in body {
        if YamlConfigEditor::mapping_key(line, child_indent).as_deref() != Some("enable") {
            continue;
        }
        let Some((_, raw_value)) = line.split_once(':') else {
            continue;
        };
        let normalized = parse_yaml_scalar_value(raw_value).to_lowercase();
        if normalized == "true" {
            return Some(true);
        }
        if normalized == "false" {
            return Some(false);
        }
    }
    None
}

/// YAML 顶层是否声明了 `proxies`、`proxy-groups` 或 `proxy-providers`（对应 Swift
/// `yamlDeclaresProxySchema`）。
fn yaml_declares_proxy_schema(yaml: &str) -> bool {
    let lines = YamlConfigEditor::split_lines(yaml);
    ["proxies", "proxy-groups", "proxy-providers"]
        .iter()
        .any(|key| YamlConfigEditor::find_top_level_section_range(key, &lines).is_some())
}

