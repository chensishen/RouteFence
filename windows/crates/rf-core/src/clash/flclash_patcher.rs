//! FlClash 配置与规则集修补器，以及供两个修补器共用的零依赖 YAML 行编辑器。
//!
//! 移植自 `Sources/RouteGuardCore/Rules/FlClashConfigPatcher.swift`。
//!
//! # 用途
//! 把围栏规则写入 FlClash 的 `config.yaml`：置顶
//! `RULE-SET,managed-apps-block,REJECT` 与 `RULE-SET,managed-apps,<专属出站>` 双规则集，
//! 关闭 IPv6，启用 `dns.respect-rules`，并把 `find-process-mode` 设为 `always`。
//! 规则文件写入 FlClash 数据目录，同时同步到 FlClash 为每个 profile 生成的哈希缓存路径，
//! 然后通过控制接口热重载并校验内核里实际生效的规则。
//!
//! # 公开接口
//! - [`FlClashConfigPatcher`]：`patch_config_yaml` 只做纯文本变换；`sync_rule_files` 落盘规则
//!   文件；`sync_and_verify_rule_providers`、`apply_and_reload` 落盘后通过 [`ClashAPIClient`]
//!   热重载并校验。
//! - [`FlClashPatchResult`]：一次 `apply_and_reload` 的结果。
//! - [`ConfigPatchError`]：配置修补错误。
//! - [`create_initial_backup_if_needed`]：首次修补前保留 `.routeguard.bak`。
//! - [`md5_hex`]：FlClash 规则集缓存文件名的哈希算法。
//!
//! # 设计取舍
//!
//! ## YAML 处理：不引入 YAML 库，按行做幂等编辑
//! Swift 版没有用 YAML 解析器，而是用行编辑器 [`YamlConfigEditor`] 直接改写文本。Rust 版
//! 照原样移植，原因如下：
//!
//! - **保留用户配置**：注释、键顺序、缩进风格、引号写法与其余内容逐字节保留。常见的
//!   "保留注释" 的 YAML 库（例如 `yaml-rust2` 的 `YamlLoader`、`serde_yaml`）都会丢失
//!   注释；能保留格式的库要么仍在发展中，要么会把整个文件重新排版。
//! - **纯 Rust，无 C 依赖**：行编辑器没有任何依赖，不涉及 libyaml 绑定，
//!   可以直接交叉编译到 `x86_64-pc-windows-gnu`。
//! - **只改必要的顶层键**：编辑器只改写 `mode`、`ipv6`、`find-process-mode` 三个标量，
//!   以及 `dns`、`rule-providers`、`rules`、`tun` 四个节。它改写这几个节里的相关行，
//!   其余内容原样保留。
//!
//! 代价是编辑器按缩进与 `-` 前缀识别结构，不解析 YAML 语法。对于它处理的这几个节，
//! FlClash 和 Clash Verge Rev 生成的配置都是常规的块格式；遇到流式写法
//! （例如 `dns: {enable: true}`）或锚点、多文档等少见的布局时，编辑器会把它们当作
//! 普通行处理，结果需要由 [`crate::clash::rule_validator`] 在热重载后校验。这套校验是
//! 流程的一部分：磁盘上的文本是否生效，以 mihomo 运行时返回的规则为准。
//!
//! ## Windows 路径
//! FlClash 的数据目录默认在 `%APPDATA%\com.follow\clash`，见
//! [`crate::clash::config_discovery`]。配置里 `rule-providers.<name>.path` 写的是规则
//! 文件的绝对路径；`managed_path` / `block_path` 参数可以覆盖。
//!
//! ## 与 Swift 版的差异
//! - Swift 版另有两个把规则文件原子写入磁盘的函数：`RuleGenerator.writeAtomic` 与
//!   `writeRuleSets`。
//!   Rust 版用 [`write_atomic`] 实现同一用途：先写临时文件再重命名，并支持
//!   `only_if_changed`。临时文件与目标文件在同一目录，保证重命名不跨卷。
//! - Swift 版的 `URL.standardizedFileURL` 去重改为按路径字符串去重，比较前统一分隔符并
//!   去掉尾部分隔符。
//!
//! # 安全校验（与 Swift 版一致）
//! - 首次修补前保留单一 `.routeguard.bak` 备份；备份已存在时绝不覆盖。
//! - 专属出站名称为空时拒绝修补。
//! - 保留用户已有的其他 `rule-providers` 和 `rules` 条目；只替换围栏自己的双规则集条目。
//! - 置顶规则之前只保留白名单内的直连规则（WireGuard 服务端 `/32` 防自环、回环地址，
//!   以及 `allow_lan` 开启时的 LAN / 私网规则），其余用户规则排在双规则集之后。
//! - `only_if_changed` 为真时，内容没有变化就不写文件，避免无谓的磁盘写入。

use std::io::Write;
use std::path::{Path, PathBuf};

use crate::clash::api_client::ClashAPIClient;
use crate::clash::rule_validator::{
    DEFAULT_BLOCK_PROVIDER_NAME, DEFAULT_MANAGED_PROVIDER_NAME, is_allowed_preceding_rule,
    validate_rule_order,
};
use crate::models::{ClashAPIError, ClashRule, RuleOrderValidation};
use crate::rules::rule_generator::{GeneratedRuleSets, RuleGenerator};

/// 配置修补错误（对应 Swift `ConfigPatchError`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigPatchError {
    /// 未配置专属出站名称。
    MissingOutboundName,
    /// 找不到配置文件。
    FileNotFound(String),
    /// 配置无效。
    InvalidConfiguration(String),
}

impl std::fmt::Display for ConfigPatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingOutboundName => {
                f.write_str("未配置专属代理出站名称，无法写入置顶规则")
            }
            Self::FileNotFound(path) => write!(f, "找不到配置文件：{path}"),
            Self::InvalidConfiguration(detail) => write!(f, "配置无效：{detail}"),
        }
    }
}

impl std::error::Error for ConfigPatchError {}

/// 一次 FlClash 配置文件与规则集写入的 I/O 错误（含出错的文件路径）。
fn io_error(error: &std::io::Error, path: &Path) -> std::io::Error {
    std::io::Error::new(
        error.kind(),
        format!("{}: {}", path.display(), error),
    )
}

/// FlClash 修补与重载的结果（对应 Swift `FlClashPatchResult`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlClashPatchResult {
    /// 围栏规则文件（`routeguard-managed-apps.yaml`）。
    pub managed_rule_file_path: PathBuf,
    /// 阻断规则文件（`routeguard-managed-apps-block.yaml`）。
    pub block_rule_file_path: PathBuf,
    /// 同步写入的哈希缓存路径（主路径之外）。
    pub synced_hashed_paths: Vec<PathBuf>,
    /// 本次改写的配置文件。
    pub patched_config_paths: Vec<PathBuf>,
    /// 热重载后的规则顺序校验结果；`get_rules` 失败时为 `None`。
    pub rule_validation: Option<RuleOrderValidation>,
}

/// FlClash 配置与规则集修补器（对应 Swift `FlClashConfigPatcher`）。
#[derive(Debug, Clone)]
pub struct FlClashConfigPatcher {
    /// FlClash 数据目录，默认是 `%APPDATA%\com.follow\clash`。
    pub fl_clash_directory: PathBuf,
    pub managed_provider_name: String,
    pub block_provider_name: String,
}

impl Default for FlClashConfigPatcher {
    fn default() -> Self {
        Self::new(crate::clash::config_discovery::default_fl_clash_directory())
    }
}

impl FlClashConfigPatcher {
    /// 用指定数据目录构造，规则集名称使用默认值。
    pub fn new(fl_clash_directory: impl Into<PathBuf>) -> Self {
        Self::with_provider_names(
            fl_clash_directory,
            DEFAULT_MANAGED_PROVIDER_NAME,
            DEFAULT_BLOCK_PROVIDER_NAME,
        )
    }

    /// 用指定数据目录与规则集名称构造。
    pub fn with_provider_names(
        fl_clash_directory: impl Into<PathBuf>,
        managed_provider_name: &str,
        block_provider_name: &str,
    ) -> Self {
        Self {
            fl_clash_directory: fl_clash_directory.into(),
            managed_provider_name: managed_provider_name.to_string(),
            block_provider_name: block_provider_name.to_string(),
        }
    }

    /// `config.yaml` 的路径。
    pub fn config_file_path(&self) -> PathBuf {
        self.fl_clash_directory.join("config.yaml")
    }

    /// 围栏规则文件路径。
    pub fn managed_rule_file_path(&self) -> PathBuf {
        self.fl_clash_directory
            .join(format!("routeguard-{0}.yaml", self.managed_provider_name))
    }

    /// 阻断规则文件路径。
    pub fn block_rule_file_path(&self) -> PathBuf {
        self.fl_clash_directory
            .join(format!("routeguard-{0}.yaml", self.block_provider_name))
    }

    /// 幂等修补 FlClash 的 YAML 文本，不访问网络与磁盘（对应 Swift `patchConfigYAML`）。
    ///
    /// - `managed_path` / `block_path`：写入 `rule-providers` 的规则文件路径；为 `None` 时
    ///   使用 [`FlClashConfigPatcher::managed_rule_file_path`] 与
    ///   [`FlClashConfigPatcher::block_rule_file_path`]。
    ///
    /// 专属出站名称为空白时返回 [`ConfigPatchError::MissingOutboundName`]。
    pub fn patch_config_yaml(
        &self,
        original_yaml: &str,
        outbound_name: &str,
        allow_lan: bool,
        managed_path: Option<&str>,
        block_path: Option<&str>,
    ) -> Result<String, ConfigPatchError> {
        let outbound = outbound_name.trim();
        if outbound.is_empty() {
            return Err(ConfigPatchError::MissingOutboundName);
        }

        let managed_path = managed_path
            .map(str::to_string)
            .unwrap_or_else(|| self.managed_rule_file_path().to_string_lossy().into_owned());
        let block_path = block_path
            .map(str::to_string)
            .unwrap_or_else(|| self.block_rule_file_path().to_string_lossy().into_owned());

        let mut yaml = original_yaml.to_string();
        yaml = YamlConfigEditor::set_top_level_scalar(&yaml, "mode", "rule");
        yaml = YamlConfigEditor::set_top_level_scalar(&yaml, "ipv6", "false");
        yaml = YamlConfigEditor::set_top_level_scalar(&yaml, "find-process-mode", "always");
        yaml = YamlConfigEditor::patch_dns_section(&yaml, false, &default_proxy_server_nameservers());
        yaml = YamlConfigEditor::upsert_rule_providers(
            &yaml,
            &[
                YamlRuleProviderSpec::File {
                    name: self.managed_provider_name.clone(),
                    path: managed_path,
                },
                YamlRuleProviderSpec::File {
                    name: self.block_provider_name.clone(),
                    path: block_path,
                },
            ],
        );
        yaml = YamlConfigEditor::patch_rules_section(
            &yaml,
            &self.block_provider_name,
            &self.managed_provider_name,
            outbound,
            allow_lan,
        );
        Ok(yaml)
    }
}

// ---------------------------------------------------------------------------
// Shared constants and backup helper
// ---------------------------------------------------------------------------

/// 修补 `proxy-server-nameserver` 时使用的默认 DNS 服务器（对应 Swift
/// `YAMLConfigEditor.defaultProxyServerNameservers`）。
pub const DEFAULT_PROXY_SERVER_NAMESERVERS: [&str; 2] = ["223.5.5.5", "1.1.1.1"];

/// [`DEFAULT_PROXY_SERVER_NAMESERVERS`] 的 `String` 形式，供 [`YamlConfigEditor`] 使用。
pub fn default_proxy_server_nameservers() -> Vec<String> {
    DEFAULT_PROXY_SERVER_NAMESERVERS
        .iter()
        .map(|server| server.to_string())
        .collect()
}

/// 备份文件的后缀（对应 Swift 的 `.routeguard.bak`）。
pub const BACKUP_SUFFIX: &str = ".routeguard.bak";

/// 首次修补前创建单一 `.routeguard.bak` 初始备份；备份已存在时绝不覆盖（对应 Swift
/// `FlClashConfigPatcher.createInitialBackupIfNeeded`）。
///
/// 源文件不存在时什么也不做。
pub fn create_initial_backup_if_needed(file_path: &Path) -> std::io::Result<()> {
    if !file_path.exists() {
        return Ok(());
    }
    let backup_path = backup_path_for(file_path);
    if backup_path.exists() {
        return Ok(());
    }
    std::fs::copy(file_path, &backup_path)
        .map(|_| ())
        .map_err(|error| io_error(&error, &backup_path))
}

/// `path` 对应的备份路径：在完整路径后追加 [`BACKUP_SUFFIX`]。
pub fn backup_path_for(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(BACKUP_SUFFIX);
    path.with_file_name(name)
}

/// 原子写文件：先把内容写入同目录下的临时文件并落盘，再重命名覆盖目标文件（对应 Swift
/// `RuleGenerator.writeAtomic`）。
///
/// `only_if_changed` 为真且目标文件内容已经相同，则不写文件并返回 `false`。
pub fn write_atomic(content: &str, path: &Path, only_if_changed: bool) -> std::io::Result<bool> {
    if only_if_changed && std::fs::read_to_string(path).is_ok_and(|existing| existing == content) {
        return Ok(false);
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| io_error(&error, parent))?;
    }
    let file_name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let temporary_path = path.with_file_name(format!(".{file_name}.routeguard.tmp"));
    let mut file = std::fs::File::create(&temporary_path)
        .map_err(|error| io_error(&error, &temporary_path))?;
    file.write_all(content.as_bytes())
        .map_err(|error| io_error(&error, &temporary_path))?;
    file.sync_all()
        .map_err(|error| io_error(&error, &temporary_path))?;
    drop(file);
    std::fs::rename(&temporary_path, path).map_err(|error| {
        let _ = std::fs::remove_file(&temporary_path);
        io_error(&error, path)
    })?;
    Ok(true)
}

/// 读取 UTF-8 文本文件；文件不存在或不是合法 UTF-8 时返回空字符串（对应 Swift 的
/// `try? String(contentsOf:encoding:) ?? ""`）。
pub(crate) fn read_text_or_empty(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// 计算 MD5 十六进制摘要（对应 Swift `FlClashConfigPatcher.md5Hex`）。
///
/// MD5 在这里只用于复现 FlClash 生成规则集缓存文件名的方式，不用于安全用途。
pub fn md5_hex(input: &str) -> String {
    use md5::{Digest, Md5};
    let digest = Md5::digest(input.as_bytes());
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

// ---------------------------------------------------------------------------
// Zero-dependency idempotent YAML line editor
// ---------------------------------------------------------------------------

/// 写入 `rule-providers` 的规则集定义（对应 Swift `YAMLRuleProviderSpec`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum YamlRuleProviderSpec {
    /// `type: file`：从磁盘文件读取规则。
    File { name: String, path: String },
    /// `type: inline`：规则直接写在配置里。
    Inline { name: String, payload: Vec<String> },
}

impl YamlRuleProviderSpec {
    /// 规则集名称。
    pub fn name(&self) -> &str {
        match self {
            Self::File { name, .. } | Self::Inline { name, .. } => name,
        }
    }

    fn render_lines(&self, indent: &str) -> Vec<String> {
        let field_indent = format!("{indent}  ");
        let item_indent = format!("{field_indent}  ");
        match self {
            Self::File { name, path } => vec![
                format!("{indent}{name}:"),
                format!("{field_indent}type: file"),
                format!("{field_indent}behavior: classical"),
                format!("{field_indent}path: {}", RuleGenerator::yaml_single_quoted(path)),
            ],
            Self::Inline { name, payload } => {
                let mut lines = vec![
                    format!("{indent}{name}:"),
                    format!("{field_indent}type: inline"),
                    format!("{field_indent}behavior: classical"),
                ];
                if payload.is_empty() {
                    lines.push(format!("{field_indent}payload: []"));
                } else {
                    lines.push(format!("{field_indent}payload:"));
                    for item in payload {
                        lines.push(format!("{item_indent}- {}", RuleGenerator::yaml_single_quoted(item)));
                    }
                }
                lines
            }
        }
    }
}

/// 零依赖的幂等 YAML 行编辑器（对应 Swift `YAMLConfigEditor`）。
///
/// 按行识别顶层键及其缩进，只改写需要变更的行。详见模块文档中「YAML 处理」一节。
pub struct YamlConfigEditor;

impl YamlConfigEditor {
    /// 拆分为行：`\r\n` 与 `\r` 统一为 `\n`，末尾的换行不计入结果（对应 `splitLines`）。
    pub(crate) fn split_lines(text: &str) -> Vec<String> {
        if text.is_empty() {
            return Vec::new();
        }
        let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
        let mut lines: Vec<String> = normalized.split('\n').map(str::to_string).collect();
        if lines.last().is_some_and(|line| line.is_empty()) {
            lines.pop();
        }
        lines
    }

    /// 合并为文本：去掉结尾的空白行，并以单个换行结束（对应 `joinLines`）。
    pub(crate) fn join_lines(lines: &[String]) -> String {
        let trimmed: Vec<&String> = lines
            .iter()
            .rev()
            .skip_while(|line| line.trim().is_empty())
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        if trimmed.is_empty() {
            return String::new();
        }
        let mut out = trimmed
            .iter()
            .map(|line| line.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        out.push('\n');
        out
    }

    /// 行首缩进的宽度：空格计 1，制表符计 2（对应 `leadingSpaces`）。
    pub(crate) fn leading_spaces(line: &str) -> usize {
        let mut count = 0;
        for ch in line.chars() {
            match ch {
                ' ' => count += 1,
                '\t' => count += 2,
                _ => break,
            }
        }
        count
    }

    /// 空行或以 `#` 开头的注释行（对应 `isBlankOrComment`）。
    pub(crate) fn is_blank_or_comment(line: &str) -> bool {
        let trimmed = line.trim();
        trimmed.is_empty() || trimmed.starts_with('#')
    }

    /// 顶层映射键：行首无缩进，且不是注释、序列项或文档分隔符（对应 `topLevelKey`）。
    pub(crate) fn top_level_key(line: &str) -> Option<String> {
        if line.is_empty() || Self::leading_spaces(line) != 0 {
            return None;
        }
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with('-')
            || trimmed == "---"
            || trimmed == "..."
        {
            return None;
        }
        let (raw_key, _) = line.split_once(':')?;
        Some(Self::unquote(raw_key.trim()))
    }

    /// 指定缩进上的映射键；序列项行返回 `None`（对应 `mappingKey`）。
    pub(crate) fn mapping_key(line: &str, expected_indent: usize) -> Option<String> {
        if Self::is_blank_or_comment(line) || Self::leading_spaces(line) != expected_indent {
            return None;
        }
        let trimmed = line.trim();
        if trimmed.starts_with('-') {
            return None;
        }
        let (raw_key, _) = trimmed.split_once(':')?;
        Some(Self::unquote(raw_key.trim()))
    }

    /// 去掉包裹整段值的一对引号（对应 `unquote`）。
    pub(crate) fn unquote(value: &str) -> String {
        let bytes = value.as_bytes();
        if bytes.len() >= 2 {
            let first = bytes[0];
            let last = bytes[bytes.len() - 1];
            if (first == b'\'' && last == b'\'') || (first == b'"' && last == b'"') {
                return value[1..value.len() - 1].to_string();
            }
        }
        value.to_string()
    }

    /// 是否为块序列的条目行（对应 `isSequenceItemLine`）。
    pub(crate) fn is_sequence_item_line(line: &str) -> bool {
        let trimmed = line.trim();
        trimmed == "-" || trimmed.starts_with("- ") || trimmed.starts_with("-\t")
    }

    /// 顶层键所在节的下标范围，不含节末尾不属于该节的空行（对应 `findTopLevelSectionRange`）。
    pub(crate) fn find_top_level_section_range(key: &str, lines: &[String]) -> Option<std::ops::Range<usize>> {
        let start = lines.iter().position(|line| Self::top_level_key(line).as_deref() == Some(key))?;
        let mut end = start + 1;
        while end < lines.len() {
            let line = &lines[end];
            if !Self::is_blank_or_comment(line) && Self::leading_spaces(line) == 0 {
                // YAML 允许顶层序列项采用 0 缩进（Clash Verge 的 serde_yaml 输出即如此）。
                if Self::is_sequence_item_line(line) {
                    end += 1;
                    continue;
                }
                break;
            }
            end += 1;
        }
        // 回退尾随空行，保证幂等，不累积空行。
        while end > start + 1 && lines[end - 1].trim().is_empty() {
            end -= 1;
        }
        Some(start..end)
    }

    /// 新建顶层键时的插入位置：跳过文件开头的注释块与文档分隔符（对应
    /// `setTopLevelScalar` 的插入逻辑）。
    fn insert_index_after_header(lines: &[String]) -> usize {
        let mut index = 0;
        while index < lines.len() {
            let trimmed = lines[index].trim();
            if trimmed.starts_with('#') || trimmed == "---" {
                index += 1;
            } else {
                break;
            }
        }
        index
    }

    /// 设置顶层标量键的值；键不存在时插入到文件开头注释块之后（对应
    /// `setTopLevelScalar`）。
    pub fn set_top_level_scalar(yaml: &str, key: &str, value: &str) -> String {
        let mut lines = Self::split_lines(yaml);
        let rendered = format!("{key}: {value}");
        if let Some(range) = Self::find_top_level_section_range(key, &lines) {
            lines.splice(range, [rendered]);
        } else {
            let index = Self::insert_index_after_header(&lines);
            lines.insert(index, rendered);
        }
        Self::join_lines(&lines)
    }
}

impl YamlConfigEditor {
    /// 修补 `dns` 节：写入 `respect-rules: true` 与 `ipv6: false`；`ensure_proxy_server_nameserver`
    /// 为真时，再保证 `proxy-server-nameserver` 非空。节不存在时在文件末尾新建（对应
    /// `patchDNSSection`）。
    pub fn patch_dns_section(
        yaml: &str,
        ensure_proxy_server_nameserver: bool,
        default_nameservers: &[String],
    ) -> String {
        let mut lines = Self::split_lines(yaml);
        if let Some(range) = Self::find_top_level_section_range("dns", &lines) {
            let body: Vec<String> = lines[range.start + 1..range.end].to_vec();
            let updated_body = Self::patch_mapping_lines(
                body,
                "  ",
                &[("respect-rules", "true"), ("ipv6", "false")],
                ensure_proxy_server_nameserver
                    .then_some(("proxy-server-nameserver", default_nameservers)),
            );
            let mut replacement = vec![String::from("dns:")];
            replacement.extend(updated_body);
            lines.splice(range, replacement);
        } else {
            let mut block = vec![
                String::from("dns:"),
                String::from("  enable: true"),
                String::from("  ipv6: false"),
                String::from("  respect-rules: true"),
            ];
            if ensure_proxy_server_nameserver {
                block.push(String::from("  proxy-server-nameserver:"));
                for ns in default_nameservers {
                    block.push(format!("    - {ns}"));
                }
            }
            lines.extend(block);
        }
        Self::join_lines(&lines)
    }

    /// 修补扁平的 DNS 配置文件（Clash Verge Rev 的 `dns_config.yaml`）。文件顶层有 `dns:`
    /// 节时按节修补，否则把顶层键当作 `dns` 节的子键处理（对应 `patchFlatDNSYAML`）。
    pub fn patch_flat_dns_yaml(yaml: &str, default_nameservers: &[String]) -> String {
        let lines = Self::split_lines(yaml);
        if Self::find_top_level_section_range("dns", &lines).is_some() {
            return Self::patch_dns_section(yaml, true, default_nameservers);
        }
        let updated = Self::patch_mapping_lines(
            lines,
            "",
            &[("respect-rules", "true"), ("ipv6", "false")],
            Some(("proxy-server-nameserver", default_nameservers)),
        );
        Self::join_lines(&updated)
    }

    /// 设置 `tun.enable`；节不存在时在文件末尾新建（对应 `patchTUNEnable`）。
    pub fn patch_tun_enable(yaml: &str, enabled: bool) -> String {
        let mut lines = Self::split_lines(yaml);
        let literal = if enabled { "true" } else { "false" };
        if let Some(range) = Self::find_top_level_section_range("tun", &lines) {
            let body: Vec<String> = lines[range.start + 1..range.end].to_vec();
            let updated_body = Self::patch_mapping_lines(body, "  ", &[("enable", literal)], None);
            let mut replacement = vec![String::from("tun:")];
            replacement.extend(updated_body);
            lines.splice(range, replacement);
        } else {
            lines.push(String::from("tun:"));
            lines.push(format!("  enable: {literal}"));
        }
        Self::join_lines(&lines)
    }

    /// 新增或替换 `rule-providers` 节中的指定规则集，保留用户自己的其他规则集（对应
    /// `upsertRuleProviders`）。
    pub fn upsert_rule_providers(yaml: &str, providers: &[YamlRuleProviderSpec]) -> String {
        let mut lines = Self::split_lines(yaml);
        let target_names: std::collections::HashSet<&str> =
            providers.iter().map(YamlRuleProviderSpec::name).collect();

        if let Some(range) = Self::find_top_level_section_range("rule-providers", &lines) {
            let body: Vec<String> = lines[range.start + 1..range.end].to_vec();
            // 现有子项的缩进，默认 2 个空格。
            let child_indent_count = body
                .iter()
                .find(|line| !Self::is_blank_or_comment(line))
                .map(|line| Self::leading_spaces(line))
                .unwrap_or(2);
            let child_indent = " ".repeat(child_indent_count.max(2));

            // 移除同名的旧规则集子块，保留其余内容。
            let mut preserved: Vec<String> = Vec::new();
            let mut idx = 0;
            while idx < body.len() {
                let line = &body[idx];
                let child_key = Self::mapping_key(line, child_indent.len());
                if child_key.as_deref().is_some_and(|key| target_names.contains(key)) {
                    idx += 1;
                    while idx < body.len() {
                        let next = &body[idx];
                        if !Self::is_blank_or_comment(next)
                            && Self::leading_spaces(next) <= child_indent.len()
                        {
                            break;
                        }
                        idx += 1;
                    }
                    continue;
                }
                preserved.push(line.clone());
                idx += 1;
            }

            while preserved.last().is_some_and(|line| line.trim().is_empty()) {
                preserved.pop();
            }

            let mut new_section = vec![String::from("rule-providers:")];
            new_section.extend(preserved);
            for provider in providers {
                new_section.extend(provider.render_lines(&child_indent));
            }
            lines.splice(range, new_section);
        } else {
            let mut new_section = vec![String::from("rule-providers:")];
            for provider in providers {
                new_section.extend(provider.render_lines("  "));
            }
            lines.extend(new_section);
        }

        Self::join_lines(&lines)
    }
}

impl YamlConfigEditor {
    /// 把围栏的双规则集置顶写入 `rules` 节（对应 `patchRulesSection`）。
    ///
    /// 1. 移除已有的围栏双规则集条目，避免重复。
    /// 2. 对齐原文件 `rules` 列表项的缩进；缩进混用时统一为最小缩进，修复为合法 YAML。
    /// 3. 保留排在最前面的白名单规则（WireGuard 服务端 `/32` 直连、回环地址直连，以及
    ///    `allow_lan` 为真时的 LAN / 私网规则），其余规则排在双规则集之后。
    ///
    /// `rules` 节不存在时在文件末尾新建。
    pub fn patch_rules_section(
        yaml: &str,
        block_provider_name: &str,
        managed_provider_name: &str,
        outbound_name: &str,
        allow_lan: bool,
    ) -> String {
        let mut lines = Self::split_lines(yaml);
        let block_rule = format!("RULE-SET,{block_provider_name},REJECT");
        let managed_rule = format!("RULE-SET,{managed_provider_name},{outbound_name}");

        if let Some(range) = Self::find_top_level_section_range("rules", &lines) {
            let body: Vec<String> = lines[range.start + 1..range.end].to_vec();

            // 1. 过滤掉已有的围栏双规则集条目。
            let mut filtered: Vec<String> = Vec::new();
            for line in body {
                let is_fence_rule = extract_list_item_text(&line)
                    .and_then(|raw| parse_rule_string(&raw))
                    .is_some_and(|parsed| {
                        is_route_guard_rule(&parsed, block_provider_name, managed_provider_name)
                    });
                if is_fence_rule {
                    continue;
                }
                filtered.push(line);
            }

            // 2. 对齐原文件 rules 列表项的缩进。
            let item_indents: Vec<usize> = filtered
                .iter()
                .filter(|line| Self::is_sequence_item_line(line))
                .map(|line| Self::leading_spaces(line))
                .collect();
            let resolved_indent_count = item_indents.iter().copied().min().unwrap_or(2);
            let rule_indent = " ".repeat(resolved_indent_count);
            let aligned_block_line = format!("{rule_indent}- {}", format_rule_scalar(&block_rule));
            let aligned_managed_line = format!("{rule_indent}- {}", format_rule_scalar(&managed_rule));

            // 缩进混用（例如 0 空格与 2 空格交错）时统一，保证结果是合法 YAML。
            if item_indents.iter().copied().collect::<std::collections::HashSet<usize>>().len() > 1 {
                filtered = filtered
                    .into_iter()
                    .map(|line| {
                        if Self::is_sequence_item_line(&line) {
                            format!("{rule_indent}{}", line.trim())
                        } else {
                            line
                        }
                    })
                    .collect();
            }

            // 3. 分离最前面的白名单规则与其余规则。
            let mut leading_preserved: Vec<String> = Vec::new();
            let mut remaining: Vec<String> = Vec::new();
            let mut still_in_prefix = true;
            for line in filtered {
                if !still_in_prefix {
                    remaining.push(line);
                    continue;
                }
                if Self::is_blank_or_comment(&line) {
                    leading_preserved.push(line);
                    continue;
                }
                let allowed = extract_list_item_text(&line)
                    .and_then(|raw| parse_rule_string(&raw))
                    .is_some_and(|parsed| is_allowed_preceding_rule(&parsed, allow_lan));
                if allowed {
                    leading_preserved.push(line);
                } else {
                    still_in_prefix = false;
                    remaining.push(line);
                }
            }

            let mut new_section = vec![String::from("rules:")];
            new_section.extend(leading_preserved);
            new_section.push(aligned_block_line);
            new_section.push(aligned_managed_line);
            new_section.extend(remaining);
            lines.splice(range, new_section);
        } else {
            lines.push(String::from("rules:"));
            lines.push(format!("  - {}", format_rule_scalar(&block_rule)));
            lines.push(format!("  - {}", format_rule_scalar(&managed_rule)));
        }

        Self::join_lines(&lines)
    }

    /// 在映射体的行中更新或插入标量键，并保证指定的列表键非空（对应
    /// `patchMappingLines`））。
    fn patch_mapping_lines(
        body_lines: Vec<String>,
        indent: &str,
        scalars: &[(&str, &str)],
        ensure_non_empty_list: Option<(&str, &[String])>,
    ) -> Vec<String> {
        let mut result = body_lines;
        let expected_indent = indent.len();

        // 更新或插入标量键。
        for (key, value) in scalars {
            let rendered = format!("{indent}{key}: {value}");
            if let Some(idx) = result
                .iter()
                .position(|line| Self::mapping_key(line, expected_indent).as_deref() == Some(*key))
            {
                result[idx] = rendered;
            } else {
                result.push(rendered);
            }
        }

        // 保证指定的列表键非空（例如 dns.proxy-server-nameserver）。
        if let Some((list_key, default_values)) = ensure_non_empty_list {
            if let Some(key_idx) = result
                .iter()
                .position(|line| Self::mapping_key(line, expected_indent).as_deref() == Some(list_key))
            {
                let key_line = &result[key_idx];
                let after_colon = key_line
                    .split_once(':')
                    .map(|(_, rest)| rest.trim())
                    .unwrap_or_default()
                    .to_string();

                // 子项范围：完整支持与键同缩进的序列（如 serde_yaml 的
                // `  proxy-server-nameserver:\n  - 223.5.5.5`）。
                let mut end_idx = key_idx + 1;
                let mut item_line_indices: Vec<usize> = Vec::new();
                while end_idx < result.len() {
                    let line = &result[end_idx];
                    if !Self::is_blank_or_comment(line) {
                        let line_indent = Self::leading_spaces(line);
                        if line_indent < expected_indent {
                            break;
                        }
                        if line_indent == expected_indent && !Self::is_sequence_item_line(line) {
                            break;
                        }
                        if Self::is_sequence_item_line(line) {
                            item_line_indices.push(end_idx);
                        }
                    }
                    end_idx += 1;
                }

                let has_non_empty_block_items = !item_line_indices.is_empty();
                let has_inline_non_empty = is_non_empty_inline_yaml_array(&after_colon);
                if !has_inline_non_empty && !has_non_empty_block_items {
                    // 回退末尾空行，避免把节之间的空行并入本节。
                    let mut replace_end = end_idx;
                    while replace_end > key_idx + 1 && result[replace_end - 1].trim().is_empty() {
                        replace_end -= 1;
                    }
                    let mut replacement = vec![format!("{indent}{list_key}:")];
                    for item in default_values {
                        replacement.push(format!("{indent}  - {item}"));
                    }
                    result.splice(key_idx..replace_end, replacement);
                } else if has_non_empty_block_items {
                    // 自愈修复历史上的混用缩进（例如 `    - 223.5.5.5` 后跟
                    // `  - 223.5.5.5`），并去重。
                    let item_indents: std::collections::HashSet<usize> = item_line_indices
                        .iter()
                        .map(|idx| Self::leading_spaces(&result[*idx]))
                        .collect();
                    if item_indents.len() > 1 {
                        let canonical_indent = " ".repeat(
                            item_indents.iter().copied().min().unwrap_or(expected_indent),
                        );
                        let mut normalized_block: Vec<String> = Vec::new();
                        let mut seen_values: std::collections::HashSet<String> =
                            std::collections::HashSet::new();
                        for line in result[key_idx + 1..end_idx].iter() {
                            if Self::is_sequence_item_line(line) {
                                let trimmed = line.trim().to_string();
                                let value_key = extract_list_item_text(line)
                                    .unwrap_or_else(|| trimmed.clone());
                                if seen_values.insert(value_key) {
                                    normalized_block.push(format!("{canonical_indent}{trimmed}"));
                                }
                            } else {
                                normalized_block.push(line.clone());
                            }
                        }
                        result.splice(key_idx + 1..end_idx, normalized_block);
                    }
                }
            } else {
                result.push(format!("{indent}{list_key}:"));
                for item in default_values {
                    result.push(format!("{indent}  - {item}"));
                }
            }
        }

        result
    }
}

// ---------------------------------------------------------------------------
// Private YAML helpers
// ---------------------------------------------------------------------------

/// 判断单行写法的 YAML 数组（`[a, b]`）是否非空。
fn is_non_empty_inline_yaml_array(raw: &str) -> bool {
    let stripped = strip_inline_comment(raw).trim();
    match stripped.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')) {
        Some(inner) => !inner.trim().is_empty(),
        None => false,
    }
}

/// 去掉行尾注释：第一个前面带空格或制表符的 `#` 之后的内容。
fn strip_inline_comment(raw: &str) -> &str {
    let cut = [" #", "\t#"]
        .iter()
        .filter_map(|marker| raw.find(marker).map(|at| (at, marker.len())))
        .min_by_key(|(at, _)| *at)
        .map(|(at, _)| at);
    match cut {
        Some(at) => &raw[..at],
        None => raw,
    }
}

/// 把规则字符串渲染为 YAML 标量：含有需要转义的字符时用单引号包裹。
fn format_rule_scalar(rule: &str) -> String {
    let needs_quotes = ['\'', '"', ':', '#', '{', '}', '[', ']']
        .iter()
        .any(|ch| rule.contains(*ch))
        || rule.starts_with(' ')
        || rule.ends_with(' ');
    if needs_quotes {
        RuleGenerator::yaml_single_quoted(rule)
    } else {
        rule.to_string()
    }
}

/// 取出序列条目行 `- ` 之后的文本，并按 YAML 标量解析；不是条目行或 `-` 后为空时返回
/// `None`。
fn extract_list_item_text(line: &str) -> Option<String> {
    let trimmed = line.trim();
    let after_dash = trimmed.strip_prefix('-')?.trim();
    if after_dash.is_empty() {
        return None;
    }
    Some(parse_yaml_scalar_value(after_dash))
}

/// 解析规则字符串 `TYPE,payload,proxy` 为 [`ClashRule`]；不足两段时返回 `None`。
fn parse_rule_string(raw: &str) -> Option<ClashRule> {
    let parts: Vec<&str> = raw.split(',').map(str::trim).collect();
    if parts.len() < 2 {
        return None;
    }
    let (payload, proxy) = if parts.len() == 2 {
        // 例如 MATCH,DIRECT
        (String::new(), parts[1].to_string())
    } else {
        (parts[1].to_string(), parts[2].to_string())
    };
    Some(ClashRule {
        rule_type: parts[0].to_string(),
        payload,
        proxy,
        size: None,
    })
}

/// 判断规则是否为指向围栏双规则集之一的 `RULE-SET`。
fn is_route_guard_rule(
    rule: &ClashRule,
    block_provider_name: &str,
    managed_provider_name: &str,
) -> bool {
    let type_upper = rule.rule_type.to_uppercase();
    if type_upper != "RULE-SET" && type_upper != "RULESET" {
        return false;
    }
    rule.payload == block_provider_name || rule.payload == managed_provider_name
}

/// 提取 YAML 文本中 `proxies` 与 `proxy-groups` 声明的全部出站和策略组名称，支持块映射与
/// 单行流式映射 `{name: ...}`（对应 `extractDefinedOutboundNames`）。
pub(crate) fn extract_defined_outbound_names(yaml: &str) -> std::collections::HashSet<String> {
    let lines = YamlConfigEditor::split_lines(yaml);
    let mut names: std::collections::HashSet<String> = std::collections::HashSet::new();
    for section_key in ["proxies", "proxy-groups"] {
        let Some(range) = YamlConfigEditor::find_top_level_section_range(section_key, &lines) else {
            continue;
        };
        let body = &lines[range.start + 1..range.end];
        let Some(item_indent) = body
            .iter()
            .filter(|line| YamlConfigEditor::is_sequence_item_line(line))
            .map(|line| YamlConfigEditor::leading_spaces(line))
            .min()
        else {
            continue;
        };

        let mut current_prop_indent: Option<usize> = None;
        for line in body {
            if YamlConfigEditor::is_blank_or_comment(line) {
                continue;
            }
            let indent = YamlConfigEditor::leading_spaces(line);
            if indent == item_indent && YamlConfigEditor::is_sequence_item_line(line) {
                current_prop_indent = None;
                let trimmed = line.trim();
                let after_dash = trimmed.strip_prefix('-').unwrap_or_default().trim();
                if after_dash.is_empty() {
                    continue;
                }
                if after_dash.starts_with('{') {
                    if let Some(flow_name) = extract_name_from_flow_mapping(after_dash) {
                        if !flow_name.is_empty() {
                            names.insert(flow_name);
                        }
                    }
                } else if let Some((key, rest)) = after_dash.split_once(':') {
                    if YamlConfigEditor::unquote(key.trim()) == "name" {
                        let value = parse_yaml_scalar_value(rest);
                        if !value.is_empty() {
                            names.insert(value);
                        }
                    }
                }
            } else if indent > item_indent {
                let prop_indent = *current_prop_indent.get_or_insert(indent);
                if indent == prop_indent {
                    if let Some(key) = YamlConfigEditor::mapping_key(line, indent) {
                        if key == "name" {
                            if let Some((_, rest)) = line.split_once(':') {
                                let value = parse_yaml_scalar_value(rest);
                                if !value.is_empty() {
                                    names.insert(value);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    names
}

/// 从单行流式映射 `{name: x, type: y}` 中取出 `name` 的值。
fn extract_name_from_flow_mapping(flow: &str) -> Option<String> {
    let inner = flow.strip_prefix('{')?;
    let inner = inner.strip_suffix('}').unwrap_or(inner);
    // 按顶层逗号切分键值对，忽略引号内的逗号。
    let mut parts: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaping = false;
    let mut brace_depth = 0usize;
    let mut bracket_depth = 0usize;
    for ch in inner.chars() {
        if escaping {
            current.push(ch);
            escaping = false;
            continue;
        }
        if in_double && ch == '\\' {
            current.push(ch);
            escaping = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            current.push(ch);
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            current.push(ch);
            continue;
        }
        if !in_single && !in_double {
            match ch {
                '{' => brace_depth += 1,
                '}' => brace_depth = brace_depth.saturating_sub(1),
                '[' => bracket_depth += 1,
                ']' => bracket_depth = bracket_depth.saturating_sub(1),
                ',' if brace_depth == 0 && bracket_depth == 0 => {
                    parts.push(std::mem::take(&mut current));
                    continue;
                }
                _ => {}
            }
        }
        current.push(ch);
    }
    if !current.is_empty() {
        parts.push(current);
    }
    parts.iter().find_map(|part| {
        let (key, value) = part.split_once(':')?;
        (YamlConfigEditor::unquote(key.trim()) == "name").then(|| parse_yaml_scalar_value(value))
    })
}

/// 解析单行 YAML 标量：处理单引号、双引号、行尾注释与 `null` / `~`（对应
/// `ClashConfigDiscovery.parseYAMLScalarValue`）。
pub(crate) fn parse_yaml_scalar_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some(single) = trimmed.strip_prefix('\'') {
        let mut result = String::new();
        let mut chars = single.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    chars.next();
                    result.push('\'');
                    continue;
                }
                break;
            }
            result.push(ch);
        }
        return result;
    }
    if let Some(double) = trimmed.strip_prefix('"') {
        let mut result = String::new();
        let mut escaping = false;
        for ch in double.chars() {
            if escaping {
                match ch {
                    'n' => result.push('\n'),
                    'r' => result.push('\r'),
                    't' => result.push('\t'),
                    '"' => result.push('"'),
                    '\\' => result.push('\\'),
                    _ => result.push(ch),
                }
                escaping = false;
            } else if ch == '\\' {
                escaping = true;
            } else if ch == '"' {
                break;
            } else {
                result.push(ch);
            }
        }
        return result;
    }
    // 无引号的值：去掉行尾注释（前面带空白的 `#`，或整行 `#`）。
    if trimmed.starts_with('#') {
        return String::new();
    }
    let value = strip_inline_comment(trimmed).trim();
    if value == "null" || value == "~" {
        return String::new();
    }
    value.to_string()
}

// ---------------------------------------------------------------------------
// Disk sync, reload and verification
// ---------------------------------------------------------------------------

impl FlClashConfigPatcher {
    /// 扫描 FlClash 为各 profile 生成的规则集缓存目录
    /// `<数据目录>/profiles/providers/<id>/rules/`，找出属于围栏双规则集的缓存文件（对应
    /// Swift `discoverHashedProviderPaths`）。
    ///
    /// FlClash 以规则集路径或名称的 MD5 作为缓存文件名，返回 `(围栏规则缓存, 阻断规则缓存)`。
    pub fn discover_hashed_provider_paths(&self) -> (Vec<PathBuf>, Vec<PathBuf>) {
        let providers_root = self.fl_clash_directory.join("profiles").join("providers");
        let Ok(profile_dirs) = std::fs::read_dir(&providers_root) else {
            return (Vec::new(), Vec::new());
        };

        let managed_file = self.managed_rule_file_path();
        let block_file = self.block_rule_file_path();
        let managed_candidates: std::collections::HashSet<String> = [
            self.managed_provider_name.clone(),
            managed_file
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
            md5_hex(&managed_file.to_string_lossy()),
            md5_hex(&self.managed_provider_name),
            md5_hex(&format!(
                "./{}",
                managed_file.file_name().map(|n| n.to_string_lossy()).unwrap_or_default()
            )),
        ]
        .into_iter()
        .collect();
        let block_candidates: std::collections::HashSet<String> = [
            self.block_provider_name.clone(),
            block_file
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
            md5_hex(&block_file.to_string_lossy()),
            md5_hex(&self.block_provider_name),
            md5_hex(&format!(
                "./{}",
                block_file.file_name().map(|n| n.to_string_lossy()).unwrap_or_default()
            )),
        ]
        .into_iter()
        .collect();

        let mut managed_found: Vec<PathBuf> = Vec::new();
        let mut block_found: Vec<PathBuf> = Vec::new();
        for dir in profile_dirs.flatten() {
            let rules_dir = dir.path().join("rules");
            let Ok(files) = std::fs::read_dir(&rules_dir) else {
                continue;
            };
            for file in files.flatten() {
                let name = file.file_name().to_string_lossy().into_owned();
                let stem = file
                    .path()
                    .file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if managed_candidates.contains(&name) || managed_candidates.contains(&stem) {
                    managed_found.push(file.path());
                } else if block_candidates.contains(&name) || block_candidates.contains(&stem) {
                    block_found.push(file.path());
                }
            }
        }
        (managed_found, block_found)
    }

    /// 写入规则文件：主路径，以及 `hashed_managed_paths`、`hashed_block_paths` 与
    /// [`FlClashConfigPatcher::discover_hashed_provider_paths`] 找到的缓存路径。返回实际写入的
    /// 缓存路径（不含主路径）。
    ///
    /// `only_if_changed` 为真时，内容没有变化的文件不会被重写（对应 Swift `syncRuleFiles`）。
    pub fn sync_rule_files(
        &self,
        rule_sets: &GeneratedRuleSets,
        hashed_managed_paths: &[PathBuf],
        hashed_block_paths: &[PathBuf],
        only_if_changed: bool,
    ) -> std::io::Result<Vec<PathBuf>> {
        write_atomic(
            &rule_sets.managed_yaml,
            &self.managed_rule_file_path(),
            only_if_changed,
        )?;
        write_atomic(&rule_sets.block_yaml, &self.block_rule_file_path(), only_if_changed)?;

        let (discovered_managed, discovered_block) = self.discover_hashed_provider_paths();
        let mut synced: Vec<PathBuf> = Vec::new();
        for target in dedupe_paths(hashed_managed_paths.iter().chain(discovered_managed.iter())) {
            write_atomic(&rule_sets.managed_yaml, &target, only_if_changed)?;
            synced.push(target);
        }
        for target in dedupe_paths(hashed_block_paths.iter().chain(discovered_block.iter())) {
            write_atomic(&rule_sets.block_yaml, &target, only_if_changed)?;
            synced.push(target);
        }
        Ok(synced)
    }

    /// 写入规则文件，通过控制接口刷新双规则集，并核对 mihomo 内存中的实际规则条数是否与
    /// 预期一致（对应 Swift `syncAndVerifyRuleProviders`）。
    ///
    /// 条数不符或 provider 缺失时返回 `Ok(false)`，调用方可以据此改走
    /// [`FlClashConfigPatcher::apply_and_reload`]。
    pub fn sync_and_verify_rule_providers(
        &self,
        rule_sets: &GeneratedRuleSets,
        expected_managed_count: i64,
        expected_block_count: i64,
        hashed_managed_paths: &[PathBuf],
        hashed_block_paths: &[PathBuf],
        client: &ClashAPIClient,
    ) -> Result<bool, ClashError> {
        self.sync_rule_files(rule_sets, hashed_managed_paths, hashed_block_paths, false)?;
        client.update_rule_provider(&self.block_provider_name)?;
        client.update_rule_provider(&self.managed_provider_name)?;

        let providers = client.get_rule_providers()?.providers;
        let Some(managed) = providers.get(&self.managed_provider_name) else {
            return Ok(false);
        };
        let Some(block) = providers.get(&self.block_provider_name) else {
            return Ok(false);
        };
        Ok(managed.rule_count.unwrap_or(-1) == expected_managed_count
            && block.rule_count.unwrap_or(-1) == expected_block_count)
    }

    /// 写入规则文件，修补 `config.yaml`（可选同时修补活动 profile），`PUT /configs?force=true`
    /// 热重载并刷新双规则集（对应 Swift `applyAndReload`）。
    ///
    /// - `active_profile_path`：当前活动 profile 的 YAML 路径；它与 `config.yaml` 不同且文件
    ///   存在时，同样会被修补。
    /// - 返回值中的 `rule_validation` 是热重载后的规则顺序校验结果；读取规则失败时为
    ///   `None`，此时函数本身仍视为成功，与 Swift 版一致。
    // 参数与 Swift 版 `applyAndReload` 的签名一一对应，与 `RuleGenerator::generate` 同样放行。
    #[allow(clippy::too_many_arguments)]
    pub fn apply_and_reload(
        &self,
        rule_sets: &GeneratedRuleSets,
        outbound_name: &str,
        allow_lan: bool,
        active_profile_path: Option<&Path>,
        hashed_managed_paths: &[PathBuf],
        hashed_block_paths: &[PathBuf],
        client: &ClashAPIClient,
    ) -> Result<FlClashPatchResult, ClashError> {
        let outbound = outbound_name.trim();
        if outbound.is_empty() {
            return Err(ConfigPatchError::MissingOutboundName.into());
        }
        let synced_paths =
            self.sync_rule_files(rule_sets, hashed_managed_paths, hashed_block_paths, false)?;

        let config_path = self.config_file_path();
        let mut patched_paths: Vec<PathBuf> = Vec::new();

        // 修补主配置 config.yaml。
        let config_original = if config_path.exists() {
            create_initial_backup_if_needed(&config_path)?;
            read_text_or_empty(&config_path)
        } else {
            String::new()
        };
        let patched_config = self.patch_config_yaml(
            &config_original,
            outbound,
            allow_lan,
            None,
            None,
        )?;
        write_atomic(&patched_config, &config_path, false)?;
        patched_paths.push(config_path.clone());

        // 可选：同步修补活动 profile。
        if let Some(profile_path) = active_profile_path {
            if !is_same_path(profile_path, &config_path) && profile_path.exists() {
                create_initial_backup_if_needed(profile_path)?;
                let profile_original = read_text_or_empty(profile_path);
                let patched_profile = self.patch_config_yaml(
                    &profile_original,
                    outbound,
                    allow_lan,
                    None,
                    None,
                )?;
                write_atomic(&patched_profile, profile_path, false)?;
                patched_paths.push(profile_path.to_path_buf());
            }
        }

        // FlClash 使用 force=true 热重载，并刷新双规则集。
        client.reload_config_with_path(&config_path.to_string_lossy(), true)?;
        client.update_rule_provider(&self.block_provider_name)?;
        client.update_rule_provider(&self.managed_provider_name)?;

        let rule_validation = client
            .get_rules()
            .ok()
            .map(|response| {
                validate_rule_order(
                    &response.rules,
                    &self.block_provider_name,
                    &self.managed_provider_name,
                    outbound,
                    allow_lan,
                )
            });

        Ok(FlClashPatchResult {
            managed_rule_file_path: self.managed_rule_file_path(),
            block_rule_file_path: self.block_rule_file_path(),
            synced_hashed_paths: synced_paths,
            patched_config_paths: patched_paths,
            rule_validation,
        })
    }
}

/// 修补器可能返回的错误：配置修补错误、I/O 错误或 Clash 控制接口错误。
#[derive(Debug)]
pub enum ClashError {
    Patch(ConfigPatchError),
    Io(std::io::Error),
    Api(ClashAPIError),
}

impl std::fmt::Display for ClashError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Patch(error) => write!(f, "{error}"),
            Self::Io(error) => write!(f, "{error}"),
            Self::Api(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for ClashError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Patch(error) => Some(error),
            Self::Io(error) => Some(error),
            Self::Api(error) => Some(error),
        }
    }
}

impl From<ConfigPatchError> for ClashError {
    fn from(error: ConfigPatchError) -> Self {
        Self::Patch(error)
    }
}

impl From<std::io::Error> for ClashError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<ClashAPIError> for ClashError {
    fn from(error: ClashAPIError) -> Self {
        Self::Api(error)
    }
}

/// 判断两个路径是否指向同一文件：统一分隔符、去尾部分隔符后比较，不区分大小写。
fn is_same_path(a: &Path, b: &Path) -> bool {
    normalize_for_compare(a) == normalize_for_compare(b)
}

fn normalize_for_compare(path: &Path) -> String {
    let text = path.to_string_lossy().replace('/', "\\");
    let mut text = text.trim_end_matches('\\').to_string();
    text.make_ascii_lowercase();
    text
}

/// 按规范化后的路径去重，保持首次出现的顺序。
fn dedupe_paths<'a>(paths: impl Iterator<Item = &'a PathBuf>) -> Vec<PathBuf> {
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut result: Vec<PathBuf> = Vec::new();
    for path in paths {
        if seen.insert(normalize_for_compare(path)) {
            result.push(path.clone());
        }
    }
    result
}
