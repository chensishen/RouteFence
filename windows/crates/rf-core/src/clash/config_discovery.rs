//! 自动发现本机 FlClash 与 Clash Verge Rev 在 Windows 上的数据目录、控制接口地址与 Secret。
//!
//! 移植自 `Sources/RouteGuardCore/Clash/ClashConfigDiscovery.swift`，并按 Windows 的实际
//! 目录与控制通道调整。
//!
//! # 用途
//! 定位两个 Clash 客户端的配置文件，读出 mihomo 外部控制器的地址与 API Secret，供
//! [`crate::clash::api_client::ClashAPIClient`] 连接。全程只读取用户自己的数据目录，
//! 不访问注册表、凭据管理器或系统服务，因此不会触发任何提权或凭据提示。
//!
//! # 公开接口
//! - [`ClashConfigDiscovery`]：`discover_all`、`discover`、`discover_fl_clash`、
//!   `discover_clash_verge`、`discover_candidates`、`read_secret`、`read_dns_config`。
//! - [`default_fl_clash_directory`]、[`default_clash_verge_directory`]：默认数据目录。
//! - [`normalize_controller_address`]、[`parse_top_level_yaml_value`]、
//!   [`parse_yaml_scalar_value`]：解析 YAML 顶层标量的工具函数，供修补器共用。
//! - [`parse_dns_config`]：从 YAML 文本解析 `dns` 节的 `enable` / `ipv6` / `respect-rules`。
//!
//! # Windows 上的实际布局（查阅两个项目的源码确认）
//!
//! ## FlClash
//! - 数据目录是 `%APPDATA%\com.follow\clash`（CompanyName 与 ProductName 是**两级**目录）。
//!   FlClash 用 `path_provider` 的 `getApplicationSupportDirectory()`，它在 Windows 上是
//!   `%APPDATA%\<CompanyName>\<ProductName>`（`path_provider_windows` 的
//!   `_getApplicationSpecificSubdirectory`）；`windows/runner/Runner.rc` 中
//!   `CompanyName` 为 `com.follow`，`ProductName` 为 `clash`。
//! - 运行时配置是 `<数据目录>\config.yaml`（`lib/common/path.dart` 的 `configFilePath`）。
//!   FlClash 在每次应用配置时重新生成这个文件。
//! - `external-controller` 默认是**关闭**的：`lib/models/clash_config.dart` 中
//!   `ExternalControllerStatus.close` 的值是空字符串。开启后的地址是
//!   `127.0.0.1:9090`（`ExternalControllerStatus.open`），Secret 由 FlClash 自动生成。
//! - FlClash 自己的内核通过命名管道 `\\.\pipe\FlClashCore_<随机十六进制>` 与界面通信
//!   （`lib/common/constant.dart` 的 `windowsPipeName`）。这个管道承载的是 FlClash 私有的
//!   消息协议，不是 mihomo 的外部控制器，RouteFence 不使用它。
//!
//! 因此在 Windows 上，FlClash 的控制接口只能通过回环 HTTP 访问，并且需要用户在 FlClash
//! 中打开「外部控制」。未开启时，[`ClashConfigDiscovery::discover_fl_clash`] 仍会返回
//! 默认地址 `http://127.0.0.1:9090` 的候选，连接是否成功由调用方判断。
//!
//! ## Clash Verge Rev
//! - 数据目录是 `%APPDATA%\io.github.clash-verge-rev.clash-verge-rev`
//!   （`src-tauri/src/utils/dirs.rs` 的 `app_home_dir`，即 `dirs::data_dir()` 加 `APP_ID`）。
//! - 配置由多个文件组成，不是单个 YAML：
//!   - `config.yaml`：Clash 内核的基础设置（`IClashTemp`），包含 `secret` 与控制通道地址；
//!   - `verge.yaml`：应用自身的设置（`IVerge`），包含 `enable_external_controller`；
//!   - `profiles.yaml`：订阅索引，`current` 字段是当前 profile 的 UID；
//!   - `profiles/<uid>.yaml`：各个订阅的原始内容；
//!   - `profiles/Merge.yaml`、`profiles/Script.js`：全局的合并配置与扩展脚本；
//!   - `dns_config.yaml`：独立的 DNS 覆写设置；
//!   - `clash-verge.yaml`：每次应用时重新生成的运行时配置。
//!     RouteFence 修补的是 `profiles/Merge.yaml`、`profiles/Script.js`、`dns_config.yaml` 与
//!     `clash-verge.yaml` 这四个文件，订阅本身不改动。
//!
//! # Service Mode 的通信方式
//! Windows 没有 Unix Socket。Clash Verge Rev 在 Windows 上通过**命名管道**暴露 mihomo 的
//! 外部控制器（`src-tauri/src/config/clash.rs` 中写入的是 `external-controller-pipe`，
//! `external-controller-unix` 只在 `#[cfg(unix)]` 下写入）：
//!
//! - **Service 模式**：管道名是 `\\.\pipe\verge-mihomo-production-<owner_key>`
//!   （`clash-verge-service-ipc/src/core/paths.rs` 的 `mihomo_ipc_path`）。
//! - **Sidecar 模式**：管道名是 `\\.\pipe\verge-mihomo-sidecar-release-<owner_key>`
//!   （`src-tauri/src/utils/dirs.rs` 的 `sidecar_pipe_name`）。
//!
//! `<owner_key>` 是当前用户 SID 的 SHA-256 十六进制摘要
//! （`clash-verge-service-ipc/src/core/structure.rs` 的 `owner_key`）。
//!
//! ## 本模块的处理方式
//! RouteFence 不自己计算管道名：计算它需要读取进程令牌里的 SID，那要调用 Win32 API，
//! 而 `rf-core` 禁止 `unsafe` 代码。Clash Verge Rev 会把实际使用的管道名写入
//! `config.yaml` 与 `clash-verge.yaml` 的 `external-controller-pipe` 字段，所以本模块直接
//! 从这两个文件读出管道名，再交给
//! [`crate::clash::api_client::NamedPipeTransport`] 使用。这样得到的是 Clash Verge Rev
//! 当前实际使用的值，不需要任何系统 API 调用。
//!
//! 管道里传输的是 HTTP/1.1，所以控制接口的地址仍然是一个回环 HTTP URL；连接时用
//! [`crate::clash::api_client::NamedPipeTransport`] 替换默认的 HTTP 传输层。
//!
//! ## 局限
//! - Service 模式的服务进程以 `LocalSystem` 身份运行，它使用的管道与 Sidecar 模式不同。
//!   `config.yaml` 里记录的是 Sidecar 的管道名，Service 模式的管道名只能按 SID 计算。
//!   因此在 Service 模式下，本模块无法仅凭磁盘文件得到管道名，此时返回回环 HTTP 地址
//!   （`external-controller`，默认 `127.0.0.1:9097`）。Service 模式下这个 TCP 控制口是否
//!   开启取决于 Clash Verge Rev 的 `enable_external_controller` 设置。
//! - `verge.yaml` 中的 `enable_external_controller` 默认为 `false`。未开启时，运行时配置会把
//!   `external-controller` 置为空字符串，RouteFence 需要用户在 Clash Verge Rev 中打开
//!   「外部控制」后才能连接。

use std::path::PathBuf;

use crate::clash::api_client::{self};
use crate::models::ClashEndpoint;
use crate::models::{AccessMode, ClashDNSConfig, ClashDiscoveryResult};

/// 默认的 FlClash 数据目录：`%APPDATA%\com.follow\clash`。
pub fn default_fl_clash_directory() -> PathBuf {
    std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("com.follow")
        .join("clash")
}

/// 默认的 Clash Verge Rev 数据目录：`%APPDATA%\io.github.clash-verge-rev.clash-verge-rev`。
pub fn default_clash_verge_directory() -> PathBuf {
    std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("io.github.clash-verge-rev.clash-verge-rev")
}

/// 自动发现 FlClash 与 Clash Verge Rev 的配置与控制接口（对应 Swift
/// `ClashConfigDiscovery`）。
#[derive(Debug, Clone)]
pub struct ClashConfigDiscovery {
    /// FlClash 数据目录。
    pub fl_clash_directory: PathBuf,
    /// Clash Verge Rev 数据目录。
    pub clash_verge_directory: PathBuf,
    /// Clash Verge Rev Service 模式的命名管道名；为 `None` 时表示 Service 模式不可用。
    pub clash_verge_service_pipe: Option<String>,
}

impl Default for ClashConfigDiscovery {
    fn default() -> Self {
        Self {
            fl_clash_directory: default_fl_clash_directory(),
            clash_verge_directory: default_clash_verge_directory(),
            clash_verge_service_pipe: None,
        }
    }
}

impl ClashConfigDiscovery {
    /// 用指定的数据目录构造；Service 模式的管道名需要调用方显式提供。
    pub fn new(
        fl_clash_directory: impl Into<PathBuf>,
        clash_verge_directory: impl Into<PathBuf>,
        clash_verge_service_pipe: Option<String>,
    ) -> Self {
        Self {
            fl_clash_directory: fl_clash_directory.into(),
            clash_verge_directory: clash_verge_directory.into(),
            clash_verge_service_pipe,
        }
    }

    /// 发现本机所有已配置的 Clash 客户端；结果中的 `detected_clients` 列出全部检测到的
    /// 客户端（对应 Swift `discoverAll`）。
    pub fn discover_all(&self) -> Vec<ControllerEndpoint> {
        let fl = self.discover_fl_clash();
        let verge = self.discover_clash_verge();
        let mut detected: Vec<AccessMode> = Vec::new();
        if fl.is_some() {
            detected.push(AccessMode::FlClashController);
        }
        if verge.is_some() {
            detected.push(AccessMode::VergeController);
        }

        let mut results = Vec::new();
        for mut endpoint in fl.into_iter().chain(verge) {
            endpoint.result.detected_clients = detected.clone();
            results.push(endpoint);
        }
        results
    }

    /// 按偏好顺序发现单个客户端：先匹配 `preferred_mode`，其次优先正在运行且处于 Service
    /// 模式的客户端，再其次任意正在运行的客户端，再其次处于 Service 模式的 Clash Verge Rev，
    /// 最后取第一个可用的客户端（对应 Swift `discover(preferredMode:runningClients:)`）。
    pub fn discover(
        &self,
        preferred_mode: Option<AccessMode>,
        running_clients: &[AccessMode],
    ) -> Option<ControllerEndpoint> {
        let all = self.discover_all();
        if let Some(preferred) = preferred_mode {
            if let Some(matched) = all.iter().find(|endpoint| endpoint.result.access_mode == preferred) {
                return Some(matched.clone());
            }
        }
        if !running_clients.is_empty() {
            if let Some(running_service) = all.iter().find(|endpoint| {
                running_clients.contains(&endpoint.result.access_mode) && endpoint.result.is_service_mode
            }) {
                return Some(running_service.clone());
            }
            if let Some(running_any) = all
                .iter()
                .find(|endpoint| running_clients.contains(&endpoint.result.access_mode))
            {
                return Some(running_any.clone());
            }
        }
        if let Some(service_verge) = all.iter().find(|endpoint| {
            endpoint.result.access_mode == AccessMode::VergeController && endpoint.result.is_service_mode
        }) {
            return Some(service_verge.clone());
        }
        all.into_iter().next()
    }

    /// 探测 FlClash 的配置：读取 `<数据目录>\config.yaml` 的 `external-controller` 与
    /// `secret`（对应 Swift `discoverFlClash`）。
    ///
    /// Windows 上 FlClash 没有 Unix Socket 控制通道，所以这里只使用回环 HTTP 地址。
    /// `config.yaml` 不存在或无法读取时返回 `None`。
    pub fn discover_fl_clash(&self) -> Option<ControllerEndpoint> {
        let config_path = self.fl_clash_directory.join("config.yaml");
        let content = std::fs::read_to_string(&config_path).ok()?;

        let secret = parse_top_level_yaml_value("secret", &content).unwrap_or_default();
        let active_profile = self.find_fl_clash_active_profile();

        let api_url = match parse_top_level_yaml_value("external-controller", &content) {
            Some(raw) if !raw.is_empty() => {
                let normalized = normalize_controller_address(&raw);
                if ClashEndpoint::parse(&normalized).is_err() {
                    return None;
                }
                normalized
            }
            _ => String::from("http://127.0.0.1:9090"),
        };

        Some(ControllerEndpoint {
            result: ClashDiscoveryResult {
                access_mode: AccessMode::FlClashController,
                api_url,
                secret,
                config_path: config_path.to_string_lossy().into_owned(),
                active_profile_path: active_profile,
                is_service_mode: false,
                detected_clients: vec![AccessMode::FlClashController],
            },
            pipe: None,
        })
    }

    /// 探测 Clash Verge Rev 的配置，返回优先级最高的候选（对应 Swift
    /// `discoverClashVerge`）。
    pub fn discover_clash_verge(&self) -> Option<ControllerEndpoint> {
        self.discover_clash_verge_candidates().into_iter().next()
    }

    /// 返回指定客户端接入模式的全部合法候选控制端点，按活跃度与优先级排序；用于在同一
    /// 客户端内重连时不误切到其他客户端（对应 Swift `discoverCandidates(for:)`）。
    pub fn discover_candidates(&self, access_mode: AccessMode) -> Vec<ControllerEndpoint> {
        match access_mode {
            AccessMode::FlClashController => self.discover_fl_clash_candidates(),
            AccessMode::VergeController => self.discover_clash_verge_candidates(),
            AccessMode::StandaloneCore => Vec::new(),
        }
    }

    /// 实时从客户端配置读取 API Secret，不缓存（对应 Swift `readSecret(for:)`）。
    pub fn read_secret(&self, access_mode: AccessMode) -> String {
        match access_mode {
            AccessMode::FlClashController => {
                self.discover_fl_clash().map(|endpoint| endpoint.result.secret).unwrap_or_default()
            }
            AccessMode::VergeController => self
                .discover_clash_verge()
                .map(|endpoint| endpoint.result.secret)
                .unwrap_or_default(),
            AccessMode::StandaloneCore => String::new(),
        }
    }

    /// 当 mihomo `/configs` 响应没有 `dns` 对象时，回退读取磁盘配置中的 DNS 关键项
    /// （`respect-rules`、`ipv6`）（对应 Swift `readDNSConfig(for:)`）。
    pub fn read_dns_config(&self, access_mode: AccessMode) -> Option<ClashDNSConfig> {
        match access_mode {
            AccessMode::FlClashController => {
                let content = std::fs::read_to_string(self.fl_clash_directory.join("config.yaml")).ok()?;
                parse_dns_config(&content, false)
            }
            AccessMode::VergeController => {
                // Clash Verge Rev 合并运行时 clash-verge.yaml 与独立的 dns_config.yaml。
                let runtime_dns = std::fs::read_to_string(self.clash_verge_directory.join("clash-verge.yaml"))
                    .ok()
                    .and_then(|content| parse_dns_config(&content, false));
                let flat_dns = std::fs::read_to_string(self.clash_verge_directory.join("dns_config.yaml"))
                    .ok()
                    .and_then(|content| parse_dns_config(&content, true));
                if runtime_dns.is_none() && flat_dns.is_none() {
                    return None;
                }
                Some(ClashDNSConfig {
                    enable: runtime_dns.as_ref().and_then(|dns| dns.enable).or_else(|| flat_dns.as_ref().and_then(|dns| dns.enable)),
                    ipv6: runtime_dns.as_ref().and_then(|dns| dns.ipv6).or_else(|| flat_dns.as_ref().and_then(|dns| dns.ipv6)),
                    respect_rules: runtime_dns.as_ref().and_then(|dns| dns.respect_rules).or_else(|| flat_dns.as_ref().and_then(|dns| dns.respect_rules)),
                    ..ClashDNSConfig::default()
                })
            }
            AccessMode::StandaloneCore => None,
        }
    }

    /// FlClash 的全部候选控制端点（对应 Swift `discoverFlClashCandidates`）。
    fn discover_fl_clash_candidates(&self) -> Vec<ControllerEndpoint> {
        self.discover_fl_clash().into_iter().collect()
    }

    /// Clash Verge Rev 的全部候选控制端点，按优先级排序（对应 Swift
    /// `discoverClashVergeCandidates`）。
    ///
    /// 1. Service 模式的命名管道（已提供管道名时优先级最高）。
    /// 2. 配置文件里 `external-controller-pipe` 记录的命名管道。
    /// 3. 回环 HTTP 的 `external-controller`。
    /// 4. 兜底地址 `http://127.0.0.1:9097`。
    fn discover_clash_verge_candidates(&self) -> Vec<ControllerEndpoint> {
        let dir = &self.clash_verge_directory;
        let runtime_path = dir.join("clash-verge.yaml");
        let verge_path = dir.join("verge.yaml");
        let fallback_path = dir.join("config.yaml");

        let runtime_yaml = std::fs::read_to_string(&runtime_path).ok();
        let verge_yaml = std::fs::read_to_string(&verge_path).ok();
        let fallback_yaml = std::fs::read_to_string(&fallback_path).ok();

        // 目录里既没有配置文件，也没有可用的 Service 管道时，视为未安装。
        if self.clash_verge_service_pipe.is_none()
            && runtime_yaml.is_none()
            && verge_yaml.is_none()
            && fallback_yaml.is_none()
        {
            return Vec::new();
        }

        let secret = first_non_empty([
            runtime_yaml.as_deref().and_then(|yaml| parse_top_level_yaml_value("secret", yaml)),
            verge_yaml.as_deref().and_then(|yaml| parse_top_level_yaml_value("secret", yaml)),
            verge_yaml.as_deref().and_then(|yaml| parse_top_level_yaml_value("clash_secret", yaml)),
            fallback_yaml.as_deref().and_then(|yaml| parse_top_level_yaml_value("secret", yaml)),
        ]);

        let config_path = if runtime_path.exists() {
            runtime_path.clone()
        } else if verge_path.exists() {
            verge_path.clone()
        } else {
            runtime_path.clone()
        };

        let active_profile = self.find_clash_verge_active_profile();

        let mut candidates: Vec<ControllerEndpoint> = Vec::new();
        let mut added_any = false;
        let push = |candidates: &mut Vec<ControllerEndpoint>,
                        added_any: &mut bool,
                        channel: ControllerChannel,
                        is_service_mode: bool| {
            let is_duplicate = candidates.iter().any(|candidate| {
                ControllerChannel::from_endpoint(candidate) == channel
            });
            let api_url = match &channel {
                ControllerChannel::Http { url } => url.clone(),
                ControllerChannel::NamedPipe { .. } => String::from(ControllerEndpoint::PIPE_ENDPOINT_URL),
            };
            if api_url.is_empty() || is_duplicate {
                return;
            }
            candidates.push(ControllerEndpoint {
                pipe: match &channel {
                    ControllerChannel::Http { .. } => None,
                    ControllerChannel::NamedPipe { pipe } => Some(pipe.clone()),
                },
                result: ClashDiscoveryResult {
                access_mode: AccessMode::VergeController,
                api_url,
                secret: secret.clone().unwrap_or_default(),
                config_path: config_path.to_string_lossy().into_owned(),
                active_profile_path: active_profile.clone(),
                is_service_mode,
                detected_clients: vec![AccessMode::VergeController],
                },
            });
            *added_any = true;
        };

        // 1. Service 模式的命名管道。
        if let Some(pipe) = &self.clash_verge_service_pipe {
            push(
                &mut candidates,
                &mut added_any,
                ControllerChannel::NamedPipe {
                    pipe: pipe.clone(),
                },
                true,
            );
        }

        // 2. 配置文件里记录的命名管道（Sidecar 模式）。
        let pipe_from_config = first_non_empty([
            runtime_yaml
                .as_deref()
                .and_then(|yaml| parse_top_level_yaml_value("external-controller-pipe", yaml)),
            fallback_yaml
                .as_deref()
                .and_then(|yaml| parse_top_level_yaml_value("external-controller-pipe", yaml)),
        ]);
        if let Some(pipe) = pipe_from_config {
            push(
                &mut candidates,
                &mut added_any,
                ControllerChannel::NamedPipe { pipe },
                false,
            );
        }

        // 3. 回环 HTTP：尊重 clash-verge.yaml 中显式置空的 `external-controller: ''` 与
        //    verge.yaml 中的 `enable_external_controller: false`，避免在控制口关闭时
        //    误用旧的 config.yaml 里的地址。
        let runtime_controller = runtime_yaml
            .as_deref()
            .and_then(|yaml| parse_top_level_yaml_value("external-controller", yaml));
        let verge_tcp_disabled = verge_yaml
            .as_deref()
            .and_then(|yaml| parse_top_level_yaml_value("enable_external_controller", yaml))
            .and_then(|value| parse_yaml_bool(&value))
            == Some(false);
        let active_controller = if runtime_controller.is_some() {
            // clash-verge.yaml 里显式存在该键：非空即生效，显式置空则不回退。
            runtime_controller.filter(|value| !value.is_empty())
        } else if verge_tcp_disabled {
            None
        } else {
            first_non_empty([
                verge_yaml
                    .as_deref()
                    .and_then(|yaml| parse_top_level_yaml_value("external-controller", yaml)),
                fallback_yaml
                    .as_deref()
                    .and_then(|yaml| parse_top_level_yaml_value("external-controller", yaml)),
            ])
        };
        if let Some(controller) = active_controller {
            let normalized = normalize_controller_address(&controller);
            if ClashEndpoint::parse(&normalized).is_ok() {
                push(
                    &mut candidates,
                    &mut added_any,
                    ControllerChannel::Http { url: normalized },
                    false,
                );
            }
        }

        // 4. 兜底：兼容只有 config.yaml 的旧版本安装。
        if !added_any {
            push(
                &mut candidates,
                &mut added_any,
                ControllerChannel::Http {
                    url: String::from("http://127.0.0.1:9097"),
                },
                false,
            );
        }

        candidates
    }

    /// 在 `<数据目录>\profiles\` 下找出最近修改的 YAML 文件，作为 FlClash 当前活动的
    /// profile（对应 Swift `findFlClashActiveProfile`）。
    fn find_fl_clash_active_profile(&self) -> Option<String> {
        let profiles_dir = self.fl_clash_directory.join("profiles");
        let mut newest: Option<(std::time::SystemTime, PathBuf)> = None;
        for entry in std::fs::read_dir(&profiles_dir).ok()?.flatten() {
            let path = entry.path();
            let ext = path
                .extension()
                .map(|ext| ext.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            if ext != "yaml" && ext != "yml" {
                continue;
            }
            let modified = entry
                .metadata()
                .and_then(|metadata| metadata.modified())
                .unwrap_or(std::time::UNIX_EPOCH);
            if newest.as_ref().is_none_or(|(newest_time, _)| modified > *newest_time) {
                newest = Some((modified, path));
            }
        }
        newest.map(|(_, path)| path.to_string_lossy().into_owned())
    }

    /// 从 `<数据目录>\profiles.yaml` 的 `current` 字段找出 Clash Verge Rev 当前活动的
    /// profile（对应 Swift `findClashVergeActiveProfile`）。
    fn find_clash_verge_active_profile(&self) -> Option<String> {
        let content =
            std::fs::read_to_string(self.clash_verge_directory.join("profiles.yaml")).ok()?;
        let current_uid = parse_top_level_yaml_value("current", &content)?;
        if current_uid.is_empty() {
            return None;
        }
        let candidate = self
            .clash_verge_directory
            .join("profiles")
            .join(format!("{current_uid}.yaml"));
        candidate.exists().then(|| candidate.to_string_lossy().into_owned())
    }
}

// ---------------------------------------------------------------------------
// YAML parsing helpers shared with the patchers
// ---------------------------------------------------------------------------

/// 返回第一个存在且非空的值。
fn first_non_empty<const N: usize>(candidates: [Option<String>; N]) -> Option<String> {
    candidates
        .into_iter()
        .flatten()
        .find(|value| !value.is_empty())
}

/// 规范化 `external-controller` 地址：把 `:9090` 简写展开为 `http://127.0.0.1:9090`，
/// 没有Scheme的地址补上 `http://`（对应 Swift `normalizeControllerAddress`）。
///
/// Windows 上没有 Unix Socket，所以以 `/` 开头的值不具特殊含义，按普通地址处理。
pub fn normalize_controller_address(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with("unix://") || trimmed.starts_with(r"\\.\pipe\") || trimmed.starts_with(r"\\.\PIPE\") {
        return trimmed.to_string();
    }
    if let Some(port) = trimmed.strip_prefix(':') {
        return format!("http://127.0.0.1:{port}");
    }
    if trimmed.contains("://") {
        return trimmed.to_string();
    }
    format!("http://{trimmed}")
}

/// 从 YAML 顶层（0 缩进）提取指定标量键的值，处理单引号、双引号、无引号与行尾注释（对应
/// Swift `parseTopLevelYAMLValue`）。
pub fn parse_top_level_yaml_value(key: &str, yaml: &str) -> Option<String> {
    for raw_line in yaml.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        // 只匹配 0 缩进的顶层键。
        let first = line.chars().next()?;
        if matches!(first, ' ' | '\t' | '#' | '-') {
            continue;
        }
        let Some((raw_key, after)) = line.split_once(':') else {
            continue;
        };
        if strip_matching_quotes(raw_key.trim()) != key {
            continue;
        }
        return Some(parse_yaml_scalar_value(after));
    }
    None
}

/// 解析单行 YAML 标量值（对应 Swift `parseYAMLScalarValue`）。
pub fn parse_yaml_scalar_value(raw: &str) -> String {
    crate::clash::flclash_patcher::parse_yaml_scalar_value(raw)
}

/// 把 YAML 布尔值解析为 `bool`（对应 Swift `parseYAMLBool`）。
pub fn parse_yaml_bool(raw: &str) -> Option<bool> {
    match parse_yaml_scalar_value(raw).to_lowercase().as_str() {
        "true" | "yes" | "on" => Some(true),
        "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// 去掉包裹整段值的一对引号（对应 Swift `stripMatchingQuotes`）。
pub(crate) fn strip_matching_quotes(value: &str) -> String {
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

/// 从 YAML 文本解析 `dns` 节（或扁平的 `dns_config.yaml`）中的 `enable` / `ipv6` /
/// `respect-rules`（对应 Swift `parseDNSConfig(fromYAML:isFlatDNSConfig:)`）。
///
/// 三个字段都读取不到时返回 `None`。
pub fn parse_dns_config(yaml: &str, is_flat_dns_config: bool) -> Option<ClashDNSConfig> {
    let lines: Vec<&str> = yaml
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .collect();

    let mut enable: Option<bool> = None;
    let mut ipv6: Option<bool> = None;
    let mut respect_rules: Option<bool> = None;

    // 查找顶层 `dns:` 节。
    let dns_section_start = lines.iter().position(|line| {
        if line.is_empty() {
            return false;
        }
        let first = line.chars().next();
        if first.is_some_and(|ch| matches!(ch, ' ' | '\t' | '#' | '-')) {
            return false;
        }
        line.split_once(':')
            .is_some_and(|(key, _)| strip_matching_quotes(key.trim()) == "dns")
    });

    if let Some(start) = dns_section_start {
        let mut child_indent: Option<usize> = None;
        for line in lines.iter().skip(start + 1) {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let indent = line.chars().take_while(|ch| *ch == ' ' || *ch == '\t').count();
            if indent == 0 {
                break;
            }
            let child_indent = *child_indent.get_or_insert(indent);
            if indent != child_indent || trimmed.starts_with('-') {
                continue;
            }
            let Some((key, raw_value)) = trimmed.split_once(':') else {
                continue;
            };
            let Some(bool_value) = parse_yaml_bool(raw_value) else {
                continue;
            };
            match strip_matching_quotes(key.trim()).as_str() {
                "enable" => enable = Some(bool_value),
                "ipv6" => ipv6 = Some(bool_value),
                "respect-rules" => respect_rules = Some(bool_value),
                _ => {}
            }
        }
    } else if is_flat_dns_config {
        for line in &lines {
            if line.is_empty() {
                continue;
            }
            let first = line.chars().next();
            if first.is_some_and(|ch| matches!(ch, ' ' | '\t' | '#' | '-')) {
                continue;
            }
            let Some((key, raw_value)) = line.split_once(':') else {
                continue;
            };
            let Some(bool_value) = parse_yaml_bool(raw_value) else {
                continue;
            };
            match strip_matching_quotes(key.trim()).as_str() {
                "enable" => enable = Some(bool_value),
                "ipv6" => ipv6 = Some(bool_value),
                "respect-rules" => respect_rules = Some(bool_value),
                _ => {}
            }
        }
    }

    if enable.is_none() && ipv6.is_none() && respect_rules.is_none() {
        return None;
    }
    Some(ClashDNSConfig {
        enable,
        ipv6,
        respect_rules,
        ..ClashDNSConfig::default()
    })
}

/// 候选端点的两种连接方式，仅在组装候选列表时使用。
#[derive(Debug, Clone, PartialEq, Eq)]
enum ControllerChannel {
    Http { url: String },
    NamedPipe { pipe: String },
}

impl ControllerChannel {
    fn from_endpoint(endpoint: &ControllerEndpoint) -> Self {
        match &endpoint.pipe {
            Some(pipe) => Self::NamedPipe { pipe: pipe.clone() },
            None => Self::Http {
                url: endpoint.result.api_url.clone(),
            },
        }
    }
}

/// 发现的一个控制端点：共享模型 [`ClashDiscoveryResult`]，加上该端点在 Windows 上使用的
/// 命名管道名（仅命名管道端点有）。
///
/// [`ClashDiscoveryResult`] 是与其他任务共享的模型，本模块不修改它。Windows 命名管道的
/// 管道名无法通过 [`ClashEndpoint::parse`] 的校验，所以放在这个包装类型里，而不是写进
/// `api_url`。命名管道端点的 `api_url` 固定为 [`ControllerEndpoint::PIPE_ENDPOINT_URL`]。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControllerEndpoint {
    pub result: ClashDiscoveryResult,
    /// Windows 命名管道名，例如 `\\.\pipe\verge-mihomo-sidecar-release-<owner_key>`；
    /// 回环 HTTP 端点为 `None`。
    pub pipe: Option<String>,
}

impl ControllerEndpoint {
    /// 命名管道端点使用的回环地址。管道由 [`api_client::NamedPipeTransport`] 的管道名决定，
    /// 这个地址只用于通过 [`ClashEndpoint::parse`] 的回环校验。
    pub const PIPE_ENDPOINT_URL: &'static str = "http://127.0.0.1";

    /// 是否通过 Service 模式连接。
    pub fn is_service_mode(&self) -> bool {
        self.result.is_service_mode
    }

    /// 是否为命名管道端点。
    pub fn is_named_pipe(&self) -> bool {
        self.pipe.is_some()
    }

    /// 为这个端点构造客户端。命名管道端点使用 [`api_client::NamedPipeTransport`]，其余使用
    /// 回环 HTTP 传输层。
    ///
    /// 在非 Windows 平台上，命名管道端点返回 [`crate::models::ClashAPIError::NetworkError`]。
    pub fn make_client(
        &self,
        timeout: std::time::Duration,
    ) -> Result<api_client::ClashAPIClient, crate::models::ClashAPIError> {
        let url = match &self.pipe {
            Some(_) => String::from(Self::PIPE_ENDPOINT_URL),
            None => self.result.api_url.clone(),
        };
        let endpoint = ClashEndpoint::parse(&url)?;
        #[cfg(windows)]
        if let Some(pipe) = &self.pipe {
            return api_client::ClashAPIClient::with_transport(
                &endpoint,
                &self.result.secret,
                timeout,
                std::sync::Arc::new(api_client::NamedPipeTransport::new(pipe.clone())),
            );
        }
        #[cfg(not(windows))]
        if self.pipe.is_some() {
            return Err(api_client::unix_socket_unsupported_error());
        }
        api_client::ClashAPIClient::new(&endpoint, &self.result.secret, timeout)
    }
}
