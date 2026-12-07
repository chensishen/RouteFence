//! 命令行参数解析（纯函数，可在 macOS 上测试）。
//!
//! 与 Swift 版 `EgressProbe/main.swift` 的 `parseArguments` 保持一致：
//! - `--endpoint <url>` 与 `--endpoint=<url>` 可重复，给出则替换默认列表；
//! - `--timeout <secs>` 与 `--timeout=<secs>`，钳制到 0.5–60 秒，非法值保持默认；
//! - 未知参数忽略（与 Swift 版一致）。
//!
//! 额外新增 `--proxy <host:port>`：让探针经 mihomo 混合代理端口（HTTP 代理）访问出口 IP 服务。
//! 未指定时不使用系统代理（直连），确保探针反映真实出口路径。

use std::time::Duration;

use crate::url::normalize_proxy;

/// 与 Swift 版相同的默认出口 IP 服务列表与回退顺序。
pub const DEFAULT_ENDPOINTS: [&str; 3] = [
    "https://api.ipify.org?format=json",
    "https://ifconfig.me/ip",
    "https://icanhazip.com",
];

/// 默认超时（秒）。
pub const DEFAULT_TIMEOUT_SECS: f64 = 5.0;
/// 超时下限/上限（秒），与 Swift 版 `min(max(parsed, 0.5), 60.0)` 一致。
pub const MIN_TIMEOUT_SECS: f64 = 0.5;
pub const MAX_TIMEOUT_SECS: f64 = 60.0;

/// 解析后的配置。
#[derive(Debug, Clone, PartialEq)]
pub struct CliConfig {
    pub endpoints: Vec<String>,
    pub timeout: Duration,
    pub proxy: Option<String>,
    pub help: bool,
    pub version: bool,
}

impl CliConfig {
    fn defaults() -> Self {
        Self {
            endpoints: DEFAULT_ENDPOINTS.iter().map(|s| s.to_string()).collect(),
            timeout: Duration::from_secs_f64(DEFAULT_TIMEOUT_SECS),
            proxy: None,
            help: false,
            version: false,
        }
    }
}

/// 解析 `args`（不含程序名）。
pub fn parse(args: &[String]) -> Result<CliConfig, String> {
    let mut config = CliConfig::defaults();
    let mut custom_endpoints: Vec<String> = Vec::new();
    let mut timeout_secs = DEFAULT_TIMEOUT_SECS;

    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if let Some(value) = arg.strip_prefix("--endpoint=") {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                custom_endpoints.push(trimmed.to_string());
            }
            i += 1;
        } else if arg == "--endpoint" {
            if let Some(value) = args.get(i + 1) {
                let trimmed = value.trim();
                if !trimmed.is_empty() {
                    custom_endpoints.push(trimmed.to_string());
                }
            }
            i += 2;
        } else if let Some(value) = arg.strip_prefix("--timeout=") {
            if let Some(parsed) = parse_timeout(value) {
                timeout_secs = parsed;
            }
            i += 1;
        } else if arg == "--timeout" {
            if let Some(value) = args.get(i + 1) {
                if let Some(parsed) = parse_timeout(value) {
                    timeout_secs = parsed;
                }
            }
            i += 2;
        } else if let Some(value) = arg.strip_prefix("--proxy=") {
            config.proxy = Some(normalize_proxy(value)?);
            i += 1;
        } else if arg == "--proxy" {
            let value = args.get(i + 1).ok_or_else(|| "选项 --proxy 缺少取值".to_string())?;
            config.proxy = Some(normalize_proxy(value)?);
            i += 2;
        } else if arg == "--help" || arg == "-h" {
            config.help = true;
            i += 1;
        } else if arg == "--version" || arg == "-V" {
            config.version = true;
            i += 1;
        } else {
            // 未知参数忽略（与 Swift 版一致）。
            i += 1;
        }
    }

    if !custom_endpoints.is_empty() {
        config.endpoints = custom_endpoints;
    }
    config.timeout = Duration::from_secs_f64(timeout_secs.clamp(MIN_TIMEOUT_SECS, MAX_TIMEOUT_SECS));
    Ok(config)
}

fn parse_timeout(value: &str) -> Option<f64> {
    let parsed: f64 = value.trim().parse().ok()?;
    if parsed.is_finite() && parsed > 0.0 {
        Some(parsed.clamp(MIN_TIMEOUT_SECS, MAX_TIMEOUT_SECS))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn defaults_when_no_args() {
        let cfg = parse(&args(&[])).unwrap();
        assert_eq!(cfg.endpoints, DEFAULT_ENDPOINTS.map(String::from).to_vec());
        assert_eq!(cfg.timeout, Duration::from_secs_f64(5.0));
        assert!(cfg.proxy.is_none());
    }

    #[test]
    fn custom_endpoints_replace_defaults_in_order() {
        let cfg = parse(&args(&["--endpoint", "https://a/ip", "--endpoint=https://b/x"])).unwrap();
        assert_eq!(cfg.endpoints, vec!["https://a/ip".to_string(), "https://b/x".to_string()]);
    }

    #[test]
    fn timeout_forms_and_clamping() {
        assert_eq!(parse(&args(&["--timeout", "2.5"])).unwrap().timeout, Duration::from_secs_f64(2.5));
        assert_eq!(parse(&args(&["--timeout=0.1"])).unwrap().timeout, Duration::from_secs_f64(0.5));
        assert_eq!(parse(&args(&["--timeout=999"])).unwrap().timeout, Duration::from_secs_f64(60.0));
        // 非法值保持默认。
        assert_eq!(parse(&args(&["--timeout", "abc"])).unwrap().timeout, Duration::from_secs_f64(5.0));
        assert_eq!(parse(&args(&["--timeout=-1"])).unwrap().timeout, Duration::from_secs_f64(5.0));
    }

    #[test]
    fn proxy_is_normalized() {
        assert_eq!(parse(&args(&["--proxy", "http://127.0.0.1:7890"])).unwrap().proxy.as_deref(), Some("127.0.0.1:7890"));
        assert_eq!(parse(&args(&["--proxy=127.0.0.1:7890"])).unwrap().proxy.as_deref(), Some("127.0.0.1:7890"));
        assert!(parse(&args(&["--proxy", "bad"])).is_err());
    }

    #[test]
    fn help_and_version_flags() {
        assert!(parse(&args(&["--help"])).unwrap().help);
        assert!(parse(&args(&["-V"])).unwrap().version);
    }
}
