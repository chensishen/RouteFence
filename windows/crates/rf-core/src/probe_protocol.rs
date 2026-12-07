//! `rf-probe` 出口探针的进程协议约定（命令行参数与 JSON 输出）。
//!
//! `rf-probe` 是一个独立的小可执行程序：它从当前代理线路发出一次 HTTP 请求，读取出口 IP 并
//! 以 JSON 打印到标准输出。本模块只约定**参数与输出格式**，不实现探针本身；探针实现由另一个
//! 任务负责，[`crate::verification::egress_probe_runner`] 负责拉起进程并解析输出。
//!
//! 命令行参数（均为可选）：
//! - `--timeout <秒>`：单次探测超时，十进制秒（如 `5.0`）。缺省为 `5.0`，实现方应将其限制在
//!   `0.5 ..= 60.0`（[`MIN_TIMEOUT_SECONDS`]、[`MAX_TIMEOUT_SECONDS`]）。
//! - `--endpoint <URL>`：探测使用的端点 URL（如 `https://api.ipify.org?format=json`）。缺省时由
//!   探针自行选择默认端点。
//!
//! 标准输出为单行 JSON（UTF-8）：
//! ```json
//! {"ip":"203.0.113.42","endpoint":"https://api.ipify.org?format=json","latencyMs":87,"error":null}
//! ```
//! 字段：
//! - `ip`：探测到的出口 IP，字符串；失败时为 `null`。
//! - `endpoint`：实际使用的端点，字符串；可不填。
//! - `latencyMs`：耗时毫秒，整数；失败时为 `0` 或省略。
//! - `error`：失败原因，字符串；成功时为 `null`。
//!
//! 退出码：成功为 `0`；失败为非 `0`。解析方以 JSON 为准，退出码仅作辅助（即使退出码非 0，
//! 只要 stdout 是合法 JSON 仍按其内容判定，与 Swift 版 `EgressProbeRunner` 一致）。

use serde::{Deserialize, Serialize};

/// 探针默认单次超时（秒）。对应 Swift `EgressProbeRunner` 的 `timeoutSeconds` 默认值。
pub const DEFAULT_TIMEOUT_SECONDS: f64 = 5.0;
/// 超时下限（秒）。
pub const MIN_TIMEOUT_SECONDS: f64 = 0.5;
/// 超时上限（秒）。
pub const MAX_TIMEOUT_SECONDS: f64 = 60.0;

/// 可执行文件名（Windows 带 `.exe` 后缀）。
#[cfg(windows)]
pub const PROBE_EXECUTABLE_NAME: &str = "rf-probe.exe";
/// 可执行文件名（非 Windows 平台）。
#[cfg(not(windows))]
pub const PROBE_EXECUTABLE_NAME: &str = "rf-probe";

/// 解析/构造参数时的错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeProtocolError {
    /// `--timeout` 缺少取值或取值无法解析为数字。
    InvalidTimeout(String),
    /// `--endpoint` 缺少取值。
    MissingEndpointValue,
    /// 出现未知参数。
    UnknownArgument(String),
}

impl std::fmt::Display for ProbeProtocolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidTimeout(value) => write!(f, "无效的 --timeout 取值：{value}"),
            Self::MissingEndpointValue => f.write_str("--endpoint 缺少取值"),
            Self::UnknownArgument(arg) => write!(f, "未知参数：{arg}"),
        }
    }
}

impl std::error::Error for ProbeProtocolError {}

/// 探针命令行参数（对应 Swift `EgressProbeRunner` 构造的参数数组）。
#[derive(Debug, Clone, PartialEq)]
pub struct ProbeArgs {
    /// 单次探测超时（秒），应已限制在 [`MIN_TIMEOUT_SECONDS`]..=[`MAX_TIMEOUT_SECONDS`]。
    pub timeout_seconds: f64,
    /// 探测端点；`None` 表示由探针自行选择默认端点。
    pub endpoint: Option<String>,
}

impl ProbeArgs {
    /// 构造参数，并把超时限制在合法区间。空白的 `endpoint` 视同未提供。
    pub fn new(timeout_seconds: f64, endpoint: Option<String>) -> Self {
        let clamped = timeout_seconds.clamp(MIN_TIMEOUT_SECONDS, MAX_TIMEOUT_SECONDS);
        let endpoint = endpoint
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        Self {
            timeout_seconds: clamped,
            endpoint,
        }
    }

    /// 生成传给 `rf-probe` 的命令行参数（不含可执行文件名本身）。
    ///
    /// 与 Swift 版一致：超时用一位小数（`String(format: "%.1f")`）；端点空白时不追加。
    pub fn to_cli_args(&self) -> Vec<String> {
        let mut args = vec![String::from("--timeout"), format!("{:.1}", self.timeout_seconds)];
        if let Some(endpoint) = &self.endpoint {
            if !endpoint.is_empty() {
                args.push(String::from("--endpoint"));
                args.push(endpoint.clone());
            }
        }
        args
    }

    /// 从命令行参数解析（供 `rf-probe` 自身使用）。参数不含程序名。
    pub fn parse<I, S>(args: I) -> Result<Self, ProbeProtocolError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let args: Vec<String> = args.into_iter().map(Into::into).collect();
        let mut timeout_seconds = DEFAULT_TIMEOUT_SECONDS;
        let mut endpoint: Option<String> = None;
        let mut index = 0;
        while index < args.len() {
            match args[index].as_str() {
                "--timeout" => {
                    let value = args
                        .get(index + 1)
                        .ok_or_else(|| ProbeProtocolError::InvalidTimeout(String::new()))?;
                    timeout_seconds = value
                        .parse::<f64>()
                        .map_err(|_| ProbeProtocolError::InvalidTimeout(value.clone()))?;
                    index += 2;
                }
                "--endpoint" => {
                    let value = args
                        .get(index + 1)
                        .ok_or(ProbeProtocolError::MissingEndpointValue)?;
                    endpoint = Some(value.clone());
                    index += 2;
                }
                other => return Err(ProbeProtocolError::UnknownArgument(other.to_string())),
            }
        }
        Ok(Self::new(timeout_seconds, endpoint))
    }
}

/// 探针输出的 JSON 负载（对应 Swift `EgressProbeRunner.RawProbePayload`）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeOutput {
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(rename = "latencyMs", default)]
    pub latency_ms: Option<i64>,
    #[serde(default)]
    pub error: Option<String>,
}

impl ProbeOutput {
    /// 解析探针标准输出的 JSON 文本。
    pub fn from_json(text: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(text)
    }

    /// 序列化为 JSON 文本（探针实现方打印输出时使用）。
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| String::from("{}"))
    }
}
