//! 探针的 JSON 输出格式（对应 Swift `ProbeOutput`）。
//!
//! 固定四个键：`ip`（string|null）、`endpoint`（string）、`latencyMs`（int）、`error`（string|null）。
//! 与 Swift 版一致：失败时 `ip` 与 `error` 显式输出 `null`。`serde_json` 默认不转义 `/`，
//! 与 Swift 的 `.withoutEscapingSlashes` 输出一致。

use serde::Serialize;

use crate::runner::ProbeOutcome;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProbeOutput {
    pub ip: Option<String>,
    pub endpoint: String,
    #[serde(rename = "latencyMs")]
    pub latency_ms: u64,
    pub error: Option<String>,
}

impl ProbeOutput {
    /// 序列化为单行 JSON；极少数情况下序列化失败时回退到一个合法的最小 JSON。
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| {
            String::from("{\"ip\":null,\"endpoint\":\"\",\"latencyMs\":0,\"error\":\"Failed to encode probe output\"}")
        })
    }
}

impl From<ProbeOutcome> for ProbeOutput {
    fn from(outcome: ProbeOutcome) -> Self {
        Self {
            ip: outcome.ip,
            endpoint: outcome.endpoint,
            latency_ms: outcome.latency_ms,
            error: outcome.error,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn success_json_shape() {
        let output = ProbeOutput {
            ip: Some("203.0.113.7".into()),
            endpoint: "https://api.ipify.org?format=json".into(),
            latency_ms: 42,
            error: None,
        };
        let json = output.to_json();
        assert_eq!(
            json,
            r#"{"ip":"203.0.113.7","endpoint":"https://api.ipify.org?format=json","latencyMs":42,"error":null}"#
        );
        // 斜杠不被转义。
        assert!(!json.contains("\\/"));
    }

    #[test]
    fn failure_json_has_null_ip() {
        let output = ProbeOutput {
            ip: None,
            endpoint: "https://icanhazip.com".into(),
            latency_ms: 5,
            error: Some("HTTP 500".into()),
        };
        let json = output.to_json();
        assert!(json.starts_with("{\"ip\":null,"));
        assert!(json.contains("\"latencyMs\":5"));
        assert!(json.contains("\"error\":\"HTTP 500\""));
    }

    #[test]
    fn from_outcome() {
        let outcome = ProbeOutcome {
            ip: Some("1.1.1.1".into()),
            endpoint: "e".into(),
            latency_ms: 7,
            error: None,
        };
        let output = ProbeOutput::from(outcome);
        assert_eq!(output.latency_ms, 7);
        assert_eq!(output.ip.as_deref(), Some("1.1.1.1"));
    }
}
