//! 探针执行逻辑：按顺序尝试各出口 IP 服务，第一个成功即返回（纯逻辑，Transport 可注入）。

use std::time::{Duration, Instant};

use crate::extract;

/// 一次 HTTP 响应。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: String,
    pub latency_ms: u64,
}

/// HTTP 传输层抽象。Windows 上由 WinHTTP 实现；测试注入假实现。
pub trait Transport {
    fn get(&self, url: &str, timeout: Duration) -> Result<HttpResponse, String>;
}

/// 探针结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeOutcome {
    pub ip: Option<String>,
    pub endpoint: String,
    pub latency_ms: u64,
    pub error: Option<String>,
}

impl ProbeOutcome {
    pub fn success(&self) -> bool {
        self.ip.is_some()
    }
}

/// 按顺序探测 `endpoints`，第一个返回合法 IP 的服务即成功。
///
/// 全部失败时返回 `ip = None`、`endpoint = 最后尝试的端点`、`latency_ms = 总耗时`、
/// `error = 最后一个错误`（与 Swift `EgressProbeMain.main` 一致）。
pub fn run(transport: &dyn Transport, endpoints: &[String], timeout: Duration) -> ProbeOutcome {
    let started = Instant::now();
    let mut last_error = String::from("No endpoints configured");
    let mut last_endpoint = endpoints.last().cloned().unwrap_or_default();

    for endpoint in endpoints {
        last_endpoint = endpoint.clone();
        match transport.get(endpoint, timeout) {
            Ok(response) => {
                if (200..300).contains(&response.status) {
                    if let Some(ip) = extract::extract_ip(&response.body) {
                        return ProbeOutcome {
                            ip: Some(ip),
                            endpoint: endpoint.clone(),
                            latency_ms: response.latency_ms,
                            error: None,
                        };
                    }
                    last_error = String::from("Response did not contain a valid IP address");
                } else {
                    last_error = format!("HTTP {}", response.status);
                }
            }
            Err(err) => last_error = err,
        }
    }

    ProbeOutcome {
        ip: None,
        endpoint: last_endpoint,
        latency_ms: started.elapsed().as_millis() as u64,
        error: Some(last_error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeTransport {
        responses: Vec<(String, Result<HttpResponse, String>)>,
    }

    impl FakeTransport {
        fn new(responses: Vec<(&str, Result<HttpResponse, String>)>) -> Self {
            Self {
                responses: responses
                    .into_iter()
                    .map(|(url, r)| (url.to_string(), r))
                    .collect(),
            }
        }
    }

    impl Transport for FakeTransport {
        fn get(&self, url: &str, _timeout: Duration) -> Result<HttpResponse, String> {
            self.responses
                .iter()
                .find(|(u, _)| u == url)
                .map(|(_, r)| r.clone())
                .unwrap_or_else(|| Err("no fake for url".into()))
        }
    }

    fn endpoints(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn ok(body: &str) -> Result<HttpResponse, String> {
        Ok(HttpResponse { status: 200, body: body.into(), latency_ms: 42 })
    }

    #[test]
    fn first_success_wins() {
        let t = FakeTransport::new(vec![
            ("https://a", ok(r#"{"ip":"203.0.113.1"}"#)),
            ("https://b", ok("198.51.100.1")),
        ]);
        let out = run(&t, &endpoints(&["https://a", "https://b"]), Duration::from_secs(5));
        assert_eq!(out.ip.as_deref(), Some("203.0.113.1"));
        assert_eq!(out.endpoint, "https://a");
        assert_eq!(out.latency_ms, 42);
        assert!(out.error.is_none());
    }

    #[test]
    fn falls_through_on_error_and_non_2xx() {
        let t = FakeTransport::new(vec![
            ("https://a", Err("connect refused".into())),
            ("https://b", Ok(HttpResponse { status: 500, body: "".into(), latency_ms: 5 })),
            ("https://c", ok("198.51.100.9")),
        ]);
        let out = run(
            &t,
            &endpoints(&["https://a", "https://b", "https://c"]),
            Duration::from_secs(5),
        );
        assert_eq!(out.ip.as_deref(), Some("198.51.100.9"));
        assert_eq!(out.endpoint, "https://c");
    }

    #[test]
    fn all_fail_reports_last_endpoint_and_error() {
        let t = FakeTransport::new(vec![
            ("https://a", Err("timeout".into())),
            ("https://b", ok("not an ip")),
        ]);
        let out = run(&t, &endpoints(&["https://a", "https://b"]), Duration::from_secs(5));
        assert!(out.ip.is_none());
        assert!(!out.success());
        assert_eq!(out.endpoint, "https://b");
        assert_eq!(out.error.as_deref(), Some("Response did not contain a valid IP address"));
    }

    #[test]
    fn empty_endpoints_reports_no_config() {
        let t = FakeTransport::new(vec![]);
        let out = run(&t, &[], Duration::from_secs(5));
        assert!(out.ip.is_none());
        assert_eq!(out.endpoint, "");
        assert_eq!(out.error.as_deref(), Some("No endpoints configured"));
    }
}
