//! 从出口 IP 服务的响应体中提取 IP 地址（纯函数，可在 macOS 上测试）。
//!
//! 与 Swift `EgressProbeCLI.extractIP` 一致：先尝试解析 `{"ip": "..."}` JSON，再退化为
//! 逐行扫描文本，返回第一个合法的 IPv4/IPv6 地址。

use std::net::IpAddr;

/// 提取响应体中的 IP；找不到合法 IP 返回 `None`。
pub fn extract_ip(body: &str) -> Option<String> {
    // 1. JSON `{"ip": "..."}` 形式（ipify）。
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(body) {
        if let Some(ip) = value.get("ip").and_then(|v| v.as_str()) {
            let trimmed = ip.trim();
            if is_valid_ip(trimmed) {
                return Some(trimmed.to_string());
            }
        }
    }
    // 2. 逐行文本（ifconfig.me/ip、icanhazip.com 返回纯文本 IP）。
    for line in body.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() && is_valid_ip(trimmed) {
            return Some(trimmed.to_string());
        }
    }
    None
}

/// 是否为合法 IP（IPv4 或 IPv6）。
pub fn is_valid_ip(candidate: &str) -> bool {
    candidate.parse::<IpAddr>().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_from_json_body() {
        assert_eq!(extract_ip(r#"{"ip":"203.0.113.7"}"#), Some("203.0.113.7".to_string()));
        assert_eq!(extract_ip("{\"ip\": \"2001:db8::1\"}"), Some("2001:db8::1".to_string()));
    }

    #[test]
    fn extracts_from_plain_text_with_noise() {
        assert_eq!(extract_ip("203.0.113.9\n"), Some("203.0.113.9".to_string()));
        assert_eq!(extract_ip("\n  something\n198.51.100.4\n"), Some("198.51.100.4".to_string()));
    }

    #[test]
    fn json_with_invalid_ip_falls_back_to_scan() {
        // ip 字段不是合法地址，但正文另一行有合法地址。
        assert_eq!(extract_ip("{\"ip\":\"n/a\"}\n198.51.100.5"), Some("198.51.100.5".to_string()));
    }

    #[test]
    fn returns_none_when_no_valid_ip() {
        assert_eq!(extract_ip("not an ip"), None);
        assert_eq!(extract_ip(""), None);
        assert_eq!(extract_ip("999.1.1.1"), None);
    }

    #[test]
    fn ip_validation() {
        assert!(is_valid_ip("1.1.1.1"));
        assert!(is_valid_ip("::1"));
        assert!(!is_valid_ip("1.1.1"));
        assert!(!is_valid_ip("hello"));
    }
}
