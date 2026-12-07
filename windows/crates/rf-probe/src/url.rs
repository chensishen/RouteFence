//! HTTP(S) URL 解析与代理串规范化（纯函数，可在 macOS 上测试）。
//!
//! WinHTTP 需要把 URL 拆成 `(host, port, path)` 并按 scheme 设置 `WINHTTP_FLAG_SECURE`；
//! 这一拆分不依赖任何 Windows API，因此单独成模块并覆盖单元测试。

/// 解析后的 HTTP(S) URL。
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    /// `true` 表示 https（WinHTTP 需设 `WINHTTP_FLAG_SECURE`）。
    pub secure: bool,
    pub host: String,
    pub port: u16,
    /// 以 `/` 开头、含 query 的路径。
    pub path: String,
}

/// 解析 `http://` / `https://` URL。其他 scheme 或不合法输入返回 `Err`。
#[cfg_attr(not(windows), allow(dead_code))]
pub fn parse_http_url(url: &str) -> Result<ParsedUrl, String> {
    let url = url.trim();
    if url.is_empty() {
        return Err("空 URL".into());
    }
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(format!("URL 含控制字符或空白：{url:?}"));
    }
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("URL 缺少 scheme：{url:?}"))?;
    let secure = match scheme.to_ascii_lowercase().as_str() {
        "https" => true,
        "http" => false,
        other => return Err(format!("不支持的 scheme：{other}")),
    };

    // 分离 authority 与 path（没有 `/` 时也可能带 `?query`）。
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => match rest.find('?') {
            Some(idx) => (&rest[..idx], format!("/{}", &rest[idx..])),
            None => (rest, "/".to_string()),
        },
    };
    if authority.is_empty() {
        return Err(format!("URL 缺少主机名：{url:?}"));
    }

    let (host, port) = split_authority(authority, if secure { 443 } else { 80 })?;
    if host.is_empty() {
        return Err(format!("URL 缺少主机名：{url:?}"));
    }
    let path = if path.is_empty() { "/".to_string() } else { path };
    Ok(ParsedUrl { secure, host, port, path })
}

fn split_authority(authority: &str, default_port: u16) -> Result<(String, u16), String> {
    let authority = authority.rsplit('@').next().unwrap_or(authority); // 去掉可能的 userinfo

    // IPv6 字面量：[::1]:8443
    if let Some(inner) = authority.strip_prefix('[') {
        let close = inner
            .find(']')
            .ok_or_else(|| format!("IPv6 主机缺少 ]：{authority}"))?;
        let host = inner[..close].to_string();
        let after = &inner[close + 1..];
        let port = if let Some(port_str) = after.strip_prefix(':') {
            parse_port(port_str)?
        } else if after.is_empty() {
            default_port
        } else {
            return Err(format!("authority 非法：{authority}"));
        };
        return Ok((host, port));
    }

    match authority.rsplit_once(':') {
        Some((host, port_str)) => {
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("authority 端口非法：{authority}"));
            }
            Ok((host.to_string(), parse_port(port_str)?))
        }
        None => Ok((authority.to_string(), default_port)),
    }
}

fn parse_port(value: &str) -> Result<u16, String> {
    value
        .parse::<u16>()
        .map_err(|_| format!("端口非法：{value}"))
}

/// 把代理配置规范化为 WinHTTP 的 `host:port` 形式。
///
/// 接受 `127.0.0.1:7890`、`http://127.0.0.1:7890`、`http://127.0.0.1:7890/`。必须带端口。
/// 空值或非法输入返回 `Err`。
pub fn normalize_proxy(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("代理为空".into());
    }
    let without_scheme = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .or_else(|| trimmed.strip_prefix("HTTP://"))
        .or_else(|| trimmed.strip_prefix("HTTPS://"))
        .unwrap_or(trimmed);
    let without_slash = without_scheme.trim_end_matches('/');
    if without_slash.is_empty() || without_slash.contains('/') {
        return Err(format!("代理非法（应形如 host:port）：{raw:?}"));
    }
    let (host, port) = split_authority(without_slash, 0)?;
    if port == 0 || host.is_empty() {
        return Err(format!("代理必须带端口（host:port）：{raw:?}"));
    }
    Ok(format!("{host}:{port}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_https_and_http() {
        let u = parse_http_url("https://api.ipify.org?format=json").unwrap();
        assert!(u.secure);
        assert_eq!(u.host, "api.ipify.org");
        assert_eq!(u.port, 443);
        assert_eq!(u.path, "/?format=json");

        let u = parse_http_url("http://example.com:8080/a/b").unwrap();
        assert!(!u.secure);
        assert_eq!(u.host, "example.com");
        assert_eq!(u.port, 8080);
        assert_eq!(u.path, "/a/b");

        let u = parse_http_url("https://icanhazip.com").unwrap();
        assert_eq!(u.path, "/");
    }

    #[test]
    fn parses_ipv6_literal() {
        let u = parse_http_url("http://[::1]:9000/x").unwrap();
        assert_eq!(u.host, "::1");
        assert_eq!(u.port, 9000);
    }

    #[test]
    fn rejects_non_http_and_garbage() {
        for bad in ["ftp://x/y", "not a url", "", "http://:80/", "http://host:notaport/"] {
            assert!(parse_http_url(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn normalizes_proxy_forms() {
        assert_eq!(normalize_proxy("127.0.0.1:7890").unwrap(), "127.0.0.1:7890");
        assert_eq!(normalize_proxy("http://127.0.0.1:7890").unwrap(), "127.0.0.1:7890");
        assert_eq!(normalize_proxy("http://127.0.0.1:7890/").unwrap(), "127.0.0.1:7890");
        assert!(normalize_proxy("127.0.0.1").is_err(), "缺少端口应拒绝");
        assert!(normalize_proxy("http://127.0.0.1:7890/path").is_err());
        assert!(normalize_proxy("").is_err());
    }
}
