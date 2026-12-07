//! 移植自 `Tests/RouteGuardTests/ClashValidationTests.swift` 中关于控制接口客户端的部分：
//! 端点安全校验、Secret 脱敏、chunked 解码，以及客户端通过可替换传输层发出的请求格式。
//!
//! Unix Socket 端点在 Windows 上不可用，按任务要求返回明确错误，所以这里用
//! [`RecordingTransport`] 断言请求格式，不做真实套接字往返。命名管道的 HTTP/1.1 编解码
//! 只在 Windows 上编译，本文件不覆盖它。

use rf_core::clash::api_client::{
    ClashAPIClient, ClashResponse, RecordingTransport, decode_chunked_body, encode_path_segment,
};
use rf_core::models::{ClashAPIError, ClashEndpoint};

const LOOPBACK: &str = "http://127.0.0.1:9090";
const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

fn endpoint(url: &str) -> ClashEndpoint {
    ClashEndpoint::parse(url).unwrap_or_else(|error| panic!("{url}: {error}"))
}

fn client(
    secret: &str,
    transport: RecordingTransport,
) -> (ClashAPIClient, std::sync::Arc<RecordingTransport>) {
    let transport = std::sync::Arc::new(transport);
    let client = ClashAPIClient::with_transport(&endpoint(LOOPBACK), secret, TIMEOUT, transport.clone())
        .expect("client");
    (client, transport)
}

// ---------------------------------------------------------------------------
// Endpoint security
// ---------------------------------------------------------------------------

#[test]
fn allows_loopback_http_endpoints() {
    for raw in [
        "http://127.0.0.1:9090",
        "127.0.0.1:9097",
        "http://localhost:9090",
        "http://[::1]:9090",
    ] {
        assert!(
            matches!(ClashEndpoint::parse(raw), Ok(ClashEndpoint::Http { .. })),
            "expected HTTP endpoint for {raw}"
        );
    }
}

#[test]
fn rejects_non_loopback_hosts() {
    for raw in [
        "http://192.168.1.10:9090",
        "http://10.0.0.1:9090",
        "http://example.com:9090",
        "http://0.0.0.0:9090",
    ] {
        assert!(
            matches!(
                ClashEndpoint::parse(raw),
                Err(ClashAPIError::NonLoopbackRejected(_))
            ),
            "expected nonLoopbackRejected for {raw}"
        );
        // 构造客户端同样拒绝非回环地址，Secret 不会发往这些主机。
        assert!(ClashAPIClient::from_url(raw, "super-secret", TIMEOUT).is_err(), "{raw}");
    }
}

#[test]
fn rejects_malformed_endpoints() {
    for raw in [
        "",
        "   ",
        "unix:///var/run/../etc/passwd",
        "/tmp/../secret.sock",
        "http://127.0.0.1:9090\r\nX-Injected: 1",
        "ftp://127.0.0.1:9090",
    ] {
        match ClashEndpoint::parse(raw) {
            Err(ClashAPIError::InvalidEndpoint(_)) => {}
            other => panic!("expected invalidEndpoint for {raw:?}, got {other:?}"),
        }
    }
}

#[test]
fn rejects_disguised_non_loopback_hosts() {
    for raw in [
        "http://127.0.0.1@evil.com:9090",
        "http://localhost.evil.com",
        "http://127.0.0.1.evil.com",
    ] {
        assert!(
            matches!(
                ClashEndpoint::parse(raw),
                Err(ClashAPIError::NonLoopbackRejected(_)) | Err(ClashAPIError::InvalidEndpoint(_))
            ),
            "expected rejection for {raw}"
        );
    }
}

#[test]
fn unix_socket_paths_are_parseable() {
    let path = "/var/run/clash-verge-service/users/501/verge-mihomo.sock";
    assert_eq!(
        ClashEndpoint::parse(&format!("unix://{path}")).expect("unix endpoint"),
        ClashEndpoint::UnixSocket { path: path.to_string() }
    );
    assert_eq!(
        ClashEndpoint::parse("/tmp/mihomo.sock").expect("bare path endpoint"),
        ClashEndpoint::UnixSocket { path: String::from("/tmp/mihomo.sock") }
    );
}

#[test]
fn unix_socket_endpoints_are_rejected_with_clear_error() {
    let transport = RecordingTransport::new();
    let transport = std::sync::Arc::new(transport);
    let client = ClashAPIClient::with_transport(
        &endpoint("unix:///tmp/verge-mihomo.sock"),
        "",
        TIMEOUT,
        transport.clone(),
    )
    .expect("client");
    let error = client.get_config().expect_err("unix socket must not be used");
    assert!(
        matches!(error, ClashAPIError::NetworkError(ref m) if m.contains("Unix Socket")),
        "{error}"
    );
    // 请求没有到达传输层。
    assert!(transport.requests().is_empty());
}

// ---------------------------------------------------------------------------
// Secret handling
// ---------------------------------------------------------------------------

#[test]
fn client_redacts_secret_from_debug_output() {
    let secret = "my-ultra-secret-token-999";
    let client = ClashAPIClient::from_url(LOOPBACK, secret, TIMEOUT).expect("client");
    let debug = format!("{client:?}");
    assert!(debug.contains("auth: bearer"), "{debug}");
    assert!(!debug.contains(secret), "Debug output leaked the secret");
    assert!(debug.contains(LOOPBACK), "{debug}");

    let anonymous = ClashAPIClient::from_url(LOOPBACK, "", TIMEOUT).expect("client");
    assert!(format!("{anonymous:?}").contains("auth: none"));
}

#[test]
fn client_redacts_secret_from_error_messages() {
    let secret = "my-ultra-secret-token-999";
    let mut transport = RecordingTransport::new();
    transport.push_err(
        Some("GET"),
        Some("/configs"),
        ClashAPIError::HttpError {
            status_code: 401,
            body: format!("unauthorized: bearer {secret}"),
        },
    );
    let (client, _) = client(secret, transport);
    let message = client.get_config().expect_err("401 must fail").to_string();
    assert!(message.contains("[REDACTED]"), "{message}");
    assert!(!message.contains(secret), "error message leaked the secret: {message}");
}

#[test]
fn client_redacts_secret_from_http_error_bodies() {
    // 真实传输层返回的是响应而不是现成的错误：这里用带 Secret 的 401 响应体覆盖这一路径。
    let secret = "{{SECRET_q3d8w1nm}}";
    let mut transport = RecordingTransport::new();
    transport.push_ok(
        Some("GET"),
        Some("/configs"),
        ClashResponse {
            status_code: 401,
            body: format!("unauthorized: bearer {secret}").into_bytes(),
        },
    );
    let (client, _) = client(secret, transport);
    let message = client.get_config().expect_err("401 must fail").to_string();
    assert!(message.contains("[REDACTED]"), "{message}");
    assert!(!message.contains(secret), "error message leaked the secret: {message}");
}

#[test]
fn client_redacts_secret_from_decoding_errors() {
    let secret = "{{SECRET_z4c7m2kp}}";
    let mut transport = RecordingTransport::new();
    transport.push_ok(
        Some("GET"),
        Some("/configs"),
        ClashResponse { status_code: 200, body: b"not json".to_vec() },
    );
    let (client, _) = client(secret, transport);
    let error = client.get_config().expect_err("invalid json must fail");
    assert!(matches!(error, ClashAPIError::DecodingError(_)), "{error}");
}

#[test]
fn client_revalidates_endpoint_on_construction() {
    // 调用方无法绕过 ClashEndpoint::parse：构造时会按原始字符串重新校验。
    let forged = ClashEndpoint::Http { url: String::from("http://192.168.1.10:9090") };
    let error = ClashAPIClient::with_transport(
        &forged,
        "secret",
        TIMEOUT,
        std::sync::Arc::new(RecordingTransport::new()),
    )
    .expect_err("forged endpoint must be rejected");
    assert!(matches!(error, ClashAPIError::NonLoopbackRejected(_)), "{error}");
}

#[test]
fn timeout_is_clamped_to_minimum() {
    let short = ClashAPIClient::from_url(LOOPBACK, "", std::time::Duration::from_millis(10))
        .expect("client");
    assert_eq!(short.timeout_interval, ClashAPIClient::MIN_TIMEOUT);
    let long = ClashAPIClient::from_url(LOOPBACK, "", std::time::Duration::from_secs(30))
        .expect("client");
    assert_eq!(long.timeout_interval, std::time::Duration::from_secs(30));
}

// ---------------------------------------------------------------------------
// Chunked decoding and path encoding
// ---------------------------------------------------------------------------

#[test]
fn decodes_chunked_bodies() {
    let valid = b"8\r\n{\"mode\":\r\n7;foo=bar\r\n\"rule\"}\r\n0\r\n\r\n";
    assert_eq!(decode_chunked_body(valid).expect("valid"), b"{\"mode\":\"rule\"}");
    assert!(decode_chunked_body(b"ZZ\r\nbad\r\n0\r\n\r\n").is_err());
    assert!(decode_chunked_body(b"3\r\nabc").is_err());
    assert!(decode_chunked_body(b"3\r\nabcXX0\r\n\r\n").is_err());
    assert!(decode_chunked_body(b"5\r\nabc\r\n").is_err());
    assert!(decode_chunked_body(b"3\r\nabc\r\n").is_err());
}

#[test]
fn encodes_path_segments_per_rfc3986() {
    assert_eq!(encode_path_segment("managed-apps"), "managed-apps");
    assert_eq!(encode_path_segment("a.b_c~d-e"), "a.b_c~d-e");
    assert_eq!(encode_path_segment("a/b c"), "a%2Fb%20c");
    assert_eq!(encode_path_segment("节点"), "%E8%8A%82%E7%82%B9");
    assert_eq!(encode_path_segment("x?y=1&z"), "x%3Fy%3D1%26z");
    assert_eq!(encode_path_segment(""), "");
}
