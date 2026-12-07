//! `RealClash` 的真实后端集成测试：用 `RecordingTransport` 模拟 Clash 控制口 HTTP 响应，
//! 验证网关把 API 响应正确映射到集成层的数据结构。

use std::sync::Arc;
use std::time::Duration;

use rf_app::integration::backends::RealClash;
use rf_app::integration::ClashGateway;
use rf_core::clash::api_client::{empty_response, ClashAPIClient, ClashResponse, RecordingTransport};
use rf_core::models::{AccessMode, ClashEndpoint};
use rf_core::rules::rule_generator::GeneratedRuleSets;
use serde_json::json;

fn endpoint() -> ClashEndpoint {
    ClashEndpoint::parse("http://127.0.0.1:9090").expect("回环端点")
}

fn gateway_with(transport: RecordingTransport) -> RealClash {
    let client = ClashAPIClient::with_transport(
        &endpoint(),
        "",
        Duration::from_secs(2),
        Arc::new(transport),
    )
    .expect("构造客户端");
    RealClash::with_client(
        client,
        AccessMode::FlClashController,
        std::env::temp_dir(),
        std::env::temp_dir(),
    )
}

fn ok_json(value: serde_json::Value) -> ClashResponse {
    rf_core::clash::api_client::json_response(200, &value)
}

#[test]
fn proxies_config_and_rule_providers_are_mapped() {
    let mut transport = RecordingTransport::new();
    transport.push_ok(
        Some("GET"),
        Some("/proxies"),
        ok_json(json!({ "proxies": { "WG": { "name": "WG", "type": "wireguard" } } })),
    );
    transport.push_ok(
        Some("GET"),
        Some("/configs"),
        ok_json(json!({ "mode": "rule", "tun": { "enable": true } })),
    );
    transport.push_ok(
        Some("GET"),
        Some("/providers/rules"),
        ok_json(json!({ "providers": { "managed-apps": { "name": "managed-apps", "ruleCount": 3 } } })),
    );

    let mut gateway = gateway_with(transport);

    let proxies = gateway.fetch_proxies().expect("读取出站");
    assert_eq!(proxies.get("WG").map(|proxy| proxy.proxy_type.as_str()), Some("wireguard"));

    let config = gateway.fetch_config().expect("读取配置");
    assert_eq!(config.mode.as_deref(), Some("rule"));

    let providers = gateway.fetch_rule_providers().expect("读取规则集");
    assert_eq!(providers.len(), 1);
    assert_eq!(providers[0].name, "managed-apps");
    assert_eq!(providers[0].rule_count, Some(3));
}

#[test]
fn connections_are_mapped_and_can_be_closed() {
    let mut transport = RecordingTransport::new();
    transport.push_ok(
        Some("GET"),
        Some("/connections"),
        ok_json(json!({
            "connections": [{
                "id": "c1",
                "metadata": {
                    "network": "tcp",
                    "type": "HTTP",
                    "sourceIP": "127.0.0.1",
                    "destinationIP": "1.1.1.1",
                    "sourcePort": "5000",
                    "destinationPort": "443",
                    "host": "example.com",
                    "process": "chrome.exe",
                    "processPath": "C:\\Apps\\chrome.exe"
                },
                "upload": 10,
                "download": 20,
                "start": null,
                "chains": ["WG"],
                "rule": "Match",
                "rulePayload": ""
            }]
        })),
    );
    transport.push_ok(Some("DELETE"), Some("/connections/c1"), empty_response(204));

    let mut gateway = gateway_with(transport);
    let connections = gateway.fetch_connections().expect("读取连接");
    assert_eq!(connections.len(), 1);
    assert_eq!(connections[0].id, "c1");
    assert_eq!(connections[0].process_name, "chrome.exe");
    assert_eq!(connections[0].process_path, "C:\\Apps\\chrome.exe");

    gateway.close_connection("c1").expect("关闭连接");
}

#[test]
fn update_rule_provider_and_override_snippet() {
    let mut transport = RecordingTransport::new();
    transport.push_ok(
        Some("PUT"),
        Some("/providers/rules/managed-apps"),
        empty_response(204),
    );
    let mut gateway = gateway_with(transport);

    gateway.update_rule_provider("managed-apps").expect("刷新规则集");

    let rule_sets = GeneratedRuleSets::new(
        vec![String::from("DOMAIN,example.com,WG")],
        vec![String::from("MATCH,REJECT")],
        String::from("payload:\n  - \"DOMAIN,example.com,WG\"\n"),
        String::from("payload:\n  - \"MATCH,REJECT\"\n"),
    );
    let snippet = gateway
        .override_snippet(&rf_core::models::AppSettings::default(), &rule_sets)
        .expect("生成覆写片段");
    assert!(!snippet.is_empty());
}
