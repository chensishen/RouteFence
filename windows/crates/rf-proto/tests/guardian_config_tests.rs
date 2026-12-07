//! 移植自 `Tests/RouteGuardTests/GuardianTests.swift` 第 3 节
//! （`GuardianConfig.sanitized` 与 `transitionBlocking` 编解码），按 Windows 路径语义。

use rf_proto::{GuardianAppEntry, GuardianConfig, GuardianIPCCommand, GuardianIPCRequest, GuardianIPCResponse, GuardianState, GuardianStatus};

fn entry(id: &str, name: &str, bundle_path: &str, extra_paths: &[&str]) -> GuardianAppEntry {
    GuardianAppEntry::new(id, name, bundle_path, extra_paths.iter().map(|s| s.to_string()).collect(), true)
}

fn config(apps: Vec<GuardianAppEntry>, clash_api_url: &str, flush_dns_nonce: i64) -> GuardianConfig {
    GuardianConfig::new(true, true, apps, false, clash_api_url, false, flush_dns_nonce, false)
}

const TELEGRAM: &str = r"C:\Program Files\Telegram Desktop\Telegram.exe";

/// 对应 Swift `configSanitization`。
#[test]
fn sanitized_rejects_control_chars_relative_and_protected_paths() {
    let raw = config(
        vec![
            entry(
                "valid\n",
                "Valid App\r\n",
                TELEGRAM,
                &[
                    r"C:\Windows\System32\tg-helper.exe",
                    r"C:\Windows\curl.exe",
                    r"relative\helper.exe",
                    "C:\\Apps\\tg\0evil",
                    "C:\\Apps\\tg\ninjected",
                    r"C:\Users\admin\scoop\bin\custom-cli.exe",
                ],
            ),
            entry("newline", "Bad", "C:\\Apps\\Bad\n.exe", &[]),
            entry("nul", "Nul", "C:\\Apps\\Nul\0.exe", &[]),
            entry("rel", "Rel", "Apps\\Rel.exe", &[]),
            entry("sys", "Sys", r"C:\Windows\System32\notepad.exe", &[]),
            entry("usr", "Usr", r"C:\Windows\System32\OpenSSH\ssh.exe", &[]),
            entry("flclash", "FlClash", r"C:\Users\admin\AppData\Local\Programs\FlClash\FlClash.exe", &[]),
            entry("verge", "Clash Verge", r"C:\Program Files\Clash Verge\clash-verge.exe", &[]),
            entry("self", "RouteGuard", r"C:\Program Files\RouteFence\rf-app.exe", &[]),
            entry("selfFence", "RouteFence", r"C:\Program Files\RouteFence\rf-daemon.exe", &[]),
            entry("\n\r\0", "Name", TELEGRAM, &[]),
            entry("emptyname", " \n\r\0", TELEGRAM, &[]),
            // 盘符根不是合法的应用路径。
            entry("root", "Root", r"C:\", &[]),
            entry("driveonly", "Drive", "C:", &[]),
        ],
        "http://192.168.1.50:9090",
        -5,
    );

    let clean = raw.sanitized();
    assert_eq!(clean.apps.len(), 1);
    assert_eq!(clean.apps[0].id, "valid");
    assert_eq!(clean.apps[0].name, "Valid App");
    assert_eq!(clean.apps[0].bundle_path, TELEGRAM);
    // 受保护前缀下的 helper 被过滤；非回环、相对路径、含控制字符的条目被丢弃。
    assert_eq!(clean.apps[0].extra_paths, vec![r"C:\Users\admin\scoop\bin\custom-cli.exe".to_string()]);
    // 非回环 clashAPIURL 被清空。
    assert!(clean.clash_api_url.is_empty());
    assert_eq!(clean.flush_dns_nonce, 0);
    assert!(!clean.transition_blocking);
    assert!(clean.master_enabled);
    assert!(clean.allow_lan);
}

#[test]
fn sanitized_keeps_loopback_api_and_sorts_dedups_extras() {
    let mut raw = config(
        vec![entry(
            "a",
            "App",
            r"C:\Apps\App\App.exe",
            &[r"C:\Apps\App\b.exe", r"C:\Apps\App\a.exe", r"C:\Apps\App\b.exe\"],
        )],
        "  http://127.0.0.1:9090\n",
        3,
    );
    raw.transition_blocking = true;
    raw.vpn_healthy = true;

    let clean = raw.sanitized();
    assert_eq!(clean.clash_api_url, "http://127.0.0.1:9090");
    assert_eq!(
        clean.apps[0].extra_paths,
        vec![r"C:\Apps\App\a.exe".to_string(), r"C:\Apps\App\b.exe".to_string()]
    );
    assert_eq!(clean.flush_dns_nonce, 3);
    assert!(clean.transition_blocking);
    assert!(clean.vpn_healthy);
}

/// 对应 Swift `configTransitionBlockingCodableAndSanitized`。
#[test]
fn config_decodes_legacy_json_without_transition_blocking() {
    let legacy_json = r#"{
        "masterEnabled": true,
        "allowLAN": false,
        "apps": [
            {"id": "chrome", "name": "Google Chrome", "bundlePath": "C:\\Apps\\chrome.exe", "extraPaths": [], "enabled": true}
        ],
        "vpnHealthy": true,
        "clashAPIURL": "http://127.0.0.1:9090",
        "expectedRuleProvidersHealthy": true,
        "flushDNSNonce": 4
    }"#;
    let decoded_legacy: GuardianConfig = serde_json::from_str(legacy_json).expect("legacy JSON must decode");
    assert!(!decoded_legacy.transition_blocking);
    assert!(decoded_legacy.master_enabled);
    assert_eq!(decoded_legacy.flush_dns_nonce, 4);
    assert_eq!(decoded_legacy.apps[0].bundle_path, r"C:\Apps\chrome.exe");
    assert!(!decoded_legacy.sanitized().apps.is_empty());

    let active_barrier = GuardianConfig::new(
        true,
        true,
        vec![entry("a", "App", TELEGRAM, &[])],
        true,
        "http://127.0.0.1:9090",
        true,
        7,
        true,
    );
    let encoded = serde_json::to_string(&active_barrier).expect("encode");
    let decoded_modern: GuardianConfig = serde_json::from_str(&encoded).expect("decode");
    assert!(decoded_modern.transition_blocking);
    assert!(decoded_modern.sanitized().transition_blocking);
}

#[test]
fn json_field_names_match_swift() {
    let status = GuardianStatus::new();
    let json = serde_json::to_value(&status).expect("serialize");
    assert_eq!(json["state"], "paused");
    assert_eq!(json["daemonPID"], 0);
    assert_eq!(json["routesInstalled"], false);
    assert_eq!(json["ipv6RoutesInstalled"], false);
    assert_eq!(json["binaryVersion"], "0.2.0");
    assert_eq!(json["updatedAt"], 0);
    assert!(json.get("daemon_pid").is_none());

    let config = GuardianConfig::new(
        false,
        true,
        vec![entry("a", "A", TELEGRAM, &[])],
        true,
        "http://127.0.0.1:9090",
        true,
        2,
        true,
    );
    let json = serde_json::to_value(&config).expect("serialize");
    for key in [
        "masterEnabled", "allowLAN", "apps", "vpnHealthy", "clashAPIURL", "expectedRuleProvidersHealthy",
        "flushDNSNonce", "transitionBlocking",
    ] {
        assert!(json.get(key).is_some(), "missing key {key}");
    }
    assert_eq!(json["apps"][0]["bundlePath"], TELEGRAM);
    assert_eq!(json["apps"][0]["extraPaths"], serde_json::json!([]));

    let entry_json = serde_json::to_value(GuardianAppEntry::from(&rf_core::models::ManagedApp::new(
        "id", "Name", "com.example", r"C:\Apps\App.exe", vec![r"C:\Apps\helper.exe".to_string()], false, true, 0,
    )))
    .expect("serialize");
    assert_eq!(entry_json["id"], "id");
    assert_eq!(entry_json["name"], "Name");
    assert_eq!(entry_json["bundlePath"], r"C:\Apps\App.exe");
    assert_eq!(entry_json["extraPaths"][0], r"C:\Apps\helper.exe");
    assert_eq!(entry_json["enabled"], false);
}

#[test]
fn ipc_command_wire_format_matches_swift_codable() {
    // Swift 实测：带参分支 `{"syncConfig":{"_0":{...}}}`，无参分支 `"status":{}`。
    let config = GuardianConfig::default();
    let sync = serde_json::to_value(GuardianIPCCommand::SyncConfig(config)).expect("serialize");
    assert!(sync["syncConfig"]["_0"]["masterEnabled"].is_boolean());
    assert_eq!(
        serde_json::to_value(GuardianIPCCommand::Status).expect("serialize"),
        serde_json::json!({"status": {}})
    );
    assert_eq!(
        serde_json::to_value(GuardianIPCCommand::FlushDNS).expect("serialize"),
        serde_json::json!({"flushDNS": {}})
    );
    assert_eq!(
        serde_json::to_value(GuardianIPCCommand::Shutdown).expect("serialize"),
        serde_json::json!({"shutdown": {}})
    );

    // 解码：Swift 接受的形状都能解。
    for (text, expected) in [
        (r#"{"status":{}}"#, GuardianIPCCommand::Status),
        (r#"{"flushDNS":{}}"#, GuardianIPCCommand::FlushDNS),
        (r#"{"shutdown":{}}"#, GuardianIPCCommand::Shutdown),
        (
            r#"{"syncConfig":{"_0":{"masterEnabled":false,"allowLAN":false,"apps":[],"vpnHealthy":false,"clashAPIURL":"","expectedRuleProvidersHealthy":false,"flushDNSNonce":1}}}"#,
            GuardianIPCCommand::SyncConfig(GuardianConfig::new(false, false, vec![], false, "", false, 1, false)),
        ),
    ] {
        let decoded: GuardianIPCCommand = serde_json::from_str(text).expect("decode");
        assert_eq!(decoded, expected, "wire text: {text}");
    }

    // Swift 实测可解码的额外形状，这里同样接受。
    assert_eq!(
        serde_json::from_str::<GuardianIPCCommand>(r#"{"status":{"x":1}}"#).expect("decode"),
        GuardianIPCCommand::Status
    );
    assert_eq!(
        serde_json::from_str::<GuardianIPCCommand>(r#"{"status":{},"command":"x"}"#).expect("decode"),
        GuardianIPCCommand::Status
    );
    // `syncConfig` 容器内的多余键被忽略（Swift 实测可解码）。
    let cfg = serde_json::from_str::<GuardianIPCCommand>(
        r#"{"syncConfig":{"_0":{"masterEnabled":false,"allowLAN":false,"apps":[],"vpnHealthy":false,"clashAPIURL":"","expectedRuleProvidersHealthy":false,"flushDNSNonce":0},"_1":1}}"#,
    )
    .expect("decode");
    assert_eq!(
        cfg,
        GuardianIPCCommand::SyncConfig(GuardianConfig::new(false, false, vec![], false, "", false, 0, false))
    );

    // Swift 实测会失败的形状，这里同样拒绝。
    for bad in [
        r#""status""#,
        r#"{"status":null}"#,
        r#"{"status":[]}"#,
        r#"{}"#,
        r#"{"unknown":{}}"#,
        r#"{"flushDNS":{},"status":{}}"#,
        r#"{"syncConfig":{}}"#,
        r#"{"syncConfig":{"masterEnabled":false}}"#,
        r#"{"syncConfig":[{"masterEnabled":false}]}"#,
        r#"{"syncConfig":{"_0":{}}}"#,
    ] {
        assert!(serde_json::from_str::<GuardianIPCCommand>(bad).is_err(), "must reject: {bad}");
    }

    // 请求 / 响应往返。
    let request = GuardianIPCRequest::new("req-1", GuardianIPCCommand::Status);
    let request_json = serde_json::to_value(&request).expect("serialize");
    assert_eq!(request_json["requestID"], "req-1");
    assert_eq!(request_json["command"], serde_json::json!({"status": {}}));
    assert_eq!(serde_json::from_value::<GuardianIPCRequest>(request_json).expect("decode"), request);

    let response = GuardianIPCResponse::new("req-1", true, Some(GuardianStatus::new()), None);
    let response_json = serde_json::to_value(&response).expect("serialize");
    assert_eq!(response_json["requestID"], "req-1");
    assert_eq!(response_json["ok"], true);
    assert_eq!(response_json["status"]["state"], "paused");
    assert!(response_json.get("error").is_none() || response_json["error"].is_null());
    assert_eq!(serde_json::from_value::<GuardianIPCResponse>(response_json).expect("decode"), response);

    let failed = GuardianIPCResponse::new("", false, None, Some("Peer credential check failed".to_string()));
    let failed_json = serde_json::to_value(&failed).expect("serialize");
    assert_eq!(failed_json["error"], "Peer credential check failed");
    assert!(failed_json["status"].is_null());
    assert_eq!(serde_json::from_value::<GuardianIPCResponse>(failed_json).expect("decode"), failed);
}

#[test]
fn managed_app_conversion_matches_swift_init_from() {
    let app = rf_core::models::ManagedApp::new(
        "app-1",
        "Telegram",
        "org.telegram.desktop",
        r"C:\Program Files\Telegram Desktop\Telegram.exe\",
        vec![r"C:\Apps\tg-helper.exe\".to_string()],
        false,
        true,
        1_700_000_000,
    );
    let entry = GuardianAppEntry::from(&app);
    assert_eq!(entry.id, "app-1");
    assert_eq!(entry.name, "Telegram");
    assert_eq!(entry.bundle_path, r"C:\Program Files\Telegram Desktop\Telegram.exe");
    assert_eq!(entry.extra_paths, vec![r"C:\Apps\tg-helper.exe".to_string()]);
    assert!(!entry.enabled);
}

#[test]
fn guardian_state_wire_values() {
    assert_eq!(serde_json::to_value(GuardianState::Paused).expect("s"), "paused");
    assert_eq!(serde_json::to_value(GuardianState::YieldedToVpn).expect("s"), "yieldedToVPN");
    assert_eq!(serde_json::to_value(GuardianState::Blocking).expect("s"), "blocking");
    assert_eq!(serde_json::from_str::<GuardianState>("\"blocking\"").expect("d"), GuardianState::Blocking);
}

/// 与 Swift 一致：除 `transitionBlocking` 外字段缺失（或为 `null`）即解码失败，未知字段忽略。
#[test]
fn config_requires_all_swift_fields() {
    let full = serde_json::json!({
        "masterEnabled": true,
        "allowLAN": false,
        "apps": [],
        "vpnHealthy": true,
        "clashAPIURL": "",
        "expectedRuleProvidersHealthy": false,
        "flushDNSNonce": 4
    });
    assert!(serde_json::from_value::<GuardianConfig>(full.clone()).is_ok());

    let mut with_unknown = full.clone();
    with_unknown["futureField"] = serde_json::json!("x");
    assert!(serde_json::from_value::<GuardianConfig>(with_unknown).is_ok());

    for key in [
        "masterEnabled", "allowLAN", "apps", "vpnHealthy", "clashAPIURL", "expectedRuleProvidersHealthy",
        "flushDNSNonce",
    ] {
        let mut missing = full.clone();
        missing.as_object_mut().expect("object").remove(key);
        assert!(serde_json::from_value::<GuardianConfig>(missing).is_err(), "missing {key} must fail");

        let mut nulled = full.clone();
        nulled[key] = serde_json::Value::Null;
        assert!(serde_json::from_value::<GuardianConfig>(nulled).is_err(), "null {key} must fail");
    }

    let entry = serde_json::json!({"id": "a", "name": "A", "bundlePath": "C:\\Apps\\a.exe", "extraPaths": [], "enabled": true});
    assert!(serde_json::from_value::<GuardianAppEntry>(entry.clone()).is_ok());
    for key in ["id", "name", "bundlePath", "extraPaths", "enabled"] {
        let mut missing = entry.clone();
        missing.as_object_mut().expect("object").remove(key);
        assert!(serde_json::from_value::<GuardianAppEntry>(missing).is_err(), "missing {key} must fail");
    }
}
