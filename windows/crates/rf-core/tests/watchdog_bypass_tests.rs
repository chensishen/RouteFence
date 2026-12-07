//! 移植自 `Tests/RouteGuardTests/BypassInspectorScanTests.swift` 的旁路巡检用例。
//!
//! 说明：macOS 版解析 `lsof` 文本；Windows 版改由 `ConnectionProbe` 提供 TCP 连接表
//! （`GetExtendedTcpTable`）。因此这里直接把样本 lsof 行等价构造成 [`BypassSocket`]，
//! 验证过滤 / 匹配 / 告警冷却等**判定逻辑**，与 Swift 版断言一致。Swift 的并发压力测试
//! （K2/K4 数据竞态）在 Rust 的所有权模型下不适用，未移植。
//!
//! 与 Swift 版一致：`BypassInspectorScanTests.swift` 末尾的 EgressProbeRunner 用例见
//! `watchdog_egress_probe_tests.rs`。

use std::collections::BTreeSet;
use std::sync::Arc;

use rf_core::models::ManagedApp;
use rf_core::storage::database::DatabaseManager;
use rf_core::verification::bypass_inspector::{
    default_route_targets_tun, ActiveTunIpProvider, BypassInspector, BypassProbeError, BypassSocket,
    ConnectionProbe, DefaultRouteInfo, DefaultRouteProbe, ProcessPathResolver,
};

fn chrome() -> ManagedApp {
    ManagedApp::new(
        "app-chrome",
        "Google Chrome",
        "com.google.Chrome",
        "/Applications/Google Chrome.app",
        Vec::new(),
        true,
        true,
        1_765_040_000,
    )
}

fn slack() -> ManagedApp {
    ManagedApp::new(
        "app-slack",
        "Slack",
        "com.tinyspeck.slackmacgap",
        "/Applications/Slack.app",
        Vec::new(),
        true,
        true,
        1_765_040_000,
    )
}

fn disabled_telegram() -> ManagedApp {
    ManagedApp::new(
        "app-telegram",
        "Telegram",
        "ru.keepcoder.Telegram",
        "/Applications/Telegram.app",
        Vec::new(),
        false,
        true,
        1_765_040_000,
    )
}

fn sock(
    command: &str,
    pid: u32,
    proto: &str,
    local: &str,
    remote: &str,
    state: Option<&str>,
) -> BypassSocket {
    BypassSocket::new(command, pid, proto, local, remote, state.map(str::to_string))
}

/// 构造与 Swift 样本 lsof 文本等价的一组 socket。
fn sample_sockets() -> Vec<BypassSocket> {
    vec![
        sock("FlClashCo", 1001, "TCP", "127.0.0.1:9090", "", Some("LISTEN")),
        sock("verge-mih", 1002, "TCP", "192.168.1.50:50001", "203.0.113.10:51820", Some("ESTABLISHED")),
        sock("Google Ch", 2001, "TCP", "127.0.0.1:52000", "127.0.0.1:7890", Some("ESTABLISHED")),
        sock("Google Ch", 2001, "TCP", "[::1]:52001", "[::1]:7890", Some("ESTABLISHED")),
        sock("Google Ch", 2001, "TCP", "192.168.1.50:52002", "198.18.0.42:443", Some("ESTABLISHED")),
        sock("Google Ch", 2001, "TCP", "192.168.1.50:52003", "198.19.255.12:443", Some("ESTABLISHED")),
        sock("Google Ch", 2001, "TCP", "198.20.0.1:52004", "1.1.1.1:443", Some("ESTABLISHED")),
        sock("Google Ch", 2001, "TCP", "10.99.0.2:52005", "93.184.216.34:443", Some("ESTABLISHED")),
        sock("Google Ch", 2001, "TCP", "*:8080", "", Some("LISTEN")),
        sock("Google Ch", 2001, "UDP", "*:*", "", Some("")),
        sock("Google Ch", 2001, "TCP", "192.168.1.50:52008", "93.184.216.34:443", Some("CLOSE_WAIT")),
        sock("Google Ch", 2001, "TCP", "192.168.1.50:52009", "93.184.216.34:443", Some("ESTABLISHED")),
        sock("Google Ch", 2001, "UDP", "192.168.1.50:52010", "8.8.8.8:443", None),
        sock("Telegram", 3001, "TCP", "192.168.1.50:53000", "149.154.167.91:443", Some("ESTABLISHED")),
    ]
}

#[test]
fn filters_loopback_fakeip_guardian_tun_clash_and_flags_real_bypasses() {
    let sockets = sample_sockets();
    let pid_paths: std::collections::BTreeMap<u32, String> = [
        (1001u32, "/Applications/FlClash.app/Contents/MacOS/FlClashCore".to_string()),
        (1002, "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo".to_string()),
        (2001, "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome".to_string()),
        (3001, "/Applications/Telegram.app/Contents/MacOS/Telegram".to_string()),
    ]
    .into_iter()
    .collect();

    let probe: Arc<dyn ConnectionProbe> = Arc::new(move || Ok(sockets.clone()));
    let resolver: Arc<dyn ProcessPathResolver> =
        Arc::new(move |pid: u32| pid_paths.get(&pid).cloned());
    // 模拟 Swift 测试的 activeTUNIPsProvider：去 CIDR、排除守护自用 IP。
    let tun: Arc<dyn ActiveTunIpProvider> = Arc::new(move |configured: &[String]| {
        let mut set = BTreeSet::new();
        for item in configured {
            let ip = item.split('/').next().unwrap_or(item);
            if !rf_core::verification::tun_inspector::GUARDIAN_SELF_TUN_IPS.contains(&ip) {
                set.insert(ip.to_string());
            }
        }
        set
    });
    let route: Arc<dyn DefaultRouteProbe> = Arc::new(|| Ok::<bool, BypassProbeError>(true));

    let db = DatabaseManager::in_memory().unwrap();
    let mut inspector = BypassInspector::new(300.0, probe, resolver, tun, route);

    let t0: i64 = 1_765_040_000;
    let result = inspector.scan(
        &[chrome(), disabled_telegram()],
        &["10.99.0.2/30".to_string(), "198.20.0.1/30".to_string()],
        "http://127.0.0.1:9090",
        Some(&db),
        t0,
    );

    // 仅 Chrome 的两条真实物理网卡连接（TCP ESTABLISHED + UDP）应被标记。
    assert_eq!(result.findings.len(), 2);
    assert!(result.findings.iter().all(|f| f.app_id == "app-chrome"));
    let remotes: BTreeSet<String> = result.findings.iter().map(|f| f.remote_address.clone()).collect();
    assert_eq!(
        remotes,
        BTreeSet::from(["93.184.216.34:443".to_string(), "8.8.8.8:443".to_string()])
    );
    assert_eq!(result.default_route_uses_tun, Some(true));

    // 恰好 1 条 bypass_suspected 告警并落库。
    assert_eq!(result.emitted_alerts.len(), 1);
    assert_eq!(result.emitted_alerts[0].alert_type, rf_core::models::AlertType::BypassSuspected);
    assert_eq!(result.emitted_alerts[0].app_id.as_deref(), Some("app-chrome"));
    let stored = db.recent_alerts(10, None).unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].alert_type, rf_core::models::AlertType::BypassSuspected);
}

fn build_inspector(
    sockets: Vec<BypassSocket>,
    pid_paths: std::collections::BTreeMap<u32, String>,
) -> BypassInspector {
    let probe: Arc<dyn ConnectionProbe> = Arc::new(move || Ok(sockets.clone()));
    let resolver: Arc<dyn ProcessPathResolver> =
        Arc::new(move |pid: u32| pid_paths.get(&pid).cloned());
    let tun: Arc<dyn ActiveTunIpProvider> =
        Arc::new(|_: &[String]| BTreeSet::<String>::new());
    let route: Arc<dyn DefaultRouteProbe> = Arc::new(|| Ok::<bool, BypassProbeError>(false));
    BypassInspector::new(300.0, probe, resolver, tun, route)
}

#[test]
fn enforces_per_app_alert_cooldown() {
    let chrome_socket = vec![sock(
        "Google Ch",
        2001,
        "TCP",
        "192.168.1.50:52009",
        "93.184.216.34:443",
        Some("ESTABLISHED"),
    )];
    let chrome_paths: std::collections::BTreeMap<u32, String> = [(
        2001u32,
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome".to_string(),
    )]
    .into_iter()
    .collect();

    let db = DatabaseManager::in_memory().unwrap();
    let t0: i64 = 1_765_050_000;
    let mut inspector = build_inspector(chrome_socket, chrome_paths);

    let scan1 = inspector.scan(&[chrome()], &[], "", Some(&db), t0);
    assert_eq!(scan1.findings.len(), 1);
    assert_eq!(scan1.emitted_alerts.len(), 1);

    let scan2 = inspector.scan(&[chrome()], &[], "", Some(&db), t0 + 20);
    assert_eq!(scan2.findings.len(), 1);
    assert!(scan2.emitted_alerts.is_empty());

    let scan3 = inspector.scan(&[chrome()], &[], "", Some(&db), t0 + 299);
    assert_eq!(scan3.findings.len(), 1);
    assert!(scan3.emitted_alerts.is_empty());

    let scan4 = inspector.scan(&[chrome()], &[], "", Some(&db), t0 + 300);
    assert_eq!(scan4.findings.len(), 1);
    assert_eq!(scan4.emitted_alerts.len(), 1);

    // 独立的按应用冷却：Chrome 冷却中，Slack 立即告警。
    let both_sockets = vec![
        sock("Google Ch", 2001, "TCP", "192.168.1.50:52009", "93.184.216.34:443", Some("ESTABLISHED")),
        sock("Slack", 4001, "TCP", "192.168.1.50:54001", "35.186.224.25:443", Some("ESTABLISHED")),
    ];
    let both_paths: std::collections::BTreeMap<u32, String> = [
        (2001u32, "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome".to_string()),
        (4001, "/Applications/Slack.app/Contents/MacOS/Slack".to_string()),
    ]
    .into_iter()
    .collect();
    let mut multi = build_inspector(both_sockets, both_paths);

    let first_chrome_only = multi.scan(&[chrome()], &[], "", None, t0);
    assert_eq!(
        first_chrome_only.emitted_alerts.iter().map(|a| a.app_id.clone()).collect::<Vec<_>>(),
        vec![Some("app-chrome".to_string())]
    );

    let both_at_30s = multi.scan(&[chrome(), slack()], &[], "", None, t0 + 30);
    assert_eq!(both_at_30s.findings.len(), 2);
    assert_eq!(
        both_at_30s.emitted_alerts.iter().map(|a| a.app_id.clone()).collect::<Vec<_>>(),
        vec![Some("app-slack".to_string())]
    );
}

#[test]
fn active_tun_local_ips_excludes_guardian_self() {
    let ips = BypassInspector::active_tun_local_ips(&[
        "198.20.0.1/30".to_string(),
        "fdfe:dcba:9877::1/126".to_string(),
        "198.18.0.1/30".to_string(),
        "10.77.0.2/24".to_string(),
    ]);
    assert!(!ips.contains("198.20.0.1"));
    assert!(!ips.contains("fdfe:dcba:9877::1"));
    assert!(ips.contains("198.18.0.1"));
    assert!(ips.contains("10.77.0.2"));
}

#[test]
fn default_route_tun_decision() {
    assert!(default_route_targets_tun(&DefaultRouteInfo {
        interface_index: 5,
        interface_type: 23, // IF_TYPE_PPP
    }));
    assert!(default_route_targets_tun(&DefaultRouteInfo {
        interface_index: 9,
        interface_type: 131, // IF_TYPE_TUNNEL
    }));
    assert!(!default_route_targets_tun(&DefaultRouteInfo {
        interface_index: 12,
        interface_type: 6, // IF_TYPE_ETHERNET_CSMACD
    }));
}
