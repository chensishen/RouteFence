//! 移植自 `Tests/RouteGuardTests/TrafficCollectorTests.swift`。

use std::collections::BTreeSet;
use std::sync::Arc;

use rf_core::models::{
    AppSettings, ClashConnection, ClashConnectionMetadata, ClashConnectionsSnapshot, ManagedApp,
    StatsRange,
};
use rf_core::storage::database::DatabaseManager;
use rf_core::traffic::collector::TrafficCollector;

fn meta(
    host: Option<&str>,
    process: Option<&str>,
    process_path: Option<&str>,
    network: Option<&str>,
    destination_ip: Option<&str>,
    destination_port: Option<&str>,
) -> ClashConnectionMetadata {
    ClashConnectionMetadata {
        host: host.map(str::to_string),
        process: process.map(str::to_string),
        process_path: process_path.map(str::to_string),
        network: network.map(str::to_string),
        destination_ip: destination_ip.map(str::to_string),
        destination_port: destination_port.map(str::to_string),
        ..Default::default()
    }
}

fn conn(
    id: &str,
    upload: i64,
    download: i64,
    chains: &[&str],
    metadata: ClashConnectionMetadata,
) -> ClashConnection {
    ClashConnection {
        id: id.to_string(),
        metadata,
        upload,
        download,
        start: None,
        chains: chains.iter().map(|s| s.to_string()).collect(),
        rule: None,
        rule_payload: None,
    }
}

fn snapshot(connections: Vec<ClashConnection>) -> ClashConnectionsSnapshot {
    ClashConnectionsSnapshot {
        connections: Some(connections),
        ..Default::default()
    }
}

fn chrome(enabled: bool) -> ManagedApp {
    ManagedApp::new(
        "app-chrome",
        "Google Chrome",
        "com.google.Chrome",
        "/Applications/Google Chrome.app",
        Vec::new(),
        enabled,
        true,
        1_765_020_000,
    )
}

fn telegram(enabled: bool) -> ManagedApp {
    ManagedApp::new(
        "app-telegram",
        "Telegram",
        "ru.keepcoder.Telegram",
        "/Applications/Telegram.app",
        Vec::new(),
        enabled,
        true,
        1_765_020_000,
    )
}

fn settings(wg_outbound: &str, master_enabled: bool, block_all_managed: bool) -> AppSettings {
    AppSettings {
        wg_outbound_name: wg_outbound.to_string(),
        master_enabled,
        block_all_managed,
        ..Default::default()
    }
}

#[test]
fn sequential_deltas_and_closed_pruning() {
    let db = Arc::new(DatabaseManager::in_memory().unwrap());
    let mut collector = TrafficCollector::with_database(db.clone());
    let chrome = chrome(true);
    let settings = settings("US-Oregon-WG", true, false);
    let now: i64 = 1_765_020_000;

    let snap1 = snapshot(vec![
        conn(
            "c1",
            100,
            500,
            &["US-Oregon-WG"],
            meta(
                Some("https://example.com/secret/path?token=xyz"),
                Some("Google Chrome Helper"),
                Some("/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper"),
                Some("tcp"),
                Some("93.184.216.34"),
                Some("443"),
            ),
        ),
        conn(
            "c2",
            40,
            60,
            &["US-Oregon-WG"],
            meta(
                Some("cloudflare.com"),
                Some("Google Chrome"),
                Some("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
                Some("udp"),
                Some("1.1.1.1"),
                Some("443"),
            ),
        ),
    ]);

    let res1 = collector
        .process_snapshot(&snap1, std::slice::from_ref(&chrome), &settings, false, now)
        .unwrap();
    assert_eq!(res1.live_connections.len(), 2);
    assert!(res1.emitted_alerts.is_empty());
    assert_eq!(res1.per_app_active_counts.get(&chrome.id), Some(&2));
    assert_eq!(
        collector.tracked_connection_ids(),
        BTreeSet::from(["c1".to_string(), "c2".to_string()])
    );

    let snap2 = snapshot(vec![
        conn(
            "c1",
            250,
            800,
            &["US-Oregon-WG"],
            meta(
                Some("example.com"),
                Some("Google Chrome Helper"),
                Some("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
                Some("tcp"),
                Some("93.184.216.34"),
                Some("443"),
            ),
        ),
        conn(
            "c3",
            20,
            30,
            &["US-Oregon-WG"],
            meta(
                Some("dns.google"),
                Some("Google Chrome Helper"),
                Some(""),
                Some("tcp"),
                Some("8.8.8.8"),
                Some("443"),
            ),
        ),
    ]);

    let res2 = collector
        .process_snapshot(&snap2, std::slice::from_ref(&chrome), &settings, false, now + 1)
        .unwrap();
    assert!(res2.emitted_alerts.is_empty());
    assert_eq!(
        collector.tracked_connection_ids(),
        BTreeSet::from(["c1".to_string(), "c3".to_string()])
    );

    let summary = db
        .traffic_summary(Some(&chrome.id), StatsRange::Today, now)
        .unwrap();
    assert_eq!(summary.up_bytes, 310);
    assert_eq!(summary.down_bytes, 890);
    assert_eq!(summary.conn_count, 3);
    assert_eq!(summary.via_wg_up, 310);
    assert_eq!(summary.via_wg_down, 890);
    assert_eq!(summary.off_route_conn, 0);

    let hosts = db
        .top_hosts(Some(&chrome.id), StatsRange::Today, 10, now)
        .unwrap();
    assert_eq!(hosts.first().map(|h| h.host.as_str()), Some("example.com"));
    assert_eq!(hosts.first().map(|h| h.up_bytes), Some(250));
    assert_eq!(hosts.first().map(|h| h.down_bytes), Some(800));
}

#[test]
fn terminal_outbound_and_strategy_group_check() {
    let db = Arc::new(DatabaseManager::in_memory().unwrap());
    let mut collector = TrafficCollector::with_database(db.clone());
    let chrome = chrome(true);
    let settings = settings("US-Oregon-WG", true, false);
    let now: i64 = 1_765_020_000;

    let snap = snapshot(vec![
        conn(
            "via-group-wg",
            100,
            200,
            &["US-Oregon-WG", "Auto"],
            meta(
                Some("ok.example.com"),
                None,
                Some("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
                None,
                None,
                None,
            ),
        ),
        conn(
            "via-group-direct",
            50,
            60,
            &["DIRECT", "ProxyGroup"],
            meta(
                Some("leak.example.com"),
                None,
                Some("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
                None,
                None,
                None,
            ),
        ),
    ]);

    let result = collector
        .process_snapshot(&snap, std::slice::from_ref(&chrome), &settings, false, now)
        .unwrap();
    assert!(result.has_strategy_group_hop());
    assert_eq!(
        result.strategy_group_connection_ids,
        BTreeSet::from([
            "via-group-wg".to_string(),
            "via-group-direct".to_string()
        ])
    );
    assert_eq!(result.off_route_app_ids, BTreeSet::from([chrome.id.clone()]));
    assert_eq!(result.emitted_alerts.len(), 1);
    assert_eq!(result.emitted_alerts[0].alert_type, rf_core::models::AlertType::OffRoute);
    assert_eq!(result.emitted_alerts[0].app_id.as_deref(), Some(chrome.id.as_str()));

    let live_by_id: std::collections::BTreeMap<_, _> =
        result.live_connections.iter().map(|c| (c.id.as_str(), c)).collect();
    assert!(!live_by_id["via-group-wg"].is_off_route);
    assert_eq!(live_by_id["via-group-wg"].terminal_outbound, "US-Oregon-WG");
    assert!(live_by_id["via-group-direct"].is_off_route);
    assert_eq!(live_by_id["via-group-direct"].terminal_outbound, "DIRECT");
}

#[test]
fn disabled_app_logs_traffic_without_off_route_alert() {
    let db = Arc::new(DatabaseManager::in_memory().unwrap());
    let mut collector = TrafficCollector::with_database(db.clone());
    let enabled_app = chrome(true);
    let disabled_app = telegram(false);
    let settings = settings("US-Oregon-WG", true, false);
    let now: i64 = 1_765_020_000;

    let snap = snapshot(vec![
        conn(
            "tg-direct",
            500,
            1500,
            &["DIRECT"],
            meta(
                Some("api.telegram.org"),
                None,
                Some("/Applications/Telegram.app/Contents/MacOS/Telegram"),
                None,
                None,
                None,
            ),
        ),
        conn(
            "chrome-direct",
            100,
            200,
            &["DIRECT"],
            meta(
                Some("ipify.org"),
                None,
                Some("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
                None,
                None,
                None,
            ),
        ),
    ]);

    let result = collector
        .process_snapshot(&snap, &[enabled_app.clone(), disabled_app.clone()], &settings, false, now)
        .unwrap();

    assert_eq!(result.emitted_alerts.len(), 1);
    assert_eq!(result.emitted_alerts[0].app_id.as_deref(), Some(enabled_app.id.as_str()));
    assert_eq!(result.off_route_app_ids, BTreeSet::from([enabled_app.id.clone()]));

    let tg_summary = db
        .traffic_summary(Some(&disabled_app.id), StatsRange::Today, now)
        .unwrap();
    assert_eq!(tg_summary.up_bytes, 500);
    assert_eq!(tg_summary.down_bytes, 1500);
    assert_eq!(tg_summary.conn_count, 1);
    assert_eq!(tg_summary.off_route_conn, 0);

    let chrome_summary = db
        .traffic_summary(Some(&enabled_app.id), StatsRange::Today, now)
        .unwrap();
    assert_eq!(chrome_summary.off_route_conn, 1);
}

#[test]
fn block_all_managed_reject_compliance() {
    let db = Arc::new(DatabaseManager::in_memory().unwrap());
    let mut collector = TrafficCollector::with_database(db.clone());
    let chrome = chrome(true);
    let settings = settings("US-Oregon-WG", true, true);
    let now: i64 = 1_765_020_000;

    let snap = snapshot(vec![
        conn(
            "blocked-ok",
            0,
            0,
            &["REJECT"],
            meta(
                Some("blocked.example.com"),
                None,
                Some("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
                None,
                None,
                None,
            ),
        ),
        conn(
            "escaped-wg",
            80,
            120,
            &["US-Oregon-WG"],
            meta(
                Some("escaped.example.com"),
                None,
                Some("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
                None,
                None,
                None,
            ),
        ),
    ]);

    let result = collector
        .process_snapshot(&snap, std::slice::from_ref(&chrome), &settings, false, now)
        .unwrap();
    let live_by_id: std::collections::BTreeMap<_, _> =
        result.live_connections.iter().map(|c| (c.id.as_str(), c)).collect();
    assert!(!live_by_id["blocked-ok"].is_off_route);
    assert!(live_by_id["escaped-wg"].is_off_route);
    assert_eq!(result.emitted_alerts.len(), 1);
    assert_eq!(result.emitted_alerts[0].alert_type, rf_core::models::AlertType::OffRoute);
    assert!(result.emitted_alerts[0].detail.contains("REJECT"));
}

#[test]
fn post_reload_suppression_window() {
    let db = Arc::new(DatabaseManager::in_memory().unwrap());
    let mut collector = TrafficCollector::with_database(db.clone());
    let chrome = chrome(true);
    let settings = settings("US-Oregon-WG", true, false);
    let t0: i64 = 1_765_030_000;

    let leaking = snapshot(vec![conn(
        "transient-1",
        100,
        200,
        &["DIRECT"],
        meta(
            Some("transient.example.com"),
            None,
            Some("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
            None,
            None,
            None,
        ),
    )]);

    collector.begin_reload_suppression(t0 as f64);
    assert!(collector.is_suppression_active((t0 + 5) as f64));
    let during = collector
        .process_snapshot(&leaking, std::slice::from_ref(&chrome), &settings, false, t0 + 1)
        .unwrap();
    assert!(during.emitted_alerts.is_empty());
    assert!(during.off_route_app_ids.is_empty());

    let t1 = t0 + 2;
    collector.end_reload_suppression(t1 as f64);

    let after1 = collector
        .process_snapshot(&leaking, std::slice::from_ref(&chrome), &settings, false, t1 + 1)
        .unwrap();
    assert!(after1.emitted_alerts.is_empty());

    let after2_4 = collector
        .process_snapshot(&leaking, std::slice::from_ref(&chrome), &settings, false, t1 + 2)
        .unwrap();
    assert!(after2_4.emitted_alerts.is_empty());

    let after2_5 = collector
        .process_snapshot(&leaking, std::slice::from_ref(&chrome), &settings, false, t1 + 3)
        .unwrap();
    assert_eq!(after2_5.emitted_alerts.len(), 1);
    assert_eq!(after2_5.emitted_alerts[0].alert_type, rf_core::models::AlertType::OffRoute);
    assert_eq!(after2_5.off_route_app_ids, BTreeSet::from([chrome.id.clone()]));

    let after3_5 = collector
        .process_snapshot(&leaking, std::slice::from_ref(&chrome), &settings, false, t1 + 4)
        .unwrap();
    assert!(after3_5.emitted_alerts.is_empty());
}
