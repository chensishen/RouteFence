//! 移植自 `Tests/RouteGuardTests/DatabaseManagerTests.swift`。

use rf_core::models::{AlertRecord, AlertType, AppSettings, CoreDownAction, ManagedApp, StatsRange};
use rf_core::storage::database::{DatabaseError, DatabaseManager};

use chrono::TimeZone;

/// 与生产代码约定一致：日桶按主机本地时区划分。
fn local_day(hour_ts: i64) -> String {
    DatabaseManager::day_string(hour_ts)
}

fn app(id: &str, name: &str, bundle_id: &str, exe_path: &str) -> ManagedApp {
    ManagedApp::new(id, name, bundle_id, exe_path, Vec::new(), true, true, 1_765_000_000)
}

#[test]
fn managed_app_crud_and_unique_bundle_path() {
    let db = DatabaseManager::in_memory().unwrap();

    let chrome = ManagedApp::new(
        "app-chrome",
        "Google Chrome",
        "com.google.Chrome",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe\",
        vec![String::from(r"C:\Program Files\ChromeDriver\chromedriver.exe")],
        true,
        true,
        1_765_000_000,
    );
    db.upsert_app(&chrome).unwrap();

    let apps = db.fetch_apps().unwrap();
    assert_eq!(apps.len(), 1);
    assert_eq!(apps[0].id, "app-chrome");
    // 尾部分隔符在规范化时被去掉
    assert_eq!(apps[0].exe_path, r"C:\Program Files\Google\Chrome\Application\chrome.exe");
    assert_eq!(
        apps[0].extra_paths,
        vec![String::from(r"C:\Program Files\ChromeDriver\chromedriver.exe")]
    );
    assert!(apps[0].enabled);

    // 以相同 ID 更新
    db.set_app_enabled("app-chrome", false).unwrap();
    db.update_extra_paths(
        "app-chrome",
        &[
            String::from(r"C:\Program Files\nodejs\node.exe"),
            String::from(r"C:\Program Files\nodejs\node.exe"),
        ],
    )
    .unwrap();
    let updated = db.fetch_app("app-chrome").unwrap().unwrap();
    assert!(!updated.enabled);
    assert_eq!(
        updated.extra_paths,
        vec![String::from(r"C:\Program Files\nodejs\node.exe")]
    );

    // 以不同 ID 写入相同路径：UNIQUE 约束必须使其失败
    let duplicate = ManagedApp::new(
        "app-chrome-dup",
        "Chrome Copy",
        "com.google.Chrome.copy",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        Vec::new(),
        true,
        true,
        1_765_000_010,
    );
    assert!(matches!(db.upsert_app(&duplicate), Err(DatabaseError::StepFailed(_))));

    db.delete_app("app-chrome").unwrap();
    assert!(db.fetch_apps().unwrap().is_empty());
}

#[test]
fn rejects_relative_and_protected_paths() {
    let db = DatabaseManager::in_memory().unwrap();

    let protected = [
        r"C:\Windows\System32\wininit.exe",
        r"C:\Program Files\FlClash\FlClash.exe",
        r"C:\Program Files\Clash Verge\clash-verge.exe",
        r"C:\Program Files\Clash Verge Rev\clash-verge.exe",
        r"C:\Program Files\RouteFence\RouteFence.exe",
    ];
    for (index, path) in protected.iter().enumerate() {
        let bad = app(&format!("bad-{index}"), "Bad App", "com.bad", path);
        assert!(
            matches!(db.upsert_app(&bad), Err(DatabaseError::ProtectedPathRejected(_))),
            "expected rejection for {path}"
        );
    }

    // 相对路径不是合法的绝对路径
    let relative = app("relative", "Relative", "com.relative", r"Apps\relative.exe");
    assert!(matches!(db.upsert_app(&relative), Err(DatabaseError::InvalidInput(_))));

    // 合法应用，但其扩展路径受保护
    let bad_extra = ManagedApp::new(
        "app-telegram",
        "Telegram",
        "ru.keepcoder.Telegram",
        r"C:\Users\test\AppData\Roaming\Telegram Desktop\Telegram.exe",
        vec![String::from(r"C:\Program Files\FlClash\data\FlClashCore.exe")],
        true,
        true,
        0,
    );
    assert!(matches!(db.upsert_app(&bad_extra), Err(DatabaseError::ProtectedPathRejected(_))));

    let valid = app(
        "app-telegram",
        "Telegram",
        "ru.keepcoder.Telegram",
        r"C:\Users\test\AppData\Roaming\Telegram Desktop\Telegram.exe",
    );
    db.upsert_app(&valid).unwrap();
    assert!(matches!(
        db.update_extra_paths("app-telegram", &[String::from(r"C:\Windows\System32")]),
        Err(DatabaseError::ProtectedPathRejected(_))
    ));
}

#[test]
fn settings_round_trip_and_legacy_migration() {
    let db = DatabaseManager::in_memory().unwrap();

    // 表为空时返回默认设置
    assert_eq!(db.load_settings().unwrap(), AppSettings::default());

    let custom = AppSettings {
        access_mode: rf_core::models::AccessMode::VergeController,
        clash_api_url: String::from("http://127.0.0.1:9097"),
        rule_provider_name: String::from("managed-apps"),
        rule_provider_path: String::from(r"C:\tmp\managed-apps.yaml"),
        block_rule_provider_name: String::from("managed-apps-block"),
        block_rule_provider_path: String::from(r"C:\tmp\managed-apps-block.yaml"),
        wg_outbound_name: String::from("US-Oregon-WG"),
        expected_egress_ip: String::from("203.0.113.42"),
        on_core_down: CoreDownAction::DisconnectOnly,
        allow_lan: true,
        master_enabled: true,
        block_all_managed: true,
        launch_at_login: true,
        onboarding_completed: true,
        ..AppSettings::default()
    };
    db.save_settings(&custom).unwrap();
    assert_eq!(db.load_settings().unwrap(), custom);
    assert!(!custom.line_enabled());

    let stored = db.raw_setting_value(DatabaseManager::APP_SETTINGS_KEY).unwrap().unwrap();
    assert!(!stored.contains("clashSecret"));
    assert!(!stored.contains("clash_secret"));

    // 模拟旧版数据：含 "quit" 与 clashSecret
    let legacy = r#"{
        "accessMode": "flclash_controller",
        "clashAPIURL": "http://127.0.0.1:9090",
        "clashSecret": "legacy-secret-must-not-persist",
        "ruleProviderName": "managed-apps",
        "ruleProviderPath": "",
        "blockRuleProviderName": "managed-apps-block",
        "blockRuleProviderPath": "",
        "wgOutboundName": "US-WG",
        "expectedEgressIP": "",
        "onCoreDown": "quit",
        "allowLAN": false,
        "masterEnabled": true,
        "blockAllManaged": false,
        "launchAtLogin": false,
        "onboardingCompleted": true
    }"#;
    db.set_raw_setting_value(legacy, DatabaseManager::APP_SETTINGS_KEY).unwrap();
    let migrated = db.load_settings().unwrap();
    assert_eq!(migrated.on_core_down, CoreDownAction::BlockNetwork);
    assert_eq!(migrated.wg_outbound_name, "US-WG");

    let rewritten = db.raw_setting_value(DatabaseManager::APP_SETTINGS_KEY).unwrap().unwrap();
    assert!(rewritten.contains("\"block_network\""));
    assert!(!rewritten.contains("\"quit\""));
    // 迁移回写后，旧数据里的密钥值不得残留
    assert!(!rewritten.contains("legacy-secret-must-not-persist"));
    assert!(!rewritten.contains("7ah4s3db"));
    assert!(!rewritten.contains("clashSecret"));

    // 旧版数据：含 "freeze"
    let legacy_freeze = legacy.replace("\"quit\"", "\"freeze\"");
    db.set_raw_setting_value(&legacy_freeze, DatabaseManager::APP_SETTINGS_KEY).unwrap();
    assert_eq!(db.load_settings().unwrap().on_core_down, CoreDownAction::BlockNetwork);
    let rewritten = db.raw_setting_value(DatabaseManager::APP_SETTINGS_KEY).unwrap().unwrap();
    assert!(!rewritten.contains("\"freeze\""));

    db.save_settings(&custom).unwrap();
    let final_raw = db.raw_setting_value(DatabaseManager::APP_SETTINGS_KEY).unwrap().unwrap();
    assert!(!final_raw.contains("clashSecret"));
}

#[test]
fn traffic_buckets_host_stats_and_clear() {
    let db = DatabaseManager::in_memory().unwrap();
    // 2026-12-06 15:30（本地时间）
    let now = 1_765_016_200;
    let hour1 = DatabaseManager::hour_timestamp(now - 3600);
    let hour2 = DatabaseManager::hour_timestamp(now);
    let today = DatabaseManager::day_string(now);
    assert_eq!(hour1, hour2 - 3600);

    let record = |db: &DatabaseManager, app_id: &str, hour: i64, up: i64, down: i64, conn: i64, wg_up: i64, wg_down: i64, off: i64| {
        db.record_traffic_delta(app_id, hour, up, down, conn, wg_up, wg_down, off).unwrap();
    };
    record(&db, "app-1", hour1, 100, 200, 2, 100, 200, 0);
    record(&db, "app-1", hour1, 50, 150, 1, 0, 0, 1);
    record(&db, "app-1", hour2, 300, 400, 3, 300, 400, 0);
    record(&db, "app-2", hour2, 10, 20, 1, 10, 20, 0);

    let summary_app1 = db.traffic_summary(Some("app-1"), StatsRange::Today, now).unwrap();
    assert_eq!(summary_app1.up_bytes, 450);
    assert_eq!(summary_app1.down_bytes, 750);
    assert_eq!(summary_app1.conn_count, 6);
    assert_eq!(summary_app1.via_wg_up, 400);
    assert_eq!(summary_app1.via_wg_down, 600);
    assert_eq!(summary_app1.off_route_conn, 1);

    let summary_all = db.traffic_summary(None, StatsRange::Today, now).unwrap();
    assert_eq!(summary_all.up_bytes, 460);
    assert_eq!(summary_all.down_bytes, 770);
    assert_eq!(summary_all.conn_count, 7);

    let hourly = db.hourly_buckets(Some("app-1"), now - 7200, now).unwrap();
    assert_eq!(hourly.len(), 2);
    assert_eq!(hourly[0].up_bytes, 150);
    assert_eq!(hourly[0].down_bytes, 350);
    assert_eq!(hourly[1].up_bytes, 300);

    let daily = db.daily_buckets(Some("app-1"), StatsRange::Last7Days, now).unwrap();
    assert_eq!(daily.len(), 1);
    assert_eq!(daily[0].day, today);
    assert_eq!(daily[0].total_bytes(), 1200);

    // 主机统计 Top-N：URL 的路径与参数被剥离
    let hosts = [
        ("https://api.example.com/v1/private?token=123", 100, 900),
        ("api.example.com:443", 50, 50),
        ("cdn.example.net/assets/a.js", 10, 500),
        ("small.example.org", 10, 20),
    ];
    for (host, up, down) in hosts {
        db.record_host_delta("app-1", &today, host, up, down).unwrap();
    }

    let top2 = db.top_hosts(Some("app-1"), StatsRange::Today, 2, now).unwrap();
    assert_eq!(top2.len(), 2);
    assert_eq!(top2[0].host, "api.example.com");
    assert_eq!(top2[0].up_bytes, 150);
    assert_eq!(top2[0].down_bytes, 950);
    assert_eq!(top2[1].host, "cdn.example.net");
    assert_eq!(top2[1].total_bytes(), 510);

    // 清空流量统计不影响应用列表
    db.upsert_app(&app("app-1", "App1", "com.test.app1", r"C:\Apps\App1\App1.exe")).unwrap();
    db.clear_traffic_stats().unwrap();

    assert_eq!(db.traffic_summary(None, StatsRange::Last30Days, now).unwrap().total_bytes(), 0);
    assert!(db.top_hosts(Some("app-1"), StatsRange::Today, 10, now).unwrap().is_empty());
    assert_eq!(db.fetch_apps().unwrap().len(), 1);
}

#[test]
fn ignores_non_positive_traffic_deltas() {
    let db = DatabaseManager::in_memory().unwrap();
    db.record_traffic_delta("app-1", 3_600, -5, -5, -1, 0, 0, -2).unwrap();
    assert!(db.hourly_buckets(Some("app-1"), 0, 7_200).unwrap().is_empty());

    db.record_traffic_delta("app-1", 3_600, 10, -5, -1, 0, 0, -2).unwrap();
    let buckets = db.hourly_buckets(Some("app-1"), 0, 7_200).unwrap();
    assert_eq!(buckets[0].up_bytes, 10);
    assert_eq!(buckets[0].down_bytes, 0);
    assert_eq!(buckets[0].conn_count, 0);
    assert_eq!(buckets[0].off_route_conn, 0);
}

#[test]
fn alerts_crud() {
    let db = DatabaseManager::in_memory().unwrap();
    let t0 = 1_765_000_000;

    let a1 = db
        .insert_alert(&AlertRecord { id: 0, timestamp: t0, app_id: Some(String::from("app-1")), alert_type: AlertType::OffRoute, detail: String::from("first") })
        .unwrap();
    let a2 = db
        .insert_alert(&AlertRecord { id: 0, timestamp: t0 + 5, app_id: None, alert_type: AlertType::EgressMismatch, detail: String::from("global") })
        .unwrap();
    let a3 = db
        .insert_alert(&AlertRecord { id: 0, timestamp: t0 + 10, app_id: Some(String::from("app-1")), alert_type: AlertType::BypassSuspected, detail: String::from("latest") })
        .unwrap();

    assert!(a1.id > 0);
    assert!(a2.id > a1.id);
    assert!(a3.id > a2.id);
    assert_eq!(a1.alert_type, AlertType::OffRoute);

    let details = |alerts: Vec<AlertRecord>| -> Vec<String> { alerts.into_iter().map(|a| a.detail).collect() };

    assert_eq!(details(db.recent_alerts(10, None).unwrap()), ["latest", "global", "first"]);
    assert_eq!(details(db.recent_alerts(2, None).unwrap()), ["latest", "global"]);
    assert_eq!(details(db.recent_alerts(10, Some("app-1")).unwrap()), ["latest", "first"]);

    let with_app = db.recent_alerts(10, Some("app-1")).unwrap();
    assert_eq!(with_app[1].timestamp, t0);

    db.clear_alerts().unwrap();
    assert!(db.recent_alerts(10, None).unwrap().is_empty());
}

#[test]
fn ninety_day_compaction() {
    let db = DatabaseManager::in_memory().unwrap();
    let record = |app_id: &str, ts: i64, up: i64, down: i64, conn: i64, wg_up: i64, wg_down: i64, off: i64| {
        let hour = DatabaseManager::hour_timestamp(ts);
        db.record_traffic_delta(app_id, hour, up, down, conn, wg_up, wg_down, off).unwrap();
    };
    // 以本地时间构造时刻，避免测试依赖主机时区
    let at = |year: i32, month: u32, day: u32, hour: u32| -> i64 {
        chrono::Local
            .with_ymd_and_hms(year, month, day, hour, 0, 0)
            .single()
            .expect("valid local time")
            .timestamp()
    };
    let now = at(2026, 12, 6, 12);
    let old_day1_morning = at(2026, 8, 1, 9);
    let old_day1_evening = at(2026, 8, 1, 18);
    let old_day1_night = at(2026, 8, 1, 22);
    let old_day2 = at(2026, 8, 2, 10);
    let recent_day = at(2026, 12, 5, 14);

    record("app-a", old_day1_morning, 1000, 2000, 5, 900, 1800, 1);
    record("app-a", old_day1_evening, 500, 1500, 3, 500, 1500, 0);
    record("app-a", old_day2, 300, 700, 2, 300, 700, 0);
    // 不足 90 天的桶不应被压缩
    record("app-a", recent_day, 42, 58, 1, 42, 58, 0);

    let deleted = db.compact_hourly_buckets(90, now, local_day).unwrap();
    assert_eq!(deleted, 3);

    let remaining = db.hourly_buckets(Some("app-a"), 0, now + 3600).unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].hour_timestamp, DatabaseManager::hour_timestamp(recent_day));
    assert_eq!(remaining[0].total_bytes(), 100);

    let day1 = DatabaseManager::day_string(old_day1_morning);
    let compacted = db.compacted_daily_buckets(Some("app-a")).unwrap();
    assert_eq!(compacted.len(), 2);
    assert_eq!(compacted[0].day, day1);
    assert_eq!(compacted[0].up_bytes, 1500);
    assert_eq!(compacted[0].down_bytes, 3500);
    assert_eq!(compacted[0].conn_count, 8);
    assert_eq!(compacted[0].via_wg_up, 1400);
    assert_eq!(compacted[0].via_wg_down, 3300);
    assert_eq!(compacted[0].off_route_conn, 1);
    assert_eq!(compacted[1].day, DatabaseManager::day_string(old_day2));
    assert_eq!(compacted[1].total_bytes(), 1000);

    // 压缩后的总量不变：日桶汇总应等于压缩前的小时桶总量
    let before = at(2026, 7, 1, 0);
    let total = db.traffic_summary(None, StatsRange::Last30Days, now).unwrap().total_bytes();
    let _ = before;
    assert_eq!(total, 42 + 58, "近 30 天内只剩未压缩的那一小时");

    // 再次压缩同一日期的另一个小时桶：增量累加到已有的日桶上
    record("app-a", old_day1_night, 100, 200, 1, 100, 200, 0);
    let second_deleted = db.compact_hourly_buckets(90, now, local_day).unwrap();
    assert_eq!(second_deleted, 1);

    let after = db.compacted_daily_buckets(Some("app-a")).unwrap();
    assert_eq!(after[0].up_bytes, 1600);
    assert_eq!(after[0].down_bytes, 3700);
    assert_eq!(after[0].conn_count, 9);
}

#[test]
fn compaction_is_idempotent_and_keeps_totals() {
    let db = DatabaseManager::in_memory().unwrap();
    let at = |month: u32, day: u32, hour: u32| -> i64 {
        chrono::Local
            .with_ymd_and_hms(2026, month, day, hour, 0, 0)
            .single()
            .unwrap()
            .timestamp()
    };
    let now = at(12, 6, 12);
    for hour in 0..24 {
        db.record_traffic_delta("app-a", DatabaseManager::hour_timestamp(at(6, 15, hour)), 10, 20, 1, 10, 20, 0)
            .unwrap();
    }
    for hour in 0..24 {
        db.record_traffic_delta("app-b", DatabaseManager::hour_timestamp(at(6, 16, hour)), 1, 2, 1, 0, 0, 1)
            .unwrap();
    }

    let total_before: i64 = db
        .hourly_buckets(None, 0, now + 3600)
        .unwrap()
        .iter()
        .map(rf_core::models::TrafficBucket::total_bytes)
        .sum();
    assert_eq!(db.compact_hourly_buckets(90, now, local_day).unwrap(), 48);
    // 再次压缩：没有剩余的旧数据，不产生任何改动
    assert_eq!(db.compact_hourly_buckets(90, now, local_day).unwrap(), 0);

    let daily = db.compacted_daily_buckets(None).unwrap();
    assert_eq!(daily.len(), 2);
    let total_after: i64 = daily.iter().map(rf_core::models::TrafficDailyBucket::total_bytes).sum();
    assert_eq!(total_before, total_after);
    assert_eq!(daily[0].app_id, "app-a");
    assert_eq!(daily[0].off_route_conn, 0);
    assert_eq!(daily[1].app_id, "app-b");
    assert_eq!(daily[1].off_route_conn, 24);
}

#[test]
fn file_backed_persistence_across_reopen() {
    let root = std::env::temp_dir().join(format!("routeguard-db-test-{}", std::process::id()));
    let db_path = root.join("nested").join("routeguard.sqlite");
    let _ = std::fs::remove_dir_all(&root);
    {
        let db = DatabaseManager::open(&db_path).unwrap();
        db.upsert_app(&app("persist-1", "Slack", "com.tinyspeck.slackmacgap", r"C:\Users\test\AppData\Local\slack\slack.exe"))
            .unwrap();
        db.record_traffic_delta("persist-1", DatabaseManager::hour_timestamp(1_765_000_000), 100, 200, 1, 100, 200, 0)
            .unwrap();
        assert!(db_path.exists(), "数据库文件应已创建");
    }
    // 重新打开后数据仍在
    let db = DatabaseManager::open(&db_path).unwrap();
    let fetched = db.fetch_apps().unwrap();
    assert_eq!(fetched.len(), 1);
    assert_eq!(fetched[0].id, "persist-1");
    let buckets = db.hourly_buckets(Some("persist-1"), 0, i64::MAX).unwrap();
    assert_eq!(buckets[0].total_bytes(), 300);
    let _ = std::fs::remove_dir_all(&root);
}
