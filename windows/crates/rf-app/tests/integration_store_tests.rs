//! `RealStore` 的真实后端集成测试：在临时（内存）SQLite 上验证设置、应用、告警、
//! 流量汇总与手动密钥路径。

use std::sync::Arc;

use rf_app::integration::backends::RealStore;
use rf_app::integration::Store;
use rf_core::models::{AlertRecord, AlertType, AppSettings, ManagedApp, StatsRange};
use rf_core::storage::database::DatabaseManager;

fn store() -> (RealStore, Arc<DatabaseManager>) {
    let database = Arc::new(DatabaseManager::in_memory().expect("内存数据库"));
    let store = RealStore::for_tests(database.clone());
    (store, database)
}

fn app(id: &str, path: &str) -> ManagedApp {
    ManagedApp::new(id, id, id, path, Vec::new(), true, true, 0)
}

#[test]
fn settings_roundtrip() {
    let (mut store, _db) = store();
    let mut settings = store.load_settings().expect("初始设置");
    assert_eq!(settings, AppSettings::default());

    settings.wg_outbound_name = String::from("WG-Node");
    settings.allow_lan = true;
    store.save_settings(&settings).expect("保存设置");

    let loaded = store.load_settings().expect("重新读取设置");
    assert_eq!(loaded.wg_outbound_name, "WG-Node");
    assert!(loaded.allow_lan);
}

#[test]
fn apps_crud_roundtrip() {
    let (mut store, _db) = store();
    let first = app("a1", r"C:\Apps\One.exe");
    store.upsert_app(&first).expect("插入应用");

    let apps = store.load_apps().expect("读取应用");
    assert_eq!(apps.len(), 1);
    assert_eq!(apps[0].id, "a1");

    store.set_app_enabled("a1", false).expect("停用应用");
    store
        .update_extra_paths("a1", &[String::from(r"C:\Apps\Helper.exe")])
        .expect("更新扩展路径");
    let apps = store.load_apps().expect("再次读取应用");
    assert!(!apps[0].enabled);
    assert_eq!(apps[0].extra_paths, vec![String::from(r"C:\Apps\Helper.exe")]);

    store.delete_app("a1").expect("删除应用");
    assert!(store.load_apps().expect("删除后读取").is_empty());
}

#[test]
fn alerts_roundtrip() {
    let (mut store, _db) = store();
    let record = AlertRecord {
        id: 0,
        timestamp: 1_000,
        app_id: Some(String::from("a1")),
        alert_type: AlertType::OffRoute,
        detail: String::from("出站偏离"),
    };
    let inserted = store.insert_alert(&record).expect("插入告警");
    assert!(inserted.id > 0);

    let recent = store.recent_alerts(10).expect("读取告警");
    assert_eq!(recent.len(), 1);
    assert_eq!(recent[0].detail, "出站偏离");

    store.clear_alerts().expect("清空告警");
    assert!(store.recent_alerts(10).expect("清空后读取").is_empty());
}

#[test]
fn traffic_summary_reads_recorded_buckets() {
    let database = Arc::new(DatabaseManager::in_memory().expect("内存数据库"));
    let mut store = RealStore::for_tests(database.clone());

    let now = 1_700_000_000i64;
    let hour = DatabaseManager::hour_timestamp(now);
    database
        .record_traffic_delta("a1", hour, 1024, 2048, 1, 1024, 2048, 0)
        .expect("记录流量");

    let summary = store
        .traffic_summary(None, StatsRange::Today, now)
        .expect("流量汇总");
    assert_eq!(summary.up_bytes, 1024);
    assert_eq!(summary.down_bytes, 2048);

    let buckets = store
        .hourly_buckets(None, now - 86_400, now)
        .expect("小时桶");
    assert_eq!(buckets.len(), 1);
    assert_eq!(buckets[0].up_bytes, 1024);

    store.clear_traffic_stats().expect("清空统计");
    let summary = store
        .traffic_summary(None, StatsRange::Today, now)
        .expect("清空后汇总");
    assert_eq!(summary.total_bytes(), 0);
}

#[test]
fn manual_secret_is_optional_on_this_platform() {
    // 未保存过时必须返回空值而不是错误（Windows 凭据库把「未找到」误报为错误，曾由 CI 抓出）。
    let (mut store, _db) = store();
    assert_eq!(store.load_manual_secret().expect("读取手动密钥"), None);

    if cfg!(windows) {
        // Windows 上凭据库可用，做一次完整的写入 / 读取 / 删除往返（使用测试专用服务名）。
        store.save_manual_secret("s3cr3t").expect("保存手动密钥");
        assert_eq!(
            store.load_manual_secret().expect("重新读取手动密钥").as_deref(),
            Some("s3cr3t")
        );
    }

    store.delete_manual_secret().expect("删除手动密钥");
    assert_eq!(store.load_manual_secret().expect("删除后读取手动密钥"), None);
}
