//! 格式化辅助函数的单元测试。

use chrono::{FixedOffset, Local, TimeZone};

use rf_core::models::{AccessMode, ClashDiscoveryResult};
use rf_proto::GuardianState;

use crate::integration::GuardianInstallState;

use super::formatting::*;

#[test]
fn bytes_uses_binary_units() {
    assert_eq!(bytes(0), "0 B");
    assert_eq!(bytes(512), "512 B");
    assert_eq!(bytes(1024), "1.0 KB");
    assert_eq!(bytes(1536), "1.5 KB");
    assert_eq!(bytes(12 * 1024), "12 KB");
    assert_eq!(bytes(1024 * 1024), "1.0 MB");
    assert_eq!(bytes(3 * 1024 * 1024 * 1024), "3.0 GB");
    assert_eq!(bytes(-5), "0 B");
}

#[test]
fn percentage_clamps_and_handles_zero_denominator() {
    assert_eq!(percentage(1, 2), "50.0%");
    assert_eq!(percentage(3, 2), "100.0%");
    assert_eq!(percentage(-3, 2), "0.0%");
    assert_eq!(percentage(1, 0), "—");
}

#[test]
fn day_label_keeps_last_five_characters() {
    assert_eq!(short_day_label("2026-12-07"), "12-07");
    assert_eq!(short_day_label("12-07"), "12-07");
    assert_eq!(short_day_label(""), "");
}

#[test]
fn axis_unit_scales_with_maximum() {
    assert_eq!(axis_unit(0), (1024.0, "KiB"));
    assert_eq!(axis_unit(1023 * 1024), (1024.0, "KiB"));
    assert_eq!(axis_unit(1024 * 1024), (1024.0 * 1024.0, "MiB"));
    assert_eq!(axis_unit(1024 * 1024 * 1024), (1024.0 * 1024.0 * 1024.0, "GiB"));
}

#[test]
fn axis_ticks_use_readable_steps_and_cover_the_maximum() {
    assert_eq!(axis_ticks(0, 4), Vec::<i64>::new());
    assert_eq!(axis_ticks(100, 0), Vec::<i64>::new());

    // 步长只取 1 / 2 / 5 乘以 10 的整数次幂。
    assert_eq!(axis_ticks(100, 4), vec![50, 100]);
    assert_eq!(axis_ticks(80, 4), vec![20, 40, 60, 80]);
    assert_eq!(axis_ticks(1000, 4), vec![500, 1000]);

    // 最大值不是步长整数倍时，刻度要向上覆盖到它，否则最高的一根柱子没有对应刻度。
    assert_eq!(axis_ticks(900, 3), vec![500, 1000]);
    assert_eq!(axis_ticks(1023, 4), vec![500, 1000, 1500]);
    assert_eq!(axis_ticks(1, 4), vec![1]);
}

#[test]
fn start_of_today_is_a_local_midnight() {
    let zone = FixedOffset::east_opt(8 * 3600).expect("valid offset");
    let noon = zone.with_ymd_and_hms(2026, 12, 7, 12, 30, 0).unwrap().timestamp();
    let local_noon = Local.timestamp_opt(noon, 0).single().unwrap();
    let expected = local_noon.date_naive().and_hms_opt(0, 0, 0).unwrap();
    let expected = Local.from_local_datetime(&expected).earliest().unwrap().timestamp();

    assert_eq!(start_of_today(noon), expected);
    assert_eq!(start_of_today(expected), expected);
}

#[test]
fn time_labels_have_expected_shape() {
    // 用本机时区构造一个已知时刻，避免测试依赖机器所在的时区。
    let local = Local.with_ymd_and_hms(2026, 12, 7, 9, 5, 0).unwrap();
    let stamp = local.timestamp();

    assert_eq!(hour_label(stamp), "09:00");
    assert_eq!(short_date_time(stamp), "12-07 09:05:00");
    assert_eq!(short_date_time(i64::MAX), "—");
    assert_eq!(hour_label(i64::MAX), "--:00");
}

#[test]
fn labels_follow_macos_wording() {
    assert_eq!(access_mode_short_name(AccessMode::FlClashController), "FlClash");
    assert_eq!(access_mode_short_name(AccessMode::VergeController), "Clash Verge Rev");
    assert_eq!(access_mode_short_name(AccessMode::StandaloneCore), "独立 Mihomo");

    let mut result = ClashDiscoveryResult::default();
    result.api_url = String::from("http://127.0.0.1:9090");
    assert_eq!(transport_label(&result), "HTTP Loopback");
    result.api_url = String::from("unix:///run/verge.sock");
    assert_eq!(transport_label(&result), "Unix Socket");
    result.is_service_mode = true;
    assert_eq!(transport_label(&result), "Service Socket");

    assert_eq!(guardian_state_name(GuardianState::Paused), "已暂停（paused）");
    assert_eq!(
        guardian_state_name(GuardianState::YieldedToVpn),
        "已让权至 VPN（yieldedToVPN）"
    );
    assert_eq!(guardian_state_name(GuardianState::Blocking), "正在封闭围栏（blocking）");
    assert_eq!(install_state_label(GuardianInstallState::NotInstalled), "未安装");
    assert_eq!(install_state_label(GuardianInstallState::InstalledUpToDate), "已安装且为最新");
}

#[test]
fn unique_ids_are_distinct() {
    let first = unique_id();
    let second = unique_id();
    assert_ne!(first, second);
}
