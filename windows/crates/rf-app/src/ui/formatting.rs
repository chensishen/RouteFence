//! 界面格式化辅助函数（移植自 macOS 版 `FormattingHelpers.swift`）。
//!
//! 全部是纯函数，不依赖界面状态。

use chrono::{Local, TimeZone};

use rf_core::models::{AccessMode, ClashDiscoveryResult};

use rf_proto::GuardianState;

use crate::integration::GuardianInstallState;

/// 把字节数格式化为二进制单位字符串（如 `1.5 MB`、`3 KB`）；负数按 0 处理。
pub fn bytes(count: i64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let clamped = count.max(0) as f64;
    if clamped < 1024.0 {
        return format!("{clamped:.0} {}", UNITS[0]);
    }
    let mut value = clamped;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    let digits = if value < 10.0 { 1 } else { 0 };
    format!("{value:.digits$} {}", UNITS[unit])
}

/// 计算百分比字符串；分母不为正数时返回破折号。
pub fn percentage(numerator: i64, denominator: i64) -> String {
    if denominator <= 0 {
        return String::from("—");
    }
    let ratio = (numerator.max(0) as f64 / denominator as f64).min(1.0);
    format!("{:.1}%", ratio * 100.0)
}

/// 把 Unix 秒格式化为本地时间 `MM-DD HH:MM:SS`。
pub fn short_date_time(timestamp: i64) -> String {
    match Local.timestamp_opt(timestamp, 0).single() {
        Some(time) => time.format("%m-%d %H:%M:%S").to_string(),
        None => String::from("—"),
    }
}

/// 把 Unix 秒格式化为本地时间的小时标签 `HH:00`。
pub fn hour_label(timestamp: i64) -> String {
    match Local.timestamp_opt(timestamp, 0).single() {
        Some(time) => time.format("%H:00").to_string(),
        None => String::from("--:00"),
    }
}

/// 把 `YYYY-MM-DD` 格式的日期缩短为 `MM-DD`。
pub fn short_day_label(day: &str) -> String {
    if day.chars().count() >= 10 {
        day.chars().skip(5).collect()
    } else {
        day.to_string()
    }
}

/// 当前本地日期零点的 Unix 秒。
pub fn start_of_today(now: i64) -> i64 {
    let Some(time) = Local.timestamp_opt(now, 0).single() else {
        return now;
    };
    let naive = time.date_naive().and_hms_opt(0, 0, 0).expect("midnight is a valid time");
    Local.from_local_datetime(&naive).earliest().map_or(now, |t| t.timestamp())
}

/// 根据最大的数值选择合适的纵轴单位：返回（每单位字节数，单位后缀）。
pub fn axis_unit(max_bytes: i64) -> (f64, &'static str) {
    let max = max_bytes.max(0) as f64;
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * KIB;
    const GIB: f64 = MIB * KIB;
    if max >= GIB {
        (GIB, "GiB")
    } else if max >= MIB {
        (MIB, "MiB")
    } else {
        (KIB, "KiB")
    }
}

/// 生成一组等距、易读的刻度，最后一个刻度不小于 `max_bytes`（轴线按它定高度）。
pub fn axis_ticks(max_bytes: i64, count: usize) -> Vec<i64> {
    if max_bytes <= 0 || count == 0 {
        return Vec::new();
    }
    // 步长至少为 1 字节，避免极小数值在取整后产生重复刻度。
    let step = nice_step(max_bytes as f64 / count as f64).max(1.0);
    let tick_count = (max_bytes as f64 / step).ceil().max(1.0) as usize;
    (1..=tick_count).map(|i| (step * i as f64).round() as i64).collect()
}

/// 把任意步长取整为 1、2、5 乘以 10 的整数次幂，使刻度易读。
fn nice_step(raw: f64) -> f64 {
    if raw <= 0.0 || !raw.is_finite() {
        return 1.0;
    }
    let exponent = raw.log10().floor();
    let magnitude = 10f64.powi(exponent as i32);
    let fraction = raw / magnitude;
    let nice = if fraction <= 1.0 {
        1.0
    } else if fraction <= 2.0 {
        2.0
    } else if fraction <= 5.0 {
        5.0
    } else {
        10.0
    };
    nice * magnitude
}

/// 当前 Unix 秒。
pub fn now() -> i64 {
    Local::now().timestamp()
}

/// 生成一个不依赖外部库的唯一标识（当前毫秒时间戳加计数器）。
pub fn unique_id() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let count = COUNTER.fetch_add(1, Ordering::Relaxed);
    let millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    format!("{millis:x}-{count:x}")
}

/// 统计区间的中文名称（与 macOS 版的 `StatsRange.rawValue` 一致）。
pub fn stats_range_name(range: rf_core::models::StatsRange) -> &'static str {
    match range {
        rf_core::models::StatsRange::Today => "今日",
        rf_core::models::StatsRange::Last7Days => "近 7 天",
        rf_core::models::StatsRange::Last30Days => "近 30 天",
    }
}

/// 客户端接入模式的简称。
pub fn access_mode_short_name(mode: AccessMode) -> &'static str {
    match mode {
        AccessMode::FlClashController => "FlClash",
        AccessMode::VergeController => "Clash Verge Rev",
        AccessMode::StandaloneCore => "独立 Mihomo",
    }
}

/// 探测结果的传输方式标签。
pub fn transport_label(result: &ClashDiscoveryResult) -> &'static str {
    if result.is_service_mode {
        "Service Socket"
    } else if result.api_url.starts_with("unix://") {
        "Unix Socket"
    } else {
        "HTTP Loopback"
    }
}

/// 守护进程状态的显示名称。
pub fn guardian_state_name(state: GuardianState) -> &'static str {
    match state {
        GuardianState::Paused => "已暂停（paused）",
        GuardianState::YieldedToVpn => "已让权至 VPN（yieldedToVPN）",
        GuardianState::Blocking => "正在封闭围栏（blocking）",
    }
}

/// 守护服务安装状态的显示名称。
pub fn install_state_label(state: GuardianInstallState) -> &'static str {
    match state {
        GuardianInstallState::NotInstalled => "未安装",
        GuardianInstallState::InstalledUpToDate => "已安装且为最新",
        GuardianInstallState::UpdateRequired => "检测到新版本，需重新授权",
        GuardianInstallState::BundledHelperMissing => "未找到守护程序文件",
    }
}
