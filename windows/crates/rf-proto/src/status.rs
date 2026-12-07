//! `GuardianStatus`：守护进程上报的状态快照。
//!
//! `daemon_pid` 为 `u32`（Windows PID 为 `DWORD`），`updated_at` 为 Unix 毫秒 `u64`。

use serde::{Deserialize, Serialize};

use crate::GuardianState;

/// 对应 Swift `GuardianStatus`。JSON 键与 Swift 版一致（`daemonPID`、`mihomoPID` 等）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GuardianStatus {
    pub state: GuardianState,
    #[serde(rename = "daemonPID")]
    pub daemon_pid: u32,
    #[serde(rename = "mihomoPID")]
    pub mihomo_pid: Option<u32>,
    #[serde(rename = "mihomoRunning")]
    pub mihomo_running: bool,
    /// Windows 版不安装拆分路由，恒为 `false`；字段保留以兼容 IPC 帧。
    #[serde(rename = "routesInstalled")]
    pub routes_installed: bool,
    /// Windows 版不安装拆分路由，恒为 `false`；字段保留以兼容 IPC 帧。
    #[serde(rename = "ipv6RoutesInstalled")]
    pub ipv6_routes_installed: bool,
    #[serde(rename = "tunActive")]
    pub tun_active: bool,
    #[serde(rename = "binaryVersion")]
    pub binary_version: String,
    #[serde(rename = "lastError")]
    pub last_error: Option<String>,
    /// Unix 毫秒时间戳（Swift 版为 `Date`，经 ISO-8601 或 Double 编码）。
    #[serde(rename = "updatedAt")]
    pub updated_at: u64,
}

impl Default for GuardianStatus {
    fn default() -> Self {
        Self::new()
    }
}

impl GuardianStatus {
    /// 对应 Swift `GuardianStatus()` 默认构造。
    pub fn new() -> Self {
        Self {
            state: GuardianState::Paused,
            daemon_pid: 0,
            mihomo_pid: None,
            mihomo_running: false,
            routes_installed: false,
            ipv6_routes_installed: false,
            tun_active: false,
            binary_version: String::from(rf_core::models::paths::DAEMON_BINARY_VERSION),
            last_error: None,
            updated_at: 0,
        }
    }
}
