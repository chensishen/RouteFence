//! `GuardianState`：守护进程状态机（`paused` / `yielded_to_vpn` / `blocking`）。

use serde::{Deserialize, Serialize};

/// 对应 Swift `GuardianState`（rawValue 分别为 `paused` / `yieldedToVPN` / `blocking`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GuardianState {
    #[serde(rename = "paused")]
    Paused,
    #[serde(rename = "yieldedToVPN")]
    YieldedToVpn,
    #[serde(rename = "blocking")]
    Blocking,
}
