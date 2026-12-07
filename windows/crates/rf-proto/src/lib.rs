//! 守护进程 IPC 协议类型。
//!
//! 移植自 `Sources/RouteGuardCore/Guardian/GuardianModels.swift`。JSON 字段名与 Swift 版
//! 保持一致（`masterEnabled`、`vpnHealthy` 等）；字段级 `#[serde(default)]` 提供向前兼容。
//!
//! Swift 版 macOS 专有的 `GuardianRouteTable`（拆分路由表）不移植：Windows 守护不走拆分路由。

pub mod guardian_config;
pub mod guardian_state;
pub mod ipc;
pub mod status;

pub use guardian_config::{GuardianAppEntry, GuardianConfig};
pub use guardian_state::GuardianState;
pub use ipc::{GuardianIPCCommand, GuardianIPCRequest, GuardianIPCResponse};
pub use status::GuardianStatus;
