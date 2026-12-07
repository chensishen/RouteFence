//! 守护进程 IPC 协议类型与传输层。
//!
//! 移植自 `Sources/RouteGuardCore/Guardian/GuardianModels.swift`。JSON 字段名与 Swift 版
//! 保持一致（`masterEnabled`、`vpnHealthy` 等）；字段级 `#[serde(default)]` 提供向前兼容。
//!
//! Swift 版 macOS 专有的 `GuardianRouteTable`（拆分路由表）不移植：Windows 守护不走拆分路由。
//!
//! # 传输层（Windows）
//!
//! 帧编解码（[`frame`]）、对端放行决策（[`peer_auth`]）与管道安全描述符构造
//! （[`pipe_security`]）是不依赖 Windows API 的纯函数，可在 macOS 上测试。
//! 命名管道服务端/客户端（`pipe_win` / `pipe_client_win`）仅在 `cfg(windows)` 下编译。

pub mod frame;
pub mod guardian_config;
pub mod guardian_state;
pub mod ipc;
pub mod peer_auth;
pub mod pipe_security;
pub mod status;

#[cfg(windows)]
pub mod pipe_client_win;
#[cfg(windows)]
pub mod pipe_win;

pub use guardian_config::{GuardianAppEntry, GuardianConfig};
pub use guardian_state::GuardianState;
pub use ipc::{GuardianIPCCommand, GuardianIPCRequest, GuardianIPCResponse};
pub use status::GuardianStatus;
