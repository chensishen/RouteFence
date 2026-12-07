//! 守护进程决策引擎（纯函数状态机）。
//!
//! IPC 客户端与安装器依赖 `rf-proto` 的协议类型，而 `rf-proto` 反过来依赖 `rf-core`
//! （为避免循环依赖），因此客户端与安装器放在唯一使用它们的界面集成层
//! `rf-app/src/integration/`（`guardian_ipc.rs` / `guardian_installer.rs`）。本模块只保留
//! 可移植、无外部依赖的决策状态机 [`decision_engine`]。
pub mod decision_engine;
