//! Windows 断网守护服务（`rf-daemon`）。
//!
//! 移植自 macOS 版 `Sources/RouteGuardDaemon/`：保留 IPC 协议、状态机与安装器的语义，
//! 但断网机制由「内置 mihomo gVisor TUN + 拆分路由」换成「Windows Filtering Platform
//! 按应用阻断」。
//!
//! # 分层
//!
//! - 纯逻辑（可在 macOS 上单元测试）：[`app_id`]（Win32→NT 路径转换）、[`decision`]
//!   （三态决策，逐行移植自 `GuardianDecisionEngine.swift`）、[`filters`]（WFP 过滤器蓝图）、
//!   [`settings`]（命令行解析）、[`engine`]（状态机 + 失效安全 + IPC 分发）、
//!   [`install_config`]（安装时授权用户/心跳超时的持久化格式）。
//! - Windows 实装（`cfg(windows)`）：[`wfp_win`]（WFP Provider/子层/过滤器的薄封装）、
//!   [`service_win`]（服务控制分发器 + 命名管道 IPC 服务 + tick 循环）、[`install_win`]
//!   （`install` / `uninstall` 子命令）。
//!
//! 所有 Windows API 调用都集中在 `cfg(windows)` 模块里；`engine` 通过 [`engine::FenceBackend`]
//! 与 [`app_id::AppIdResolver`] 两个 trait 注入真实实现，使判定逻辑与平台解耦。

pub mod app_id;
pub mod decision;
pub mod engine;
pub mod filters;
pub mod install_config;
pub mod settings;

#[cfg(windows)]
pub mod install_win;
#[cfg(windows)]
pub mod service_win;
#[cfg(windows)]
pub mod wfp_win;
