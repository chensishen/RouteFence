//! RouteFence（线路围栏）Windows 版应用层。
//!
//! - [`integration`]：界面与 `rf-core` / 守护进程之间的边界（trait 与桩实现）。
//! - [`app`]：应用状态与业务编排（移植自 macOS 版 `AppCoordinator`）。
//! - [`ui`]：`egui` 界面。

pub mod app;
pub mod integration;
pub mod ui;
