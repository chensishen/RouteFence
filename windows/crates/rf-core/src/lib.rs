//! RouteFence（线路围栏）Windows 版核心库。
//!
//! 本文件只声明模块；后续任务只填充各模块文件，不再改动本文件。
//! 各 `mod.rs` 仅声明子模块，后续任务同样无需改动。

#![deny(warnings)]
// 经协调者批准由 `forbid` 改为 `deny`：`windows` crate 的函数全部是 `unsafe`，Windows 专用
// 模块需要局部的 `#[allow(unsafe_code)]` 才能调用。可移植代码保持零 `unsafe`。
#![deny(unsafe_code)]

pub mod clash;
pub mod environment;
pub mod guardian;
pub mod models;
pub mod probe_protocol;
pub mod rules;
pub mod storage;
pub mod traffic;
pub mod verification;
pub mod watchdog;

pub use rules::app_path_matcher::AppPathMatcher;
pub use rules::rule_generator::{GeneratedRuleSets, RuleGenerator};
