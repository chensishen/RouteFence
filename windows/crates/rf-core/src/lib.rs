//! RouteFence（线路围栏）Windows 版核心库。
//!
//! 本文件只声明模块；后续任务只填充各模块文件，不再改动本文件。
//! 各 `mod.rs` 仅声明子模块，后续任务同样无需改动。

#![deny(warnings)]
#![forbid(unsafe_code)]

pub mod clash;
pub mod environment;
pub mod guardian;
pub mod models;
pub mod rules;
pub mod storage;
pub mod traffic;
pub mod verification;
pub mod watchdog;

pub use rules::app_path_matcher::AppPathMatcher;
pub use rules::rule_generator::{GeneratedRuleSets, RuleGenerator};
