//! Clash 客户端适配（API 客户端、配置发现、规则校验、智能出站、配置补丁）。
//!
//! 各子模块由后续任务填充；响应模型位于 [`crate::models`]。

pub mod api_client;
pub mod config_discovery;
pub mod flclash_patcher;
pub mod rule_validator;
pub mod smart_outbound_resolver;
pub mod verge_patcher;
