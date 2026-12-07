//! 应用状态与业务编排（移植自 macOS 版 `AppCoordinator`）。

mod protection;
#[cfg(test)]
mod protection_tests;

pub use protection::{
    alert_severity, alert_severity_rgb, app_badge, badge_label, badge_rgb, evaluate,
    summary_headline, status_light_name, status_light_rgb, AlertSeverity, ProtectionEvaluation,
    ProtectionInputs, ProtectionState,
};
