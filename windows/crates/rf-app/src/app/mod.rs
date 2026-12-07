//! 应用状态与业务编排（移植自 macOS 版 `AppCoordinator`）。

pub mod coordinator;
mod protection;
mod state;
mod wizard;
#[cfg(test)]
mod protection_tests;

pub use protection::{
    alert_severity, alert_severity_rgb, app_badge, badge_label, badge_rgb, evaluate,
    summary_headline, status_light_name, status_light_rgb, AlertSeverity, ProtectionEvaluation,
    ProtectionInputs, ProtectionState,
};

pub use coordinator::{AddAppError, AppCoordinator};
pub use state::{AppDetailMetrics, AppState, Banner, BannerTone, MainTab};
pub use wizard::{WizardAdvanceError, WizardState, WizardStep};
