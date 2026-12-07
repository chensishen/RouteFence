//! `RealGuardian` 守护网关的接线测试（仅非 Windows 平台）：验证在 macOS 上所有特权/IPC
//! 操作都返回可预期的 `Backend` 错误，而安装状态查询安全地返回「未安装」。
#![cfg(not(windows))]

use rf_app::integration::backends::RealGuardian;
use rf_app::integration::{GuardianGateway, GuardianInstallState, IntegrationError};
use rf_proto::GuardianConfig;

fn expect_windows_only(result: Result<(), IntegrationError>) {
    match result {
        Err(IntegrationError::Backend(message)) => assert!(message.contains("仅 Windows 支持"), "{message}"),
        other => panic!("期望 Backend 错误，实际：{other:?}"),
    }
}

#[test]
fn non_windows_guardian_reports_not_installed_and_errors() {
    let mut guardian = RealGuardian::new();
    assert_eq!(guardian.install_state(), GuardianInstallState::NotInstalled);
    assert!(!guardian.is_running());

    expect_windows_only(guardian.install());
    expect_windows_only(guardian.revoke());
    expect_windows_only(guardian.start());

    match guardian.status() {
        Err(IntegrationError::Backend(message)) => assert!(message.contains("仅 Windows 支持")),
        other => panic!("期望 Backend 错误，实际：{other:?}"),
    }
    match guardian.sync_config(&GuardianConfig::default()) {
        Err(IntegrationError::Backend(message)) => assert!(message.contains("仅 Windows 支持")),
        other => panic!("期望 Backend 错误，实际：{other:?}"),
    }
    match guardian.flush_dns() {
        Err(IntegrationError::Backend(message)) => assert!(message.contains("仅 Windows 支持")),
        other => panic!("期望 Backend 错误，实际：{other:?}"),
    }
}
