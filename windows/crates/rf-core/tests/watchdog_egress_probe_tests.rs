//! 移植自 `Tests/RouteGuardTests/BypassInspectorScanTests.swift` 中的 EgressProbeRunner 用例；
//! 另含 `probe_protocol` 与 `AppBundleEnvironment` 的单元测试。

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rf_core::environment::app_bundle_environment::{AppBundleEnvironment, AppBundleLocation};
use rf_core::models::AlertType;
use rf_core::probe_protocol::{ProbeArgs, ProbeOutput};
use rf_core::storage::database::DatabaseManager;
use rf_core::verification::egress_probe_runner::{
    EgressProbeRunner, ProbeCommandRunner, ProbeProcessOutput, ProbeRunError,
};

/// 返回固定输出的 mock 执行器（对应 Swift 的 `commandRunner` 闭包）。
struct FixedRunner {
    output: ProbeProcessOutput,
}

impl ProbeCommandRunner for FixedRunner {
    fn run(
        &self,
        _executable: &Path,
        _args: &[String],
        _timeout: Duration,
    ) -> Result<ProbeProcessOutput, ProbeRunError> {
        Ok(self.output.clone())
    }
}

fn runner_with(stdout: &str) -> EgressProbeRunner {
    EgressProbeRunner::with_runner(
        None,
        AppBundleEnvironment::new(""),
        Arc::new(FixedRunner {
            output: ProbeProcessOutput::new(0, stdout, ""),
        }),
    )
}

#[test]
fn egress_probe_runner_match_and_mismatch() {
    let db = DatabaseManager::in_memory().unwrap();
    let now: i64 = 1_765_070_000;

    let matching = runner_with(
        "{\"ip\":\"203.0.113.42\",\"endpoint\":\"https://api.ipify.org?format=json\",\"latencyMs\":87,\"error\":null}\n",
    );

    let ok = matching.run_probe(" 203.0.113.42 ", None, 5.0, Some(&db), now);
    assert_eq!(ok.ip.as_deref(), Some("203.0.113.42"));
    assert!(ok.matches_expected);
    assert_eq!(ok.latency_ms, 87);
    assert_eq!(ok.error, None);
    assert!(db.recent_alerts(10, None).unwrap().is_empty());

    let mismatch = matching.run_probe("198.51.100.7", None, 5.0, Some(&db), now + 5);
    assert_eq!(mismatch.ip.as_deref(), Some("203.0.113.42"));
    assert!(!mismatch.matches_expected);
    let alerts = db.recent_alerts(10, None).unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].alert_type, AlertType::EgressMismatch);
    assert!(alerts[0].detail.contains("198.51.100.7"));
    assert!(alerts[0].detail.contains("203.0.113.42"));

    // 错误负载：干净返回 error，不崩溃。
    let failing = runner_with(
        "{\"ip\":null,\"endpoint\":\"https://icanhazip.com\",\"latencyMs\":5000,\"error\":\"timed out\"}\n",
    );
    let fail = failing.run_probe("198.51.100.7", None, 5.0, Some(&db), now);
    assert_eq!(fail.ip, None);
    assert!(!fail.matches_expected);
    assert_eq!(fail.error.as_deref(), Some("timed out"));
}

#[test]
fn egress_probe_runner_empty_and_bad_json() {
    let runner = runner_with("   \n");
    let result = runner.run_probe("1.2.3.4", Some("https://x"), 5.0, None, 0);
    assert_eq!(result.ip, None);
    assert!(!result.matches_expected);
    assert_eq!(result.endpoint, "https://x");
    assert!(result.error.unwrap().contains("未返回有效输出"));

    let bad = runner_with("not json");
    let result = bad.run_probe("1.2.3.4", None, 5.0, None, 0);
    assert!(result.error.unwrap().contains("无法解析"));
}

#[test]
fn probe_protocol_args_and_output() {
    let args = ProbeArgs::new(5.0, Some("  https://api.ipify.org  ".to_string()));
    assert_eq!(
        args.to_cli_args(),
        vec!["--timeout", "5.0", "--endpoint", "https://api.ipify.org"]
    );

    // 超时钳制。
    assert_eq!(ProbeArgs::new(0.1, None).timeout_seconds, 0.5);
    assert_eq!(ProbeArgs::new(999.0, None).timeout_seconds, 60.0);

    // 空白 endpoint 视同未提供。
    assert!(ProbeArgs::new(5.0, Some("   ".to_string())).endpoint.is_none());

    let parsed = ProbeArgs::parse(vec!["--timeout", "7.5", "--endpoint", "https://e"]).unwrap();
    assert_eq!(parsed.timeout_seconds, 7.5);
    assert_eq!(parsed.endpoint.as_deref(), Some("https://e"));
    assert!(ProbeArgs::parse(vec!["--bogus"]).is_err());

    let output = ProbeOutput::from_json(
        "{\"ip\":\"1.2.3.4\",\"endpoint\":\"https://e\",\"latencyMs\":12,\"error\":null}",
    )
    .unwrap();
    assert_eq!(output.ip.as_deref(), Some("1.2.3.4"));
    assert_eq!(output.latency_ms, Some(12));
    assert!(ProbeOutput::from_json(&output.to_json()).is_ok());
}

#[test]
fn app_bundle_environment_classify() {
    assert_eq!(
        AppBundleEnvironment::classify(r"C:\Program Files\RouteFence\app.exe"),
        AppBundleLocation::Applications
    );
    assert_eq!(
        AppBundleEnvironment::classify(r"D:\code\RouteFence\target\debug\rf-app.exe"),
        AppBundleLocation::DistOrDevelopment
    );
    assert_eq!(
        AppBundleEnvironment::classify(r"D:\random\place"),
        AppBundleLocation::Other
    );

    // 空安装目录：任何随附程序都定位不到（可移植，不依赖文件系统）。
    let empty = AppBundleEnvironment::new("");
    assert!(empty.bundled_daemon_path().is_none());
    assert!(empty.bundled_egress_probe_path().is_none());
    assert!(!empty.requires_relocation_to_applications());
    assert!(empty.relocation_banner_message().is_none());
}

// 文件存在性依赖 Windows 的 `\` 路径语义，仅在 Windows 目标上测试。
#[cfg(windows)]
#[test]
fn app_bundle_environment_bundled_probe_lookup() {
    let base = std::env::temp_dir().join(format!("rf-env-test-{}", std::process::id()));
    let install_dir = base.join("app");
    std::fs::create_dir_all(&install_dir).unwrap();

    let env = AppBundleEnvironment::new(install_dir.to_string_lossy().to_string());
    assert!(env.bundled_egress_probe_path().is_none());

    let probe = install_dir.join(rf_core::probe_protocol::PROBE_EXECUTABLE_NAME);
    std::fs::write(&probe, b"x").unwrap();
    let env = AppBundleEnvironment::new(install_dir.to_string_lossy().to_string());
    assert_eq!(env.bundled_egress_probe_path(), Some(probe.clone()));

    let _ = std::fs::remove_file(&probe);
    let _ = std::fs::remove_dir_all(&base);
}
