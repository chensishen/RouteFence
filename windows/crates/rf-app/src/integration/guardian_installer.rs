//! 内置断网守护的安装器与生命周期管理（类型化）。
//!
//! 移植自 `Sources/RouteGuardCore/Guardian/GuardianInstaller.swift` 的语义，但按 Windows 语义
//! 实现：守护以 Windows 服务 `RouteFenceGuardian` 安装（由 `rf-daemon.exe install` 注册），
//! 不再是 macOS 的 setuid 子进程。安装/撤销需要管理员授权，通过 PowerShell
//! `Start-Process -Verb RunAs` 提权执行随附的 `rf-daemon.exe install|uninstall`（等价于 Swift
//! 的单次管理员授权脚本）。
//!
//! 状态判定与路径校验是纯逻辑 + 可注入 trait，可在 macOS 上测试；真正的系统调用集中在
//! `cfg(windows)` 的薄层里（`sc.exe` 查询/启动服务、PowerShell 提权运行）。

#[cfg(windows)]
use rf_core::models::paths::DAEMON_BINARY_VERSION;
use rf_core::rules::app_path_matcher::AppPathMatcher;

/// 守护安装状态（对应 Swift `GuardianInstallationState`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallationState {
    NotInstalled,
    InstalledUpToDate,
    UpdateRequired,
    BundledHelperMissing,
}

/// 服务控制（可注入）。
pub trait GuardianServiceControl: Send + Sync {
    fn service_installed(&self) -> bool;
    fn service_running(&self) -> bool;
    fn start_service(&self) -> Result<(), String>;
}

/// 文件探测（可注入）：随附与已安装守护可执行文件的存在性 / 版本。
pub trait GuardianFileProbe: Send + Sync {
    fn bundled_daemon_exists(&self) -> bool;
    fn bundled_daemon_version(&self) -> Option<String>;
    fn installed_daemon_version(&self) -> Option<String>;
}

/// 提权运行安装/卸载（可注入）。
pub trait PrivilegedRunner: Send + Sync {
    fn run_install(&self) -> Result<(), String>;
    fn run_uninstall(&self) -> Result<(), String>;
}

/// 安装状态判定（纯函数）：与 Swift `installationState` 对齐，但以「服务是否安装」作为
/// 「已安装」的权威信号。
///
/// - 随附守护缺失：服务已装 → `InstalledUpToDate`，否则 `BundledHelperMissing`
/// - 服务未安装 → `NotInstalled`
/// - 服务已安装且随附/已安装版本不同 → `UpdateRequired`，否则 `InstalledUpToDate`
pub fn compute_installation_state(
    service_installed: bool,
    bundled_daemon_exists: bool,
    installed_daemon_version: Option<&str>,
    bundled_daemon_version: Option<&str>,
) -> InstallationState {
    if !bundled_daemon_exists {
        return if service_installed {
            InstallationState::InstalledUpToDate
        } else {
            InstallationState::BundledHelperMissing
        };
    }
    if !service_installed {
        return InstallationState::NotInstalled;
    }
    match (installed_daemon_version, bundled_daemon_version) {
        (Some(installed), Some(bundled)) if installed != bundled => InstallationState::UpdateRequired,
        _ => InstallationState::InstalledUpToDate,
    }
}

/// 校验守护可执行文件路径安全：拒绝空路径与系统 / Clash 受保护路径。
///
/// 注意 `AppPathMatcher` 把 `routefence` 关键字也视为受保护（防止把本程序自身加入围栏），
/// 但守护的预期安装目录恰是 `C:\Program Files\RouteFence\`。因此这里对「RouteFence 自身的
/// Program Files 安装目录」开例外，其余系统 / Clash 路径仍然拒绝。
pub fn validate_daemon_path(path: &str) -> Result<(), String> {
    let normalized = AppPathMatcher::normalize_path(path);
    if normalized.is_empty() {
        return Err(String::from("守护程序路径为空"));
    }
    if AppPathMatcher::is_protected_system_or_clash_path(&normalized) && !is_trusted_daemon_dir(&normalized) {
        return Err(format!("拒绝使用系统或 Clash 受保护路径作为守护程序：{normalized}"));
    }
    Ok(())
}

/// 是否为 RouteFence 自身的 Program Files 安装目录（守护的预期落点）。
fn is_trusted_daemon_dir(normalized: &str) -> bool {
    let lower = normalized.to_lowercase();
    lower.starts_with(r"c:\program files\routefence\")
        || lower.starts_with(r"c:\program files (x86)\routefence\")
}

/// 守护安装器。
pub struct GuardianInstaller<C: GuardianServiceControl, F: GuardianFileProbe, R: PrivilegedRunner> {
    service: C,
    files: F,
    runner: R,
}

impl<C: GuardianServiceControl, F: GuardianFileProbe, R: PrivilegedRunner> GuardianInstaller<C, F, R> {
    pub fn new(service: C, files: F, runner: R) -> Self {
        Self { service, files, runner }
    }

    pub fn installation_state(&self) -> InstallationState {
        compute_installation_state(
            self.service.service_installed(),
            self.files.bundled_daemon_exists(),
            self.files.installed_daemon_version().as_deref(),
            self.files.bundled_daemon_version().as_deref(),
        )
    }

    pub fn is_installed(&self) -> bool {
        self.service.service_installed()
    }

    pub fn is_running(&self) -> bool {
        self.service.service_running()
    }

    pub fn install(&self) -> Result<(), String> {
        self.runner.run_install()
    }

    pub fn revoke(&self) -> Result<(), String> {
        self.runner.run_uninstall()
    }

    pub fn start(&self) -> Result<(), String> {
        self.service.start_service()
    }
}

// ---------------------------------------------------------------------------
// Windows 系统实现（薄层，未经 Windows 运行验证）
// ---------------------------------------------------------------------------

/// 由本机系统构造真实安装器（仅 Windows）。
#[cfg(windows)]
pub fn system_installer() -> GuardianInstaller<WindowsServiceControl, WindowsFileProbe, WindowsElevatedRunner> {
    GuardianInstaller::new(WindowsServiceControl, WindowsFileProbe, WindowsElevatedRunner)
}

#[cfg(windows)]
const SERVICE_NAME: &str = "RouteFenceGuardian";

/// 通过 `sc.exe` 查询/启动服务。
#[cfg(windows)]
pub struct WindowsServiceControl;

#[cfg(windows)]
impl GuardianServiceControl for WindowsServiceControl {
    fn service_installed(&self) -> bool {
        query_service().is_some()
    }

    fn service_running(&self) -> bool {
        query_service().is_some_and(|output| output.contains("RUNNING"))
    }

    fn start_service(&self) -> Result<(), String> {
        let output = std::process::Command::new("sc.exe")
            .args(["start", SERVICE_NAME])
            .output()
            .map_err(|error| format!("启动守护服务失败：{error}"))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&output.stderr).trim().to_string())
        }
    }
}

#[cfg(windows)]
fn query_service() -> Option<String> {
    let output = std::process::Command::new("sc.exe")
        .args(["query", SERVICE_NAME])
        .output()
        .ok()?;
    if output.status.success() {
        Some(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        None
    }
}

/// 文件探测：随附守护路径与已安装守护路径（`%ProgramFiles%\RouteFence\rf-daemon.exe`）。
#[cfg(windows)]
pub struct WindowsFileProbe;

#[cfg(windows)]
impl GuardianFileProbe for WindowsFileProbe {
    fn bundled_daemon_exists(&self) -> bool {
        bundled_daemon_path().is_some_and(|path| path.exists())
    }

    fn bundled_daemon_version(&self) -> Option<String> {
        // 随附二进制即本程序旁的 rf-daemon.exe，版本固定取工作区版本常量。
        Some(String::from(DAEMON_BINARY_VERSION))
    }

    fn installed_daemon_version(&self) -> Option<String> {
        // 已安装文件存在即认为版本与工作区一致（逐字节版本资源比对未在此实现，见报告）。
        installed_daemon_path()
            .filter(|path| path.exists())
            .map(|_| String::from(DAEMON_BINARY_VERSION))
    }
}

#[cfg(windows)]
fn bundled_daemon_path() -> Option<std::path::PathBuf> {
    rf_core::environment::app_bundle_environment::AppBundleEnvironment::from_current_exe()
        .bundled_daemon_path()
}

#[cfg(windows)]
fn installed_daemon_path() -> Option<std::path::PathBuf> {
    std::env::var_os("ProgramFiles")
        .map(|base| std::path::PathBuf::from(base).join("RouteFence").join("rf-daemon.exe"))
}

/// 通过 PowerShell `Start-Process -Verb RunAs` 提权运行随附的 `rf-daemon.exe install|uninstall`。
#[cfg(windows)]
pub struct WindowsElevatedRunner;

#[cfg(windows)]
impl PrivilegedRunner for WindowsElevatedRunner {
    fn run_install(&self) -> Result<(), String> {
        run_elevated("install")
    }

    fn run_uninstall(&self) -> Result<(), String> {
        run_elevated("uninstall")
    }
}

#[cfg(windows)]
fn run_elevated(arg: &str) -> Result<(), String> {
    let daemon = bundled_daemon_path().ok_or_else(|| String::from("未找到随附的 rf-daemon.exe"))?;
    let daemon_path = daemon.to_string_lossy().to_string();
    validate_daemon_path(&daemon_path)?;
    // PowerShell 单引号字符串内转义：把 ' 换成 ''。
    let escaped = daemon_path.replace('\'', "''");
    let script = format!(
        "Start-Process -FilePath '{escaped}' -ArgumentList '{arg}' -Verb RunAs -Wait"
    );
    let output = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .map_err(|error| format!("提权运行 rf-daemon {arg} 失败：{error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeService {
        installed: bool,
        running: bool,
    }
    impl GuardianServiceControl for FakeService {
        fn service_installed(&self) -> bool {
            self.installed
        }
        fn service_running(&self) -> bool {
            self.running
        }
        fn start_service(&self) -> Result<(), String> {
            Ok(())
        }
    }

    struct FakeFiles {
        bundled: bool,
        bundled_version: Option<&'static str>,
        installed_version: Option<&'static str>,
    }
    impl GuardianFileProbe for FakeFiles {
        fn bundled_daemon_exists(&self) -> bool {
            self.bundled
        }
        fn bundled_daemon_version(&self) -> Option<String> {
            self.bundled_version.map(String::from)
        }
        fn installed_daemon_version(&self) -> Option<String> {
            self.installed_version.map(String::from)
        }
    }

    #[derive(Default)]
    struct FakeRunner {
        installed_called: std::sync::atomic::AtomicUsize,
        uninstalled_called: std::sync::atomic::AtomicUsize,
    }
    impl PrivilegedRunner for FakeRunner {
        fn run_install(&self) -> Result<(), String> {
            self.installed_called.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
        fn run_uninstall(&self) -> Result<(), String> {
            self.uninstalled_called.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }

    fn installer(
        installed: bool,
        running: bool,
        bundled: bool,
        bundled_version: Option<&'static str>,
        installed_version: Option<&'static str>,
    ) -> GuardianInstaller<FakeService, FakeFiles, FakeRunner> {
        GuardianInstaller::new(
            FakeService { installed, running },
            FakeFiles { bundled, bundled_version, installed_version },
            FakeRunner::default(),
        )
    }

    #[test]
    fn state_not_installed_when_service_absent_and_helper_present() {
        assert_eq!(installer(false, false, true, Some("0.2.0"), None).installation_state(), InstallationState::NotInstalled);
    }

    #[test]
    fn state_bundled_helper_missing_when_helper_absent_and_not_installed() {
        assert_eq!(installer(false, false, false, None, None).installation_state(), InstallationState::BundledHelperMissing);
    }

    #[test]
    fn state_installed_up_to_date() {
        assert_eq!(installer(true, true, true, Some("0.2.0"), Some("0.2.0")).installation_state(), InstallationState::InstalledUpToDate);
        // 随附缺失但已安装 → 视为已安装且可用。
        assert_eq!(installer(true, true, false, None, None).installation_state(), InstallationState::InstalledUpToDate);
    }

    #[test]
    fn state_update_required_when_versions_differ() {
        assert_eq!(installer(true, false, true, Some("0.2.0"), Some("0.1.0")).installation_state(), InstallationState::UpdateRequired);
    }

    #[test]
    fn is_installed_and_running_and_start_delegate() {
        let inst = installer(true, true, true, Some("0.2.0"), Some("0.2.0"));
        assert!(inst.is_installed());
        assert!(inst.is_running());
        assert!(inst.start().is_ok());
        assert!(inst.install().is_ok());
        assert!(inst.revoke().is_ok());
    }

    #[test]
    fn protected_paths_are_rejected() {
        assert!(validate_daemon_path(r"C:\Windows\System32\cmd.exe").is_err());
        assert!(validate_daemon_path("").is_err());
        assert!(validate_daemon_path(r"C:\Program Files\RouteFence\rf-daemon.exe").is_ok());
    }
}
