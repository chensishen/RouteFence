//! 应用运行环境与随附辅助程序定位（对应 Swift `AppBundleEnvironment`）。
//!
//! Swift 版通过 `Bundle.main.bundlePath` 定位 `.app` 内的 `Contents/Helpers/*`。Windows 版没有
//! `.app` 包，主程序与随附的 `rf-daemon.exe` / `rf-probe.exe` / `mihomo.exe` 同处一个安装目录，
//! 因此「bundle 路径」就是主可执行文件所在目录，辅助程序直接查找该目录下的同名文件。
//!
//! 设计取舍：
//! - Swift 的 `AppBundleLocation` 区分 `Applications` / `distOrDevelopment` / `diskImage` /
//!   `appTranslocation`。Windows 没有 DMG 与 App Translocation（那两项只会出现在 macOS），
//!   故只保留有意义的 [`AppBundleLocation::Applications`]（位于 `Program Files`）、
//!   [`AppBundleLocation::DistOrDevelopment`]（开发构建，位于 `target` / `dist` / `.build`）与
//!   [`AppBundleLocation::Other`]。
//! - 因为不存在 DMG/Translocation，[`AppBundleEnvironment::requires_relocation_to_applications`]
//!   恒为 `false`，[`AppBundleEnvironment::relocation_banner_message`] 恒为 `None`。
//! - 路径分类与目录拼接为纯函数，可在 macOS 上测试；只有「文件是否存在」依赖真实文件系统，
//!   测试用临时目录覆盖。
//!
//! 公开接口：
//! - [`AppBundleEnvironment`]、[`AppBundleLocation`]
//! - [`AppBundleEnvironment::new`]、[`AppBundleEnvironment::classify`]、
//!   [`AppBundleEnvironment::from_current_exe`]
//! - [`AppBundleEnvironment::bundled_daemon_path`]、`bundled_mihomo_path`、`bundled_egress_probe_path`

use std::path::{Path, PathBuf};

use crate::rules::app_path_matcher::AppPathMatcher;

/// 随附守护进程可执行文件名（Cargo 包名 `rf-daemon`）。
pub const DAEMON_EXECUTABLE_NAME: &str = "rf-daemon.exe";
/// 随附 mihomo 内核可执行文件名。
pub const MIHOMO_EXECUTABLE_NAME: &str = "mihomo.exe";

/// 运行位置分类（对应 Swift `AppBundleLocation`，去掉 macOS 专有项）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppBundleLocation {
    /// 安装于 `Program Files` 之类的系统程序目录。
    Applications,
    /// 开发构建：位于 `target` / `dist` / `.build` 等目录。
    DistOrDevelopment,
    /// 其他位置。
    Other,
}

/// 应用运行环境（对应 Swift `AppBundleEnvironment`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppBundleEnvironment {
    /// 规范化后的安装目录（主可执行文件所在目录）。
    pub bundle_path: String,
    pub location: AppBundleLocation,
}

impl AppBundleEnvironment {
    /// 以给定安装目录构造。
    pub fn new(bundle_path: impl Into<String>) -> Self {
        let normalized = AppPathMatcher::normalize_path(&bundle_path.into());
        let location = Self::classify(&normalized);
        Self {
            bundle_path: normalized,
            location,
        }
    }

    /// 以当前进程可执行文件所在目录构造。
    ///
    /// 无法取得可执行文件路径时退化为空目录（此时辅助程序定位一律失败）。
    pub fn from_current_exe() -> Self {
        let bundle_path = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(Path::to_path_buf))
            .map(|dir| dir.to_string_lossy().into_owned())
            .unwrap_or_default();
        Self::new(bundle_path)
    }

    /// 对安装目录分类（纯函数）。不区分大小写。
    pub fn classify(path: &str) -> AppBundleLocation {
        let lower = AppPathMatcher::normalize_path(path).to_lowercase();
        if lower.is_empty() {
            return AppBundleLocation::Other;
        }
        // `C:\Program Files\...` 或 `C:\Program Files (x86)\...`：视为系统安装目录。
        if lower.contains("\\program files\\") || lower.contains("\\program files (x86)\\") {
            return AppBundleLocation::Applications;
        }
        // 开发构建目录。
        if lower.contains("\\target\\") || lower.contains("\\dist\\") || lower.contains("\\.build\\") {
            return AppBundleLocation::DistOrDevelopment;
        }
        AppBundleLocation::Other
    }

    /// 是否需要提示移入「应用程序」目录。Windows 无 DMG/Translocation，恒为 `false`。
    pub fn requires_relocation_to_applications(&self) -> bool {
        false
    }

    /// 迁移提示文案。Windows 无对应场景，恒为 `None`。
    pub fn relocation_banner_message(&self) -> Option<&'static str> {
        None
    }

    /// 在安装目录下拼出某文件名对应的路径；文件存在则返回。
    fn bundled_file(&self, file_name: &str) -> Option<PathBuf> {
        if self.bundle_path.is_empty() {
            return None;
        }
        let candidate = Path::new(&self.bundle_path).join(file_name);
        if candidate.is_file() {
            Some(candidate)
        } else {
            None
        }
    }

    /// 随附守护进程路径（`rf-daemon.exe`）。
    pub fn bundled_daemon_path(&self) -> Option<PathBuf> {
        self.bundled_file(DAEMON_EXECUTABLE_NAME)
    }

    /// 随附 mihomo 内核路径（`mihomo.exe`）。
    pub fn bundled_mihomo_path(&self) -> Option<PathBuf> {
        self.bundled_file(MIHOMO_EXECUTABLE_NAME)
    }

    /// 随附出口探针路径（`rf-probe.exe`）。
    ///
    /// 与 Swift 版一致：优先取安装目录内的辅助程序；找不到时再取安装目录的**上级目录**下的同名
    /// 文件（对应 Swift 的 sibling 查找）。
    pub fn bundled_egress_probe_path(&self) -> Option<PathBuf> {
        if self.bundle_path.is_empty() {
            return None;
        }
        let name = crate::probe_protocol::PROBE_EXECUTABLE_NAME;
        let dir = Path::new(&self.bundle_path);
        let primary = dir.join(name);
        if primary.is_file() {
            return Some(primary);
        }
        if let Some(parent) = dir.parent() {
            let sibling = parent.join(name);
            if sibling.is_file() {
                return Some(sibling);
            }
        }
        None
    }
}
