//! Win32 路径 → WFP 应用 ID（`FWPM_CONDITION_ALE_APP_ID`）的规划，纯函数。
//!
//! # 依据
//!
//! 微软文档"Filtering condition identifiers"对 `FWPM_CONDITION_ALE_APP_ID` 的说明：
//! "The lower-case fully qualified device path of the application, as returned by the
//! FwpmGetAppIdFromFileName0 function. (For example,
//! "\device\hardiskvolume1\program files\application.exe".) Data type: FWP_BYTE_BLOB_TYPE."
//! https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-condition-identifiers-
//!
//! 所以这个条件要的不是 `C:\...` 形式的 Win32 路径，而是 NT 设备路径
//! `\device\harddiskvolumeN\...`（小写、UTF-16LE 字节）。`GetFinalPathNameByHandleW` 文档
//! 对 `VOLUME_NAME_NT` 的描述相同："will begin with a device name such as
//! \Device\HarddiskVolume1\"。
//!
//! 本模块把转换拆成可测试的三步：
//!
//! 1. [`win32_to_dos_drive`]/[`split_drive`]：从 `C:\...` 取出盘符；
//! 2. 盘符 → NT 卷设备名，由调用方注入（Windows 上是 `QueryDosDeviceW("C:")`）；
//! 3. [`nt_path_to_app_id`]：卷设备名 + 剩余路径 → 小写 NT 路径 → UTF-16LE 字节。
//!
//! Windows 层优先直接调用 `FwpmGetAppIdFromFileName0`（权威结果，能正确处理重解析点、
//! 硬链接与 8.3 短名）；这里的纯函数用于单元测试、日志以及该 API 对不存在的文件
//! 返回错误时的回退。

/// NT 路径与 App ID 的长度上限（防止异常输入生成巨大的过滤器条件）。
pub const MAX_APP_ID_CHARS: usize = 1024;

/// 路径转换错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppIdError {
    /// 不是 `X:\...` 形式的绝对路径。
    NotDriveAbsolute(String),
    /// 路径含非法字符（NUL、换行）或过长。
    InvalidPath(String),
    /// 盘符没有对应的卷设备名（盘符不存在、未挂载）。
    UnknownDrive(char),
}

impl std::fmt::Display for AppIdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AppIdError::NotDriveAbsolute(path) => write!(f, "不是盘符绝对路径：{path:?}"),
            AppIdError::InvalidPath(path) => write!(f, "路径非法：{path:?}"),
            AppIdError::UnknownDrive(drive) => write!(f, "盘符 {drive}: 没有对应的卷设备"),
        }
    }
}

/// 从 Win32 绝对路径中拆出盘符与以 `\` 开头的剩余路径。路径统一为反斜杠分隔符。
///
/// 接受 `C:\...`、`c:/...`；拒绝 UNC（`\\server\share`）、设备路径（`\\?\`）与相对路径——
/// `GuardianConfig::sanitized()` 已在 IPC 边界只放行盘符绝对路径，这里再做一次防御。
pub fn split_drive(win32_path: &str) -> Result<(char, String), AppIdError> {
    if win32_path.contains(['\0', '\n', '\r']) {
        return Err(AppIdError::InvalidPath(win32_path.to_string()));
    }
    let bytes = win32_path.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || !(bytes[2] == b'\\' || bytes[2] == b'/')
    {
        return Err(AppIdError::NotDriveAbsolute(win32_path.to_string()));
    }
    let drive = bytes[0] as char;
    let rest: String = win32_path[2..].replace('/', "\\");
    // `C:\` 只有卷根、没有文件：不是可执行文件路径，拒绝（与 `sanitized()` 要求 length > 3 一致）。
    if rest == "\\" {
        return Err(AppIdError::NotDriveAbsolute(win32_path.to_string()));
    }
    if rest.chars().count() + 1 > MAX_APP_ID_CHARS {
        return Err(AppIdError::InvalidPath(win32_path.to_string()));
    }
    Ok((drive, rest))
}

/// 供日志与测试使用的 Win32 规范形式（大写盘符 + 反斜杠）。
pub fn win32_to_dos_drive(win32_path: &str) -> Result<String, AppIdError> {
    let (drive, rest) = split_drive(win32_path)?;
    Ok(format!("{}:{rest}", drive.to_ascii_uppercase()))
}

/// 把"卷设备名 + 剩余路径"合成 WFP App ID。
///
/// `volume_nt_name` 是 `QueryDosDeviceW("C:")` 的返回值，例如 `\Device\HarddiskVolume3`；
/// `rest` 是 [`split_drive`] 返回的以 `\` 开头的剩余路径。结果为小写 NT 路径的 UTF-16LE 字节。
pub fn nt_path_to_app_id(volume_nt_name: &str, rest: &str) -> Result<Vec<u16>, AppIdError> {
    if rest.is_empty() || !rest.starts_with('\\') {
        return Err(AppIdError::NotDriveAbsolute(rest.to_string()));
    }
    // QueryDosDeviceW 可能返回多段（以 NUL 分隔）；只取第一段。
    let volume = volume_nt_name.split('\0').next().unwrap_or_default();
    let volume = volume.trim_end_matches('\\');
    let full = format!("{volume}{}", rest.replace('/', "\\"));
    if full.chars().count() > MAX_APP_ID_CHARS {
        return Err(AppIdError::InvalidPath(full));
    }
    // 文档要求小写。ASCII 大小写折叠即可覆盖卷名与盘符；其余字符按 UTF-16 小写映射处理。
    let lowered: String = full.chars().flat_map(char::to_lowercase).collect();
    Ok(lowered.encode_utf16().collect())
}

/// 把 App ID 字节转成可读字符串（日志用）。
pub fn app_id_to_string(app_id: &[u16]) -> String {
    String::from_utf16_lossy(app_id)
}

/// 一个待阻断的可执行文件及其解析出的 App ID。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedApp {
    /// 原始 Win32 路径（来自 `GuardianConfig`，已规范化）。
    pub win32_path: String,
    /// `FWPM_CONDITION_ALE_APP_ID` 的值。
    pub app_id: Vec<u16>,
}

/// 解析器：把 Win32 路径解析为 App ID。Windows 上优先用 `FwpmGetAppIdFromFileName0`。
pub trait AppIdResolver {
    fn resolve(&self, win32_path: &str) -> Result<Vec<u16>, AppIdError>;
}

/// 基于"盘符 → NT 卷设备名"查询的解析器，可在 macOS 上用假数据测试。
pub struct DriveMapResolver<F> {
    /// `drive`（大写字母）→ NT 卷设备名。
    volume_of_drive: F,
}

impl<F> DriveMapResolver<F>
where
    F: Fn(char) -> Option<String>,
{
    pub fn new(volume_of_drive: F) -> Self {
        Self { volume_of_drive }
    }
}

impl<F> AppIdResolver for DriveMapResolver<F>
where
    F: Fn(char) -> Option<String>,
{
    fn resolve(&self, win32_path: &str) -> Result<Vec<u16>, AppIdError> {
        let (drive, rest) = split_drive(win32_path)?;
        let drive = drive.to_ascii_uppercase();
        let volume = (self.volume_of_drive)(drive).ok_or(AppIdError::UnknownDrive(drive))?;
        nt_path_to_app_id(&volume, &rest)
    }
}

/// 把一组路径解析为去重后的 [`PlannedApp`] 列表；单个路径解析失败不中止整体，
/// 失败项通过 [`crate::engine::Engine::apply`] 的返回值报告。
pub fn plan_apps<R: AppIdResolver + ?Sized>(
    resolver: &R,
    paths: impl IntoIterator<Item = String>,
) -> (Vec<PlannedApp>, Vec<(String, AppIdError)>) {
    let mut planned: Vec<PlannedApp> = Vec::new();
    let mut failed = Vec::new();
    for path in paths {
        match resolver.resolve(&path) {
            Ok(app_id) => {
                // 同一可执行文件可能同时出现在 bundlePath 与 extraPaths 中：按 App ID 去重。
                if !planned.iter().any(|p| p.app_id == app_id) {
                    planned.push(PlannedApp { win32_path: path, app_id });
                }
            }
            Err(err) => failed.push((path, err)),
        }
    }
    (planned, failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn volumes(drive: char) -> Option<String> {
        match drive {
            'C' => Some(String::from(r"\Device\HarddiskVolume3")),
            'D' => Some(String::from(r"\Device\HarddiskVolume7")),
            _ => None,
        }
    }

    fn resolver() -> DriveMapResolver<fn(char) -> Option<String>> {
        DriveMapResolver::new(volumes)
    }

    fn app_id_string(res: &DriveMapResolver<fn(char) -> Option<String>>, path: &str) -> String {
        app_id_to_string(&res.resolve(path).unwrap())
    }

    #[test]
    fn win32_path_becomes_lowercase_nt_device_path() {
        let res = resolver();
        assert_eq!(
            app_id_string(&res, r"C:\Program Files\Telegram Desktop\Telegram.exe"),
            r"\device\harddiskvolume3\program files\telegram desktop\telegram.exe"
        );
        assert_eq!(app_id_string(&res, r"D:\Apps\App\x.exe"), r"\device\harddiskvolume7\apps\app\x.exe");
    }

    #[test]
    fn drive_letter_case_and_slashes_are_normalized() {
        let res = resolver();
        let canonical = app_id_string(&res, r"C:\Program Files\App.exe");
        for variant in [r"c:\Program Files\App.exe", "C:/Program Files/App.exe", "c:/program files/app.exe"] {
            assert_eq!(app_id_string(&res, variant), canonical, "{variant}");
        }
        assert_eq!(win32_to_dos_drive("c:/Apps/x.exe").unwrap(), r"C:\Apps\x.exe");
    }

    #[test]
    fn app_id_is_utf16le_bytes_without_terminator() {
        let res = resolver();
        let app_id = res.resolve(r"C:\A.exe").unwrap();
        assert_eq!(app_id, r"\device\harddiskvolume3\a.exe".encode_utf16().collect::<Vec<u16>>());
        assert!(!app_id.contains(&0), "不含 NUL 终止符");
    }

    #[test]
    fn volume_name_with_trailing_backslash_or_multiple_entries() {
        assert_eq!(
            app_id_to_string(&nt_path_to_app_id(r"\Device\HarddiskVolume1\", r"\x.exe").unwrap()),
            r"\device\harddiskvolume1\x.exe"
        );
        assert_eq!(
            app_id_to_string(
                &nt_path_to_app_id("\\Device\\HarddiskVolume1\u{0}\\Device\\Foo", r"\x.exe").unwrap(),
            ),
            r"\device\harddiskvolume1\x.exe"
        );
    }

    #[test]
    fn rejects_non_drive_paths_and_bad_input() {
        let res = resolver();
        for bad in [r"\\server\share\a.exe", r"\\?\C:\a.exe", r"a.exe", r"C:a.exe", "", "C:", r"C:\"] {
            assert!(res.resolve(bad).is_err(), "should reject {bad:?}");
        }
        assert!(matches!(res.resolve("C:\\a\0.exe"), Err(AppIdError::InvalidPath(_))));
        assert!(matches!(res.resolve("C:\\a\n.exe"), Err(AppIdError::InvalidPath(_))));
        assert!(matches!(res.resolve("E:\\a.exe"), Err(AppIdError::UnknownDrive('E'))));
        let long = format!(r"C:\{}", "a".repeat(2000));
        assert!(matches!(res.resolve(&long), Err(AppIdError::InvalidPath(_))));
    }

    #[test]
    fn planning_dedups_by_app_id_and_reports_failures() {
        let res = resolver();
        let (planned, failed) = plan_apps(
            &res,
            [
                r"C:\Apps\App.exe".to_string(),
                r"c:\apps\app.exe".to_string(),
                r"D:\Tools\helper.exe".to_string(),
                r"E:\Gone.exe".to_string(),
                "relative.exe".to_string(),
            ],
        );
        assert_eq!(planned.len(), 2);
        assert_eq!(planned[0].win32_path, r"C:\Apps\App.exe");
        assert_eq!(failed.len(), 2);
        assert_eq!(failed[0].0, r"E:\Gone.exe");
        assert!(matches!(failed[0].1, AppIdError::UnknownDrive('E')));
        assert!(matches!(failed[1].1, AppIdError::NotDriveAbsolute(_)));
    }
}
