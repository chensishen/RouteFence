//! 进程路径匹配与系统/Clash 保护路径校验（供 Rules、Guardian、Traffic、Watchdog 共享）。
//!
//! 移植自 `Sources/RouteGuardCore/Rules/AppPathMatcher.swift`，按 Windows 语义实现。

/// 进程路径匹配与保护路径校验（对应 Swift `AppPathMatcher`）。
pub struct AppPathMatcher;

/// Windows 系统核心目录前缀（小写，无尾部分隔符）。对应 Swift `protectedSystemPrefixes`
/// （`/System/`、`/usr/`、`/bin/`、`/sbin/`、`/Library/Apple/`、`/Library/PrivilegedHelperTools/`）。
const PROTECTED_SYSTEM_PREFIXES: [&str; 5] = [
    r"c:\windows",
    r"c:\program files\windowsapps",
    r"c:\programdata\microsoft\windows\start menu",
    // Clash 客户端数据目录（对应 Swift 的 `/Library/Application Support/...` 前缀）：
    // `%APPDATA%\com.follow\clash`（FlClash，path_provider 的 `company\product`，两级目录）与
    // `%APPDATA%\io.github.clash-verge-rev.clash-verge-rev`（Clash Verge Rev，`dirs::data_dir()` + APP_ID）。
    "\\appdata\\roaming\\com.follow\\clash",
    "\\appdata\\roaming\\io.github.clash-verge-rev.clash-verge-rev",
];

/// 受保护的精确路径（小写）。对应 Swift `protectedSystemExactPaths`。
const PROTECTED_SYSTEM_EXACT_PATHS: [&str; 8] = [
    "",
    "c:",
    r"c:\windows",
    r"c:\program files",
    r"c:\program files (x86)",
    r"c:\programdata",
    r"c:\program files\clash verge",
    r"c:\program files (x86)\clash verge",
];

/// 路径分隔符（`normalize_path` 之后统一为反斜杠）。
const SEP: char = '\\';

/// Clash 客户端及 RouteGuard/RouteFence 自身的关键词（小写）。与 Swift 版清单一致。
const PROTECTED_CLASH_KEYWORDS: [&str; 6] = [
    "flclash",
    "clash verge",
    "clash-verge",
    "verge-mihomo",
    "routeguard",
    "routefence",
];


/// 判断规范化路径是否为盘符根（`C:`、`D:` 等）。`normalize_path` 会把 `C:\` 折叠为 `C:`。
fn is_drive_root(lower: &str) -> bool {
    let b = lower.as_bytes();
    b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

/// 判断小写路径是否落在受保护前缀之下。
///
/// 以 `\` 开头的条目（如 `\appdata\roaming\com.follow\clash`）可出现在任意盘符或父目录之下，
/// 对应 Swift 版以 `/Library/Application Support/...` 这类绝对前缀保护客户端数据目录；
/// 其余条目从路径开头匹配。
fn prefix_is_protected(lower: &str, prefix: &str) -> bool {
    let (anchor, tail) = match prefix.strip_prefix(SEP) {
        Some(rest) => (false, rest),
        None => (true, prefix),
    };
    let hit = |at: usize| {
        let after = &lower[at + tail.len()..];
        after.is_empty() || after.starts_with(SEP)
    };
    if anchor {
        lower.starts_with(tail) && hit(0)
    } else {
        lower == tail || lower.match_indices(SEP).any(|(i, _)| lower[i + 1..].starts_with(tail) && hit(i + 1))
    }
}

impl AppPathMatcher {
    /// 规范化路径：去首尾空白、去尾部分隔符（对应 Swift `normalizePath`）。
    ///
    /// Swift 版调用 `NSString.standardizingPath`，会折叠 `..` / `.` 并把 `/` 统一为 `/`。
    /// Windows 版做等价的最小规范化：分隔符统一为 `\`，折叠 `.` 与 `..` 段。
    pub fn normalize_path(path: &str) -> String {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        let uses_backslash_root = trimmed.starts_with('\\');
        let mut segments: Vec<&str> = Vec::new();
        for segment in trimmed.split(['\\', '/']) {
            match segment {
                "" | "." => {}
                ".." => {
                    // 仅当上一段不是盘符根（如 `C:`）时才可折叠。
                    if let Some(last) = segments.last() {
                        if !last.ends_with(':') {
                            segments.pop();
                        }
                    }
                }
                _ => segments.push(segment),
            }
        }
        let mut normalized = segments.join("\\");
        if uses_backslash_root {
            normalized.insert(0, '\\');
        }
        while normalized.chars().count() > 1 && normalized.ends_with('\\') {
            normalized.pop();
        }
        normalized
    }
}

impl AppPathMatcher {
    /// 拒绝系统核心路径、Clash 客户端自身及 RouteGuard/RouteFence 自身进入围栏列表
    /// （对应 Swift `isProtectedSystemOrClashPath`）。
    pub fn is_protected_system_or_clash_path(path: &str) -> bool {
        let normalized = Self::normalize_path(path);
        if normalized.is_empty() {
            return true;
        }
        let lower = normalized.to_lowercase();
        if PROTECTED_SYSTEM_EXACT_PATHS.contains(&lower.as_str()) {
            return true;
        }
        for prefix in PROTECTED_SYSTEM_PREFIXES {
            if prefix_is_protected(&lower, prefix) {
                return true;
            }
        }
        // 任意盘符根（`C:`、`D:`）整体受保护，对应 Swift 版的 `/`。
        if is_drive_root(&lower) {
            return true;
        }
        let last_component = lower.rsplit('\\').next().unwrap_or_default();
        for keyword in PROTECTED_CLASH_KEYWORDS {
            // Swift 版同时匹配末段目录名、`/keyword.app` 与 `/keyword/`；Windows 无 `.app`，
            // 改为匹配任一分隔符界定的目录段或可执行文件名（`keyword.exe`）。
            if last_component.contains(keyword)
                || lower.contains(&format!("\\{keyword}"))
                || lower.contains(&format!("{keyword}.exe"))
            {
                return true;
            }
        }
        false
    }

    /// 判断进程路径是否属于目标路径（精确相等或其子路径，防止 `C:\App` 误匹配 `C:\App2`）。
    pub fn matches(process_path: &str, target_path: &str) -> bool {
        let proc = Self::normalize_path(process_path);
        let target = Self::normalize_path(target_path);
        if proc.is_empty() || target.is_empty() {
            return false;
        }
        // Windows 文件系统不区分大小写，进程路径与目标路径按不区分大小写比较。
        let proc_lower = proc.to_lowercase();
        let target_lower = target.to_lowercase();
        if proc_lower == target_lower {
            return true;
        }
        proc_lower.starts_with(&format!("{target_lower}{SEP}"))
    }
}

impl AppPathMatcher {
    /// 判断进程路径是否属于指定 `ManagedApp`（含 `exe_path` 与 `extra_paths`）。
    pub fn matches_app(process_path: &str, app: &crate::models::ManagedApp) -> bool {
        app.all_match_paths()
            .iter()
            .any(|path| Self::matches(process_path, path))
    }

    /// 提取用于 `PROCESS-NAME-REGEX` 的进程名（K1 & Guardian 共享，确保规则口径完全一致）。
    ///
    /// 对应 Swift `processNamePrefix(bundlePath:appName:)`。Swift 版取 `.app` 名作为**前缀**
    /// （`^Google Chrome( |$)` 同时匹配 `Google Chrome` 与 `Google Chrome Helper`）。
    /// Windows 上子进程通常与主进程同名或各有独立的 `.exe` 文件名，不存在「空格 + Helper」
    /// 这一命名约定，因此改为取**完整的可执行文件名**（含 `.exe`）：
    /// - 路径以 `.exe` 结尾：取文件名（如 `chrome.exe`）；
    /// - 否则若提供了非空 `app_name`：取 `app_name`；
    /// - 否则：取路径末段。
    pub fn process_name_prefix(exe_path: &str, app_name: Option<&str>) -> Option<String> {
        let normalized = Self::normalize_path(exe_path);
        let candidate = if normalized.to_lowercase().ends_with(".exe") {
            normalized.rsplit('\\').next().unwrap_or_default().trim().to_string()
        } else if let Some(name) = app_name.filter(|n| !n.trim().is_empty()) {
            name.trim().to_string()
        } else {
            normalized.rsplit('\\').next().unwrap_or_default().trim().to_string()
        };
        if candidate.is_empty() {
            None
        } else {
            Some(candidate)
        }
    }

    /// 转义 RE2 / regexp2 正则元字符（对应 Swift `escapeRE2`）。
    pub fn escape_re2(literal: &str) -> String {
        const META: &[char] = &[
            '\\', '.', '+', '*', '?', '(', ')', '|', '[', ']', '{', '}', '^', '$',
        ];
        let mut out = String::with_capacity(literal.len() + 8);
        for ch in literal.chars() {
            if META.contains(&ch) {
                out.push('\\');
            }
            out.push(ch);
        }
        out
    }

    /// 生成 `PROCESS-PATH-REGEX` 正则表达式：`^<escaped>(\\|$)`。
    ///
    /// 依据 mihomo `component/process/process_windows.go`（`getExecPathFromPID`）：
    /// Windows 上 `metadata.ProcessPath` 是 `QueryFullProcessImageNameW` 返回的 Win32 路径
    /// （`dwFlags = 0`，形如 `C:\Program Files\App\app.exe`），分隔符为 `\`。
    /// `rules/common/process.go` 用 `regexp2.Compile(pattern, regexp2.IgnoreCase)` 编译，
    /// 因此正则大小写不敏感，生成时无需转小写。
    pub fn process_path_regex(path: &str) -> String {
        let normalized = Self::normalize_path(path);
        format!(r"^{}(\\|$)", Self::escape_re2(&normalized))
    }
}

impl AppPathMatcher {
    /// 生成 `PROCESS-NAME-REGEX` 正则表达式：`^<escaped>( |$)`。
    ///
    /// 依据 mihomo `tunnel/tunnel.go`：`metadata.Process = filepath.Base(path)`，
    /// 即 Windows 上为可执行文件名（`chrome.exe`），不是命令行。`filepath.Base` 在 Windows
    /// 上按 `\` 切分。
    pub fn process_name_regex(prefix: &str) -> String {
        let cleaned = prefix.trim();
        format!("^{}( |$)", Self::escape_re2(cleaned))
    }
}
