//! 移植自 `Tests/RouteGuardTests/AppPathMatcherTests.swift`（按 Windows 路径语义）。

use rf_core::models::ManagedApp;
use rf_core::rules::app_path_matcher::AppPathMatcher as M;

fn app(name: &str, exe_path: &str, extra_paths: &[&str]) -> ManagedApp {
    ManagedApp::new("id", name, "com.example.app", exe_path, extra_paths.iter().map(|s| s.to_string()).collect(), true, true, 0)
}

#[test]
fn bundle_and_helper_matching() {
    let install_dir = r"C:\Program Files\Google\Chrome\Application";
    let main_exe = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
    let helper_exe = r"C:\Program Files\Google\Chrome\Application\1.2.3.4\chrome.exe";

    assert!(M::matches(install_dir, install_dir));
    assert!(M::matches(main_exe, install_dir));
    assert!(M::matches(helper_exe, install_dir));
    // Windows 文件系统不区分大小写。
    assert!(M::matches(r"c:\program files\google\chrome\application\chrome.exe", install_dir));
}

#[test]
fn prefix_boundary_isolation() {
    let target = r"C:\Apps\App";
    assert!(!M::matches(r"C:\Apps\App2", target));
    assert!(!M::matches(r"C:\Apps\App2\app.exe", target));
    assert!(!M::matches(r"C:\Apps\App.backup\app.exe", target));
    assert!(M::matches(r"C:\Apps\App\app.exe", target));
}

#[test]
fn extra_paths_matching() {
    let app = app(
        "VS Code",
        r"C:\Users\admin\AppData\Local\Programs\Microsoft VS Code\",
        &[r"C:\Users\admin\AppData\Local\Programs\Microsoft VS Code\bin\code.cmd", r"C:\Users\admin\.vscode\cli\helper"],
    );

    assert!(M::matches_app(r"C:\Users\admin\AppData\Local\Programs\Microsoft VS Code\Code.exe", &app));
    assert!(M::matches_app(r"C:\Users\admin\AppData\Local\Programs\Microsoft VS Code\bin\code.cmd", &app));
    assert!(M::matches_app(r"C:\Users\admin\.vscode\cli\helper\bin\runner.exe", &app));
    // `helper` 是目录前缀，不得误匹配同级的 `helper-2`。
    assert!(!M::matches_app(r"C:\Users\admin\.vscode\cli\helper-2\runner.exe", &app));
    assert!(!M::matches_app(r"C:\Users\admin\.vscode-cli\helper\runner.exe", &app));
    assert!(!M::matches_app(r"C:\Program Files\Safari\Safari.exe", &app));
}

#[test]
fn protected_system_and_clash_paths() {
    let protected = [
        r"C:\",
        "",
        r"C:\Windows",
        r"C:\Windows\System32\notepad.exe",
        r"C:\Windows\System32\curl.exe",
        r"C:\Windows\SysWOW64\cmd.exe",
        r"C:\Program Files\WindowsApps\Microsoft.WindowsCalculator_8wekyb3d8bbwe\Calculator.exe",
        r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\App\app.exe",
        r"C:\Program Files\Clash Verge\clash-verge.exe",
        r"C:\Program Files\Clash Verge\verge-mihomo.exe",
        r"C:\Program Files (x86)\Clash Verge\clash-verge.exe",
        r"C:\Users\admin\AppData\Local\Programs\FlClash\FlClash.exe",
        r"C:\Users\admin\AppData\Roaming\com.follow\clash\data\config.json",
        r"C:\Users\admin\AppData\Roaming\io.github.clash-verge-rev.clash-verge-rev\config.yaml",
        r"C:\Program Files\RouteFence\rf-daemon.exe",
        r"C:\Program Files\RouteFence\rf-app.exe",
        r"C:\Users\admin\bin\verge-mihomo.exe",
        r"C:\Users\admin\Downloads\FlClash-0.8.90-windows-setup.exe",
    ];
    for path in protected {
        assert!(M::is_protected_system_or_clash_path(path), "expected protected: {path}");
    }

    let allowed = [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files\Telegram Desktop\Telegram.exe",
        r"C:\Program Files\Discord\Discord.exe",
        r"C:\Users\admin\scoop\apps\my-proxy-tool\current\my-proxy-tool.exe",
        r"D:\Apps\Cursor\Cursor.exe",
        r"C:\Users\clash-fan\app.exe",
        r"C:\Users\admin\Documents\my-clash-notes.txt",
    ];
    for path in allowed {
        assert!(!M::is_protected_system_or_clash_path(path), "expected allowed: {path}");
    }

    // 反例：FlClash 在 Windows 上使用两级 `%APPDATA%\com.follow\clash`（company\product），
    // 单级的 `com.follow.clash` 目录并非其真实数据目录，不再视为受保护路径。
    assert!(
        !M::is_protected_system_or_clash_path(
            r"C:\Users\admin\AppData\Roaming\com.follow.clash\data\config.json"
        ),
        "single-level com.follow.clash must not be treated as protected"
    );
    assert!(
        !M::is_protected_system_or_clash_path(r"C:\Users\admin\AppData\Roaming\com.follow.clash"),
        "single-level com.follow.clash directory must not be treated as protected"
    );
}

#[test]
fn process_name_prefix_extraction() {
    // 路径以 `.exe` 结尾：取完整文件名（mihomo 的 `metadata.Process` 即 `filepath.Base(path)`）。
    assert_eq!(M::process_name_prefix(r"C:\Program Files\Google\Chrome\Application\chrome.exe", Some("Chrome")).as_deref(), Some("chrome.exe"));
    assert_eq!(M::process_name_prefix(r"C:\Program Files\Telegram Desktop\Telegram.exe", None).as_deref(), Some("Telegram.exe"));
    // 非 `.exe` 路径：优先取应用名。
    assert_eq!(M::process_name_prefix(r"C:\Apps\MyCLI", Some("MyCLI")).as_deref(), Some("MyCLI"));
    assert_eq!(M::process_name_prefix(r"C:\Apps\MyCLI", Some("  ")).as_deref(), Some("MyCLI"));
    assert_eq!(M::process_name_prefix(r"C:\Apps\my-cli", None).as_deref(), Some("my-cli"));
    // 路径末段为目录名时取目录名（与 Swift 非 `.app` 分支一致）。
    assert_eq!(M::process_name_prefix(r"C:\Apps\", None).as_deref(), Some("Apps"));
    assert_eq!(M::process_name_prefix("", Some("")).as_deref(), None);
}

#[test]
fn regex_escaping() {
    assert_eq!(M::escape_re2(r"a.b+c"), r"a\.b\+c".to_string());
    // 路径分隔符必须转义后才能作为 RE2 字面量。
    assert_eq!(
        M::process_path_regex(r"C:\Program Files\App (x)\app.exe"),
        r"^C:\\Program Files\\App \(x\)\\app\.exe(\\|$)".to_string()
    );
    assert_eq!(M::process_name_regex("Cursor.exe"), r"^Cursor\.exe( |$)".to_string());
}

#[test]
fn normalize_path_matches_swift_standardizing() {
    assert_eq!(M::normalize_path(r"  C:\Apps\App\  "), r"C:\Apps\App");
    assert_eq!(M::normalize_path(r"C:\Apps\a\..\b\.\app.exe"), r"C:\Apps\b\app.exe");
    assert_eq!(M::normalize_path("C:/Apps/app.exe/"), r"C:\Apps\app.exe");
    // 盘符根之上的 `..` 不可折叠。
    assert_eq!(M::normalize_path(r"C:\..\Windows"), r"C:\Windows");
    assert_eq!(M::normalize_path(""), "");
}
