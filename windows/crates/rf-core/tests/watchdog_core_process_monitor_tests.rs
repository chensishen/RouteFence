//! 移植自 `Tests/RouteGuardTests/WatchdogLineHealthTests.swift` 中的
//! `coreProcessMonitorClassification`，以及看门狗测试里对内核进程的构造方式。

#[allow(unused_imports)]
use rf_core::watchdog::core_process_monitor::{
    ClashCoreClientKind, CoreProcessInfo, CoreProcessMonitor, CoreProcessSource,
    CoreProcessSourceError, SystemCoreProcessSource,
};

/// 固定返回一份进程列表的来源；可选择模拟系统调用失败。
struct FixedSource {
    processes: Result<Vec<(u32, String)>, CoreProcessSourceError>,
}

impl CoreProcessSource for FixedSource {
    fn processes(&self) -> Result<Vec<(u32, String)>, CoreProcessSourceError> {
        self.processes.clone()
    }
}

fn to_processes(sample: &[(u32, &str)]) -> Vec<(u32, String)> {
    sample.iter().map(|(pid, command)| (*pid, String::from(*command))).collect()
}

fn pids(processes: &[CoreProcessInfo]) -> Vec<u32> {
    processes.iter().map(|info| info.pid).collect()
}

fn kinds(processes: &[CoreProcessInfo]) -> Vec<ClashCoreClientKind> {
    processes.iter().map(|info| info.client_kind).collect()
}

#[test]
fn classifies_windows_core_processes() {
    let sample = [
        (101, r"C:\Program Files\FlClash\data\FlClashCore\FlClashCore.exe -f C:\Users\test\config.yaml"),
        (202, r"C:\Program Files\Clash Verge\verge-mihomo.exe -u verge.sock"),
        (203, r"C:\Program Files\Clash Verge\verge-mihomo-alpha.exe -d C:\Users\test\verge"),
        (204, r"C:\Program Files\Clash Verge\clash-verge.exe"),
        (305, r"C:\Users\test\scoop\apps\mihomo\current\mihomo.exe -d C:\Users\test\.config\mihomo"),
        (406, r"C:\ProgramData\RouteFence\embedded\mihomo.exe -f guard-mihomo-active.yaml"),
        (407, r"C:\ProgramData\RouteFence\embedded\guard-mihomo.exe -f guard-mihomo-idle.yaml"),
        (508, r"C:\Windows\System32\grep.exe mihomo"),
        (509, r"C:\Windows\System32\more.com C:\ProgramData\RouteFence\embedded\mihomo.exe"),
        (510, r"C:\Program Files\FlClash\FlClash.exe"),
        (511, r"C:\Users\test\AppData\Local\Programs\Clash Verge\resources\verge-mihomo.exe"),
    ];

    // 510 是 FlClash 的界面程序（不是内核）；508 的命令行里只是把内核程序当作搜索词。
    // 511 是另一个安装位置下的 verge-mihomo，同样属于 Clash Verge 内核。
    let external = CoreProcessMonitor::classify_processes(to_processes(&sample), false);
    assert_eq!(pids(&external), [101, 202, 203, 204, 305, 511]);
    assert_eq!(
        kinds(&external),
        [
            ClashCoreClientKind::FlClash,
            ClashCoreClientKind::ClashVerge,
            ClashCoreClientKind::ClashVerge,
            ClashCoreClientKind::ClashVerge,
            ClashCoreClientKind::Mihomo,
            ClashCoreClientKind::ClashVerge,
        ]
    );

    // 已知局限：509（`more.com <内核路径>`）的参数被当作了可执行文件，被判为内置守护内核。
    // 这只在文本输入中出现，见模块文档；Windows 系统来源只给出可执行文件路径，不受影响。
    let all = CoreProcessMonitor::classify_processes(to_processes(&sample), true);
    assert_eq!(pids(&all), [101, 202, 203, 204, 305, 406, 407, 509, 511]);
    assert!(all[5].is_embedded_guardian());
    assert_eq!(all[5].client_kind, ClashCoreClientKind::RouteGuardEmbedded);
    assert_eq!(all[6].client_kind, ClashCoreClientKind::RouteGuardEmbedded);
    assert!(!all[0].is_embedded_guardian());
}

#[test]
fn classifies_macos_style_paths_too() {
    // 看门狗测试里使用的 macOS 路径写法同样应被正确分类。
    let flclash = CoreProcessInfo::new(
        101,
        "/Applications/FlClash.app/Contents/MacOS/FlClashCore -f /tmp/config.yaml",
        ClashCoreClientKind::FlClash,
    );
    let verge = CoreProcessInfo::new(
        202,
        "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo -u /var/run/verge.sock",
        ClashCoreClientKind::ClashVerge,
    );
    let embedded = CoreProcessInfo::new(
        303,
        "/Library/Application Support/RouteGuard/embedded/mihomo -f /var/run/routeguard-guardian/guard-mihomo-active.yaml",
        ClashCoreClientKind::RouteGuardEmbedded,
    );
    for expected in [flclash, verge, embedded] {
        let actual = CoreProcessMonitor::classify_command(&expected.command);
        assert_eq!(actual, Some(expected.client_kind), "{}", expected.command);
    }
}

#[test]
fn parses_ps_output_like_swift() {
    let sample_ps = "  101 /Applications/FlClash.app/Contents/MacOS/FlClashCore -f /Users/test/config.yaml
  202 /Applications/Clash Verge.app/Contents/MacOS/verge-mihomo -u /var/run/clash-verge-service/users/501/verge-mihomo.sock
  203 /Applications/Clash Verge.app/Contents/MacOS/verge-mihomo-alpha -d /Users/test/verge
  204 /Applications/Clash Verge.app/Contents/MacOS/clash-verge
  305 /opt/homebrew/bin/mihomo -d /Users/test/.config/mihomo
  406 /Library/Application Support/RouteGuard/embedded/mihomo -f /var/run/routeguard-guardian/guard-mihomo-active.yaml
  407 /usr/local/bin/guard-mihomo -f /var/run/routeguard-guardian/guard-mihomo-idle.yaml
  508 /usr/bin/grep mihomo
  509 /bin/cat /Library/Application Support/RouteGuard/embedded/mihomo
";

    let external = CoreProcessMonitor::parse_ps_output(sample_ps, false);
    assert_eq!(pids(&external), [101, 202, 203, 204, 305]);
    assert_eq!(external[0].client_kind, ClashCoreClientKind::FlClash);
    assert_eq!(external[1].client_kind, ClashCoreClientKind::ClashVerge);
    assert_eq!(external[4].client_kind, ClashCoreClientKind::Mihomo);

    let all = CoreProcessMonitor::parse_ps_output(sample_ps, true);
    assert_eq!(pids(&all), [101, 202, 203, 204, 305, 406, 407]);
    assert!(all[5].is_embedded_guardian());
    assert_eq!(all[6].client_kind, ClashCoreClientKind::RouteGuardEmbedded);
}

#[test]
fn ps_parsing_skips_malformed_lines() {
    let output = "COMMAND PID USER
notanumber /Applications/FlClash.app/Contents/MacOS/FlClashCore
0 /opt/homebrew/bin/mihomo
2147483648 /opt/homebrew/bin/mihomo
42
   77/opt/homebrew/bin/mihomo -d /tmp

-3 /opt/homebrew/bin/mihomo
999 /usr/bin/true";
    let processes = CoreProcessMonitor::parse_ps_output(output, false);
    // 非数字 PID、0、负数、超出 Int32 的 PID、只有 PID 的行以及 PID 与路径之间没有分隔符的行
    // 都被跳过；唯一格式合法的一行（/usr/bin/true）不是内核程序。
    assert!(processes.is_empty());
}

#[test]
fn detect_uses_injected_source_and_sorts() {
    let source = FixedSource {
        processes: Ok(vec![
            (300, String::from(r"C:\opt\mihomo\mihomo.exe")),
            (100, String::from(r"C:\Program Files\FlClash\data\FlClashCore\FlClashCore.exe")),
            (200, String::from(r"C:\Program Files\Clash Verge\verge-mihomo.exe")),
            (400, String::from(r"C:\Windows\System32\notepad.exe")),
        ]),
    };
    let monitor = CoreProcessMonitor::new(source);
    assert!(monitor.has_running_external_core());
    assert_eq!(pids(&monitor.detect_core_processes(false)), [100, 200, 300]);
    assert_eq!(pids(&monitor.detect_all_core_processes()), [100, 200, 300]);
}

#[test]
fn detect_with_no_core_reports_nothing() {
    let monitor = CoreProcessMonitor::new(FixedSource {
        processes: Ok(vec![(1, String::from(r"C:\Windows\System32\lsass.exe"))]),
    });
    assert!(!monitor.has_running_external_core());
    assert!(monitor.detect_core_processes(false).is_empty());
}

#[test]
fn source_failure_is_treated_as_no_processes() {
    // 与 Swift 版一致：读取进程列表失败时按"未发现"处理。
    let monitor = CoreProcessMonitor::new(FixedSource {
        processes: Err(CoreProcessSourceError::System(5)),
    });
    assert!(monitor.detect_core_processes(true).is_empty());
    assert!(!monitor.has_running_external_core());
}

#[test]
fn non_core_commands_are_ignored() {
    for command in [
        r"C:\Windows\System32\grep.exe mihomo",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        "",
        "   ",
        r"C:\Users\test\Documents\mihomo-notes.txt",
        r"C:\Tools\mihomo-config-editor\editor.exe",
    ] {
        assert_eq!(CoreProcessMonitor::classify_command(command), None, "{command}");
    }
}

#[test]
fn absolute_paths_with_spaces_stop_at_first_argument() {
    assert_eq!(
        CoreProcessMonitor::classify_command(
            r#""C:\Program Files\Clash Verge\verge-mihomo.exe" -u sock"#
        ),
        None,
        "带引号的命令行不在 Swift 版的处理范围内"
    );
    assert_eq!(
        CoreProcessMonitor::classify_command(r"C:\Program Files\Clash Verge\verge-mihomo.exe -u sock"),
        Some(ClashCoreClientKind::ClashVerge)
    );
    assert_eq!(
        CoreProcessMonitor::classify_command(r"C:\Program Files\FlClash\data\FlClashCore\FlClashCore.exe -f config.yaml"),
        Some(ClashCoreClientKind::FlClash)
    );
}

#[cfg(not(windows))]
#[test]
fn system_source_is_unsupported_off_windows() {
    assert!(matches!(
        SystemCoreProcessSource::new(),
        Err(CoreProcessSourceError::Unsupported)
    ));
    assert_eq!(
        CoreProcessSourceError::System(5).to_string(),
        "进程枚举失败（系统错误 5）"
    );
}

