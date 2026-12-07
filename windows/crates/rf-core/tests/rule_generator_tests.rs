//! 移植自 `Tests/RouteGuardTests/RuleGeneratorTests.swift`（按 Windows 路径语义）。
//! `atomicWriteAndOnlyIfChanged` 未移植：原子写文件由后续 storage 任务实现。

use rf_core::models::ManagedApp;
use rf_core::rules::rule_generator::RuleGenerator;

fn app(name: &str, exe_path: &str) -> ManagedApp {
    ManagedApp::new("id", name, "com.example.app", exe_path, Vec::new(), true, true, 0)
}

fn app_with_extras(name: &str, exe_path: &str, extra_paths: &[&str], enabled: bool) -> ManagedApp {
    ManagedApp::new(
        "id",
        name,
        "com.example.app",
        exe_path,
        extra_paths.iter().map(|s| s.to_string()).collect(),
        enabled,
        true,
        0,
    )
}

const PROBE_PATH: &str = r"C:\Program Files\RouteFence\rf-probe.exe";

#[test]
fn normal_mode_dual_rule_set_with_k1() {
    let chrome = app_with_extras(
        "Google Chrome",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        // `/usr/local/bin/...` 属于受保护前缀会被过滤；Windows 对应 `C:\Windows\System32\...`。
        &[r"C:\Windows\System32\chromedriver.exe", r"C:\Tools\chromedriver.exe"],
        true,
    );
    let disabled_app = app_with_extras("Disabled App", r"C:\Apps\Disabled\Disabled.exe", &[], false);

    let result = RuleGenerator::generate(&[chrome, disabled_app], true, false, false, Some(PROBE_PATH));

    assert!(result.block_rules.is_empty());
    assert_eq!(result.block_yaml, "payload: []\n");

    assert!(result
        .managed_rules
        .contains(&r"PROCESS-PATH-REGEX,^C:\\Program Files\\Google\\Chrome\\Application\\chrome\.exe(\\|$)".to_string()));
    // K1：同时生成 PROCESS-NAME-REGEX（Windows 上为完整可执行文件名）。
    assert!(result.managed_rules.contains(&"PROCESS-NAME-REGEX,^chrome\\.exe( |$)".to_string()));
    // 受保护前缀下的 extraPath 被过滤，其余保留。
    assert!(!result.managed_rules.iter().any(|r| r.contains("System32")));
    assert!(result.managed_rules.contains(&r"PROCESS-PATH-REGEX,^C:\\Tools\\chromedriver\.exe(\\|$)".to_string()));
    // 探针常驻。
    assert!(result
        .managed_rules
        .contains(&r"PROCESS-PATH-REGEX,^C:\\Program Files\\RouteFence\\rf-probe\.exe(\\|$)".to_string()));
    // 禁用应用不得出现。
    assert!(!result.managed_rules.iter().any(|r| r.contains("Disabled")));
    assert!(result.managed_yaml.starts_with("payload:\n  - '"));
}

#[test]
fn extra_paths_and_deduplication() {
    let app = app_with_extras(
        "Cursor",
        r"C:\Users\admin\AppData\Local\Programs\Cursor\Cursor.exe",
        &[
            r"C:\Users\admin\AppData\Local\Programs\Cursor\resources\app\bin\cursor-helper.exe",
            r"C:\Users\admin\AppData\Local\Programs\Cursor\resources\app\bin\cursor-helper.exe\",
            r"C:\Users\admin\AppData\Local\Programs\Cursor\Cursor.exe",
        ],
        true,
    );
    let result = RuleGenerator::generate(&[app], true, false, false, None);

    let expected = [
        r"PROCESS-PATH-REGEX,^C:\\Users\\admin\\AppData\\Local\\Programs\\Cursor\\Cursor\.exe(\\|$)".to_string(),
        r"PROCESS-PATH-REGEX,^C:\\Users\\admin\\AppData\\Local\\Programs\\Cursor\\resources\\app\\bin\\cursor-helper\.exe(\\|$)".to_string(),
        "PROCESS-NAME-REGEX,^Cursor\\.exe( |$)".to_string(),
    ];
    assert_eq!(result.managed_rules, expected);
}

#[test]
fn block_mode_and_force_block_all_with_k1() {
    let telegram = app("Telegram", r"C:\Program Files\Telegram Desktop\Telegram.exe");

    let manual_blocked = RuleGenerator::generate(std::slice::from_ref(&telegram), true, true, false, Some(PROBE_PATH));

    assert!(manual_blocked
        .block_rules
        .contains(&r"PROCESS-PATH-REGEX,^C:\\Program Files\\Telegram Desktop\\Telegram\.exe(\\|$)".to_string()));
    assert!(manual_blocked.block_rules.contains(&"PROCESS-NAME-REGEX,^Telegram\\.exe( |$)".to_string()));
    // 探针绝不进入 block 规则集，始终保留在 managed-apps 中。
    assert!(!manual_blocked.block_rules.iter().any(|r| r.contains("rf-probe")));
    assert!(manual_blocked
        .managed_rules
        .contains(&r"PROCESS-PATH-REGEX,^C:\\Program Files\\RouteFence\\rf-probe\.exe(\\|$)".to_string()));
    assert!(manual_blocked.block_yaml.contains("PROCESS-NAME-REGEX,^Telegram\\.exe( |$)"));

    let line_down_blocked = RuleGenerator::generate(&[telegram], true, false, true, Some(PROBE_PATH));
    assert_eq!(line_down_blocked.block_rules, manual_blocked.block_rules);
    assert!(line_down_blocked.managed_rules.iter().any(|r| r.contains("rf-probe")));
}

#[test]
fn master_disabled_semantics() {
    let app = app("Slack", r"C:\Users\admin\AppData\Local\slack\slack.exe");

    let result = RuleGenerator::generate(&[app], false, true, true, Some(PROBE_PATH));

    assert!(result.block_rules.is_empty());
    assert_eq!(result.block_yaml, "payload: []\n");
    assert_eq!(
        result.managed_rules,
        vec![r"PROCESS-PATH-REGEX,^C:\\Program Files\\RouteFence\\rf-probe\.exe(\\|$)".to_string()]
    );
}

#[test]
fn re2_and_yaml_escaping() {
    let special_app = app("Foo+Bar (2.0) [Beta]", r"C:\Apps\Bob's C++ (2.0) [Beta] $1.exe");

    let result = RuleGenerator::generate(&[special_app], true, false, false, None);

    let expected_path_rule = r"PROCESS-PATH-REGEX,^C:\\Apps\\Bob's C\+\+ \(2\.0\) \[Beta\] \$1\.exe(\\|$)";
    let expected_name_rule = r"PROCESS-NAME-REGEX,^Bob's C\+\+ \(2\.0\) \[Beta\] \$1\.exe( |$)";
    assert_eq!(result.managed_rules, vec![expected_path_rule.to_string(), expected_name_rule.to_string()]);

    // YAML 单引号内 `'` 必须转义为 `''`。
    assert!(result
        .managed_yaml
        .contains(r"'PROCESS-PATH-REGEX,^C:\\Apps\\Bob''s C\+\+ \(2\.0\) \[Beta\] \$1\.exe(\\|$)'"));
    assert!(result
        .managed_yaml
        .contains(r"'PROCESS-NAME-REGEX,^Bob''s C\+\+ \(2\.0\) \[Beta\] \$1\.exe( |$)'"));
}

#[test]
fn injection_prevention() {
    let malicious = app_with_extras(
        "Evil\n- MATCH,DIRECT",
        "C:\\Apps\\Evil.exe\n- DOMAIN,evil.com,DIRECT",
        &["C:\\Apps\\evil\0\\bin"],
        true,
    );

    let result = RuleGenerator::generate(&[malicious], true, false, false, None);

    assert!(result.managed_rules.is_empty());
    assert_eq!(result.managed_yaml, "payload: []\n");

    assert_eq!(RuleGenerator::yaml_single_quoted("a'b\nc\rd\0e"), "'a''bcde'");
}

#[test]
fn protected_paths_filtered() {
    let protected_apps = [
        app("FlClash", r"C:\Users\admin\AppData\Local\Programs\FlClash\FlClash.exe"),
        app("Clash Verge Rev", r"C:\Program Files\Clash Verge\clash-verge.exe"),
        app("RouteGuard", r"C:\Program Files\RouteFence\rf-app.exe"),
        app("Safari", r"C:\Windows\System32\notepad.exe"),
        app("SystemTool", r"C:\Windows\System32\curl.exe"),
    ];

    let result = RuleGenerator::generate(&protected_apps, true, true, false, None);

    assert!(result.managed_rules.is_empty());
    assert!(result.block_rules.is_empty());
}

/// Swift 版把 `AppSettings` 整体作为 JSON 存入 SQLite，键名必须与 Swift 版逐字一致。
/// 期望值取自 Swift `AppSettings.CodingKeys`。
#[test]
fn app_settings_json_keys_match_swift_coding_keys() {
    let settings = rf_core::models::AppSettings::default();
    let json = serde_json::to_value(&settings).expect("serialize");
    let expected = serde_json::json!({
        "accessMode": "flclash_controller",
        "clashAPIURL": "http://127.0.0.1:9090",
        "ruleProviderName": "managed-apps",
        "ruleProviderPath": "",
        "blockRuleProviderName": "managed-apps-block",
        "blockRuleProviderPath": "",
        "wgOutboundName": "",
        "expectedEgressIP": "",
        "onCoreDown": "block_network",
        "allowLAN": false,
        "masterEnabled": true,
        "blockAllManaged": false,
        "launchAtLogin": false,
        "onboardingCompleted": false,
        "autoFollowActiveNode": true,
        "outboundByClient": {}
    });
    assert_eq!(json, expected);

    // 缺省字段取 Swift `decodeIfPresent` 的默认值；旧值 `quit` / `freeze` 迁移为 `block_network`。
    let legacy = serde_json::json!({"accessMode": "verge_controller", "onCoreDown": "quit", "outboundByClient": {"verge_controller": "Node A"}});
    let decoded: rf_core::models::AppSettings = serde_json::from_value(legacy).expect("decode");
    assert_eq!(decoded.access_mode, rf_core::models::AccessMode::VergeController);
    assert_eq!(decoded.on_core_down, rf_core::models::CoreDownAction::BlockNetwork);
    assert_eq!(decoded.outbound_by_client.get("verge_controller").map(String::as_str), Some("Node A"));
    assert!(decoded.master_enabled);
    assert_eq!(decoded.rule_provider_name, "managed-apps");
    let freeze = serde_json::json!({"onCoreDown": "freeze"});
    assert_eq!(
        serde_json::from_value::<rf_core::models::AppSettings>(freeze).expect("decode").on_core_down,
        rf_core::models::CoreDownAction::BlockNetwork
    );
    let disconnect = serde_json::json!({"onCoreDown": "disconnect_only"});
    assert_eq!(
        serde_json::from_value::<rf_core::models::AppSettings>(disconnect).expect("decode").on_core_down,
        rf_core::models::CoreDownAction::DisconnectOnly
    );
}
