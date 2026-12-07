//! 移植自 `Tests/RouteGuardTests/ClashVergePersistenceTests.swift` 与
//! `ClashValidationTests.swift` 中关于配置修补的部分：Merge.yaml、Script.js、
//! dns_config.yaml、clash-verge.yaml 的幂等修补，`.routeguard.bak` 备份不变式，以及
//! 通过 [`RecordingTransport`] 驱动的落盘与热重载流程（对应 Swift 的
//! `MockClashController`）。
//!
//! Script.js 在 Swift 测试里用 JavaScriptCore 实际执行；Rust 版没有 JavaScript 运行时，
//! 这部分改为断言生成的脚本文本（注入块只出现一次、用户 `main` 只包装一次、关键常量正确）。

use std::path::{Path, PathBuf};

use rf_core::clash::api_client::{
    ClashRequest, RecordingTransport, empty_response, json_response,
};
use rf_core::clash::flclash_patcher::{
    ConfigPatchError, DEFAULT_PROXY_SERVER_NAMESERVERS, FlClashConfigPatcher,
    create_initial_backup_if_needed,
};
use rf_core::clash::verge_patcher::{
    SCRIPT_BEGIN_MARKER, SCRIPT_END_MARKER, ClashVergeConfigPatcher,
};
use rf_core::models::{ClashAPIError, ManagedApp};
use rf_core::rules::rule_generator::{GeneratedRuleSets, RuleGenerator};

fn app(name: &str, exe_path: &str) -> ManagedApp {
    ManagedApp::new("id", name, "com.example.app", exe_path, Vec::new(), true, true, 0)
}

const TELEGRAM: &str = r"C:\Users\me\AppData\Local\TelegramDesktop\Telegram.exe";
const CHROME: &str = r"C:\Program Files\Google\Chrome\Application\chrome.exe";

fn sets(apps: &[ManagedApp]) -> GeneratedRuleSets {
    RuleGenerator::generate(apps, true, false, false, None)
}

/// 创建一个唯一的临时目录；每个测试结束时删除。
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let path = std::env::temp_dir().join(format!("routeguard-{tag}-{}-{nonce}", std::process::id()));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write(&self, name: &str, content: &str) -> PathBuf {
        let path = self.0.join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create parent");
        }
        std::fs::write(&path, content).expect("write file");
        path
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.0.join(name)).expect("read file")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// 断言修补是幂等的：对输入修补一次与再修补一次，结果逐字节相同。返回第一次的结果。
fn assert_idempotent(input: &str, mut patch: impl FnMut(&str) -> String) -> String {
    let first = patch(input);
    let second = patch(&first);
    assert_eq!(first, second, "patch is not idempotent");
    first
}

fn read_backup(path: &Path) -> String {
    std::fs::read_to_string(format!("{}.routeguard.bak", path.display())).expect("read backup")
}

/// 为「配置有效、规则已生效」这一常见情形准备传输层：`/configs` 返回 TUN 已开启。
fn healthy_transport(rules: Vec<rf_core::models::ClashRule>) -> RecordingTransport {
    let mut transport = RecordingTransport::new();
    transport.push_ok(Some("GET"), Some("/configs"), json_response(200, &serde_json::json!({
        "mode": "rule", "tun": {"enable": true}
    })));
    transport.push_ok(Some("PUT"), Some("/configs"), empty_response(204));
    transport.push_ok(Some("GET"), Some("/rules"), json_response(200, &serde_json::json!({ "rules": rules })));
    transport
}

// ---------------------------------------------------------------------------
// Merge.yaml
// ---------------------------------------------------------------------------

#[test]
fn merge_yaml_uses_inline_providers_and_is_idempotent() {
    let patcher = ClashVergeConfigPatcher::new(".");
    let rule_sets = sets(&[app("Telegram", TELEGRAM)]);

    let original = "mode: global\n\
                    ipv6: true\n\
                    dns:\n\
                    \x20 enable: true\n\
                    \x20 ipv6: true\n\
                    \x20 respect-rules: false\n\
                    \x20 proxy-server-nameserver: []\n\
                    rule-providers:\n\
                    \x20 user-custom:\n\
                    \x20 \x20 type: http\n\
                    \x20 \x20 behavior: domain\n\
                    \x20 \x20 url: https://example.com/rules.yaml\n";
    let patched = assert_idempotent(original, |yaml| patcher.patch_merge_yaml(yaml, &rule_sets));

    for line in ["mode: rule", "ipv6: false", "find-process-mode: always", "dns:", "rule-providers:"] {
        assert!(patched.lines().any(|l| l == line), "missing top-level line {line:?}");
    }

    // DNS 约束与 proxy-server-nameserver 自动补齐。
    assert!(patched.contains("respect-rules: true"));
    assert!(patched.contains("223.5.5.5"));
    assert!(patched.contains("1.1.1.1"));
    assert!(!patched.contains("proxy-server-nameserver: []"));

    // 用户自己的 provider 被保留，围栏规则集以 inline 形式写入（含 K1 进程名规则）。
    assert!(patched.contains("user-custom:"));
    assert!(patched.contains("managed-apps:"));
    assert!(patched.contains("managed-apps-block:"));
    assert!(patched.contains("type: inline"));
    assert!(patched.contains(r"PROCESS-PATH-REGEX,^C:\\Users\\me\\AppData\\Local\\TelegramDesktop\\Telegram\.exe(\\|$)"));
    assert!(patched.contains(r"PROCESS-NAME-REGEX,^Telegram\.exe( |$)"));
    // 阻断规则集此时为空。
    assert!(patched.contains("payload: []"));
}

#[test]
fn merge_yaml_keeps_user_nameservers() {
    let patcher = ClashVergeConfigPatcher::new(".");
    let rule_sets = sets(&[]);
    let original = "dns:\n  enable: true\n  proxy-server-nameserver:\n    - 9.9.9.9\n";
    let patched = patcher.patch_merge_yaml(original, &rule_sets);
    assert!(patched.contains("9.9.9.9"));
    assert!(!patched.contains("223.5.5.5"));
}

#[test]
fn merge_yaml_strips_stale_route_guard_rules() {
    let patcher = ClashVergeConfigPatcher::new(".");
    let rule_sets = sets(&[app("Chrome", CHROME)]);

    let original = "mode: rule\n\
                    prepend-rules:\n\
                    \x20 - RULE-SET,managed-apps-block,REJECT\n\
                    \x20 - RULE-SET,managed-apps,US-Oregon-WG\n\
                    rules:\n\
                    \x20 - RULE-SET,managed-apps,US-Oregon-WG\n\
                    \x20 - DOMAIN-SUFFIX,example.com,DIRECT\n";
    let patched = assert_idempotent(original, |yaml| patcher.patch_merge_yaml(yaml, &rule_sets));

    // 残留的置顶规则被清理；清空后的节被移除；用户规则保留。
    assert!(!patched.contains("US-Oregon-WG"));
    assert!(!patched.contains("prepend-rules:"));
    assert!(patched.contains("DOMAIN-SUFFIX,example.com,DIRECT"));
}

// ---------------------------------------------------------------------------
// Script.js
// ---------------------------------------------------------------------------

#[test]
fn script_js_wraps_user_main_once() {
    let patcher = ClashVergeConfigPatcher::new(".");
    let rule_sets = sets(&[app("Chrome", CHROME)]);

    let user_script = "// User's existing Verge script\n\
                       function main(config, profileName) {\n\
                       \x20 config[\"mixed-port\"] = 7897;\n\
                       \x20 return config;\n\
                       }\n";
    let patch = |js: &str| {
        patcher
            .patch_script_js(js, &rule_sets, "US-Oregon-WG", false)
            .expect("patch")
    };
    let patched = assert_idempotent(user_script, patch);

    assert_eq!(patched.matches("function __rgUserMain(").count(), 1);
    assert_eq!(patched.matches("function main(config, profileName)").count(), 1);
    assert!(patched.contains("typeof __rgUserMain === \"function\""));
    assert!(patched.contains("config[\"mixed-port\"] = 7897;"));
    assert!(patched.contains("US-Oregon-WG"));
    // 规则以 JSON 数组字面量写入脚本，反斜杠在 JS 源码中是转义后的 `\\.`。
    assert!(patched.contains(r"PROCESS-NAME-REGEX,^chrome\\.exe( |$)"));
    // 用户的代码在前，注入块在后。
    let user_at = patched.find("config[\"mixed-port\"]").expect("user code");
    let block_at = patched.find(SCRIPT_BEGIN_MARKER).expect("marker");
    assert!(user_at < block_at);
}

#[test]
fn script_js_accepts_arrow_and_const_main() {
    let patcher = ClashVergeConfigPatcher::new(".");
    let rule_sets = sets(&[]);

    let const_main = "const main = (config) => { return config; };\n";
    let patched = patcher
        .patch_script_js(const_main, &rule_sets, "US-WG", false)
        .expect("patch");
    assert!(patched.contains("const __rgUserMain ="));

    let let_main = "let main = function (config) { return config; };\n";
    let patched = patcher
        .patch_script_js(let_main, &rule_sets, "US-WG", false)
        .expect("patch");
    assert!(patched.contains("const __rgUserMain ="));
}

#[test]
fn script_js_does_not_rename_unrelated_identifiers() {
    let patcher = ClashVergeConfigPatcher::new(".");
    let rule_sets = sets(&[]);

    // `domain` 里含有 `main` 子串，`mainly` 以 `main` 开头：都不能被当作 `main`。
    let script = "const domain = 1;\nconst mainly = 2;\nfunction main(config) { return config; }\n";
    let patched = patcher
        .patch_script_js(script, &rule_sets, "US-WG", false)
        .expect("patch");
    assert!(patched.contains("const domain = 1;"));
    assert!(patched.contains("const mainly = 2;"));
    assert!(patched.contains("function __rgUserMain(config)"));
    assert_eq!(patched.matches("function __rgUserMain(").count(), 1);
}

#[test]
fn script_js_replaces_previous_block_instead_of_appending() {
    let patcher = ClashVergeConfigPatcher::new(".");
    let rule_sets = sets(&[app("Chrome", CHROME)]);

    let first = patcher
        .patch_script_js("", &rule_sets, "OLD-OUTBOUND", false)
        .expect("patch");
    // 用户后来改了出站名称：再次修补后旧名称不得残留，注入块仍只有一个。
    let second = patcher
        .patch_script_js(&first, &rule_sets, "NEW-OUTBOUND", false)
        .expect("patch");
    assert!(!second.contains("OLD-OUTBOUND"));
    assert!(second.contains("NEW-OUTBOUND"));
    assert_eq!(second.matches(SCRIPT_BEGIN_MARKER).count(), 1);
    assert_eq!(second.matches(SCRIPT_END_MARKER).count(), 1);
}

#[test]
fn script_js_rejects_empty_outbound() {
    let patcher = ClashVergeConfigPatcher::new(".");
    let rule_sets = sets(&[]);
    assert_eq!(
        patcher.patch_script_js("", &rule_sets, "   ", false),
        Err(ConfigPatchError::MissingOutboundName)
    );
}

// ---------------------------------------------------------------------------
// dns_config.yaml
// ---------------------------------------------------------------------------

#[test]
fn dns_config_sets_constraints_and_is_idempotent() {
    let patcher = ClashVergeConfigPatcher::new(".");
    let original = "enable: true\n\
                    enhanced-mode: fake-ip\n\
                    ipv6: true\n\
                    respect-rules: false\n\
                    nameserver:\n\
                    \x20 - https://doh.pub/dns-query\n";
    let patched = assert_idempotent(original, |yaml| patcher.patch_dns_config_yaml(yaml));

    assert!(patched.contains("respect-rules: true"));
    assert!(patched.contains("ipv6: false"));
    assert!(patched.contains("proxy-server-nameserver:"));
    assert!(patched.contains("223.5.5.5"));
    assert!(patched.contains("enhanced-mode: fake-ip"));
    // 用户自己的 nameserver 被保留。
    assert!(patched.contains("- https://doh.pub/dns-query"));
}

#[test]
fn dns_config_preserves_indentless_sequences() {
    let patcher = ClashVergeConfigPatcher::new(".");
    // Clash Verge Rev 2.5.x 的 serde_yaml 输出：序列项与键同缩进。
    let real_verge = "dns:\n\
                      \x20 enable: true\n\
                      \x20 ipv6: true\n\
                      \x20 proxy-server-nameserver:\n\
                      \x20 - https://doh.pub/dns-query\n\
                      \x20 - https://dns.alidns.com/dns-query\n\
                      \x20 - tls://223.5.5.5\n\
                      \x20 respect-rules: false\n";
    let patched = assert_idempotent(real_verge, |yaml| patcher.patch_dns_config_yaml(yaml));

    assert!(patched.contains("  ipv6: false"));
    assert!(patched.contains("  respect-rules: true"));
    // 已有的非空列表不得被重复注入默认值。
    assert!(!patched.contains("    - 223.5.5.5"));
    assert!(patched.contains("  - https://doh.pub/dns-query"));
}

#[test]
fn dns_config_self_heals_mixed_indentation() {
    let patcher = ClashVergeConfigPatcher::new(".");
    let corrupted = "dns:\n\
                     \x20 enable: true\n\
                     \x20 ipv6: false\n\
                     \x20 proxy-server-nameserver:\n\
                     \x20 \x20 \x20 - 223.5.5.5\n\
                     \x20 \x20 \x20 - 1.1.1.1\n\
                     \x20 - 223.5.5.5\n\
                     \x20 - https://doh.pub/dns-query\n\
                     \x20 respect-rules: true\n";
    let healed = patcher.patch_dns_config_yaml(corrupted);
    let lines: Vec<&str> = healed.lines().collect();

    assert!(!healed.contains("    - 223.5.5.5"));
    assert_eq!(lines.iter().filter(|l| l.contains("223.5.5.5")).count(), 1);
    assert!(lines.contains(&"  - 223.5.5.5"));
    assert!(lines.contains(&"  - 1.1.1.1"));
    assert!(lines.contains(&"  - https://doh.pub/dns-query"));
}

// ---------------------------------------------------------------------------
// clash-verge.yaml
// ---------------------------------------------------------------------------

#[test]
fn runtime_config_aligns_tun_without_clobbering_other_fields() {
    let patcher = ClashVergeConfigPatcher::new(".");
    let rule_sets = sets(&[]);

    let original = "mode: rule\n\
                    tun:\n\
                    \x20 enable: true\n\
                    \x20 stack: gvisor\n\
                    \x20 auto-route: true\n\
                    rules:\n\
                    \x20 - IP-CIDR,198.51.100.7/32,DIRECT\n\
                    \x20 - MATCH,DIRECT\n";
    let aligned_off = patcher
        .patch_runtime_config_yaml(original, &rule_sets, "US-WG", false, Some(false))
        .expect("patch");
    assert!(aligned_off.contains("  enable: false"));
    assert!(aligned_off.contains("  stack: gvisor"));
    assert!(aligned_off.contains("  auto-route: true"));

    let aligned_on = patcher
        .patch_runtime_config_yaml(&aligned_off, &rule_sets, "US-WG", false, Some(true))
        .expect("patch");
    assert!(aligned_on.contains("  enable: true"));
    assert!(aligned_on.contains("  stack: gvisor"));
}

#[test]
fn runtime_config_preserves_indentless_sequences() {
    let patcher = ClashVergeConfigPatcher::new(".");
    let rule_sets = sets(&[app("Chrome", CHROME)]);

    let real_verge = "mode: rule\n\
                      tun:\n\
                      \x20 enable: true\n\
                      \x20 stack: gvisor\n\
                      dns:\n\
                      \x20 enable: true\n\
                      \x20 ipv6: false\n\
                      \x20 proxy-server-nameserver:\n\
                      \x20 - 223.5.5.5\n\
                      \x20 - 119.29.29.29\n\
                      proxies:\n\
                      - name: US-Oregon-WG\n\
                      \x20 type: wireguard\n\
                      rules:\n\
                      - IP-CIDR,35.212.194.50/32,DIRECT,no-resolve\n\
                      - RULE-SET,private,DIRECT\n\
                      - MATCH,PROXY\n";
    let patch = |yaml: &str| {
        patcher
            .patch_runtime_config_yaml(yaml, &rule_sets, "US-Oregon-WG", false, None)
            .expect("patch")
    };
    let patched = assert_idempotent(real_verge, patch);
    let lines: Vec<&str> = patched.lines().collect();

    // `current_tun_enabled` 为 `None` 时保留磁盘上的 `tun.enable`。
    assert!(lines.contains(&"  enable: true"));
    // 已有的同缩进序列不得被重复注入默认值。
    assert!(!patched.contains("    - 223.5.5.5"));
    assert!(lines.contains(&"  - 119.29.29.29"));
    // 规则对齐到原文件 `rules` 的 0 缩进。
    assert!(lines.contains(&"- IP-CIDR,35.212.194.50/32,DIRECT,no-resolve"));
    assert!(lines.contains(&"- RULE-SET,managed-apps-block,REJECT"));
    assert!(lines.contains(&"- RULE-SET,managed-apps,US-Oregon-WG"));
    assert!(!lines.contains(&"  - RULE-SET,managed-apps-block,REJECT"));
}

#[test]
fn runtime_config_self_heals_mixed_rule_indentation() {
    let patcher = ClashVergeConfigPatcher::new(".");
    let rule_sets = sets(&[]);

    let corrupted = "mode: rule\n\
                     proxies:\n\
                     - name: US-Oregon-WG\n\
                     \x20 type: wireguard\n\
                     rules:\n\
                     - IP-CIDR,35.212.194.50/32,DIRECT,no-resolve\n\
                     \x20 - RULE-SET,managed-apps-block,REJECT\n\
                     \x20 - RULE-SET,managed-apps,US-Oregon-WG\n\
                     - MATCH,PROXY\n";
    let healed = patcher
        .patch_runtime_config_yaml(corrupted, &rule_sets, "US-Oregon-WG", false, Some(true))
        .expect("patch");
    let lines: Vec<&str> = healed.lines().collect();

    assert!(lines.contains(&"- RULE-SET,managed-apps-block,REJECT"));
    assert!(lines.contains(&"- RULE-SET,managed-apps,US-Oregon-WG"));
    assert!(!lines.contains(&"  - RULE-SET,managed-apps-block,REJECT"));
}

#[test]
fn missing_outbound_falls_back_fail_closed_to_reject() {
    let patcher = ClashVergeConfigPatcher::new(".");
    let rule_sets = sets(&[app("Chrome", CHROME)]);

    let with_other_proxy = "mode: rule\n\
                           proxies:\n\
                           - { name: \"AWS-EU-North-WG\", type: wireguard, server: 13.51.165.209 }\n\
                           rules:\n\
                           - MATCH,DIRECT\n";
    let patched_missing = patcher
        .patch_runtime_config_yaml(with_other_proxy, &rule_sets, "US-Oregon-Reality", false, Some(true))
        .expect("patch");
    assert!(patched_missing.contains("- RULE-SET,managed-apps,REJECT"));
    assert!(!patched_missing.contains("US-Oregon-Reality"));

    let patched_present = patcher
        .patch_runtime_config_yaml(with_other_proxy, &rule_sets, "AWS-EU-North-WG", false, Some(true))
        .expect("patch");
    assert!(patched_present.contains("- RULE-SET,managed-apps,AWS-EU-North-WG"));

    // 块映射形式声明的出站同样被识别。
    let block_proxies = "proxies:\n- name: JP-Tokyo\n  type: vless\n";
    let patched_block = patcher
        .patch_runtime_config_yaml(block_proxies, &rule_sets, "JP-Tokyo", false, None)
        .expect("patch");
    assert!(patched_block.contains("- RULE-SET,managed-apps,JP-Tokyo"));

    // 声明了空的 proxies 时 fail-closed。
    let empty_proxies = "mode: rule\nproxies: []\nrules:\n  - MATCH,DIRECT\n";
    let patched_empty = patcher
        .patch_runtime_config_yaml(empty_proxies, &rule_sets, "US-Oregon-WG", false, Some(true))
        .expect("patch");
    assert!(patched_empty.contains("RULE-SET,managed-apps,REJECT"));
    assert!(!patched_empty.contains("US-Oregon-WG"));
}

// ---------------------------------------------------------------------------
// Disk patching, backups and reload
// ---------------------------------------------------------------------------

fn client_with(transport: &RecordingTransport) -> rf_core::clash::api_client::ClashAPIClient {
    rf_core::clash::api_client::ClashAPIClient::with_transport(
        &rf_core::models::ClashEndpoint::parse("http://127.0.0.1:9097").expect("endpoint"),
        "",
        std::time::Duration::from_secs(5),
        std::sync::Arc::new(transport.clone()),
    )
    .expect("client")
}

#[test]
fn full_apply_and_reload_keeps_single_backup_and_uses_force_false() {
    let dir = TempDir::new("verge");
    let patcher = ClashVergeConfigPatcher::new(dir.path());

    let initial_merge = "mode: global\n";
    let initial_script = "function main(config) { return config; }\n";
    let initial_dns = "enable: true\nipv6: true\n";
    let initial_runtime = "mode: global\n\
                          tun:\n\
                          \x20 enable: false\n\
                          \x20 stack: system\n\
                          rules:\n\
                          \x20 - IP-CIDR,203.0.113.88/32,DIRECT\n\
                          \x20 - MATCH,DIRECT\n";
    let merge_path = dir.write("profiles/Merge.yaml", initial_merge);
    let script_path = dir.write("profiles/Script.js", initial_script);
    let dns_path = dir.write("dns_config.yaml", initial_dns);
    let runtime_path = dir.write("clash-verge.yaml", initial_runtime);

    let discord = app("Discord", r"C:\Users\me\AppData\Local\Discord\Update.exe");
    let sets1 = sets(std::slice::from_ref(&discord));

    let mut transport = healthy_transport(vec![
        rf_core::models::ClashRule {
            rule_type: "IP-CIDR".to_string(),
            payload: "203.0.113.88/32".to_string(),
            proxy: "DIRECT".to_string(),
            size: None,
        },
        rf_core::models::ClashRule {
            rule_type: "RULE-SET".to_string(),
            payload: "managed-apps-block".to_string(),
            proxy: "REJECT".to_string(),
            size: None,
        },
        rf_core::models::ClashRule {
            rule_type: "RULE-SET".to_string(),
            payload: "managed-apps".to_string(),
            proxy: "US-WG".to_string(),
            size: None,
        },
        rf_core::models::ClashRule {
            rule_type: "MATCH".to_string(),
            payload: String::new(),
            proxy: "DIRECT".to_string(),
            size: None,
        },
    ]);
    // 规则集条数在两轮修补之间会变化，所以这条规则只响应一次，由第二轮的新规则接替。
    transport.push_ok(
        Some("GET"),
        Some("/providers/rules"),
        json_response(
            200,
            &serde_json::json!({ "providers": {
                "managed-apps-block": { "name": "managed-apps-block", "behavior": "classical", "ruleCount": sets1.block_rules.len() },
                "managed-apps": { "name": "managed-apps", "behavior": "classical", "ruleCount": sets1.managed_rules.len() }
            } }),
        ),
    );
    // 这个测试会连续执行两次 apply_and_reload，各接口在第二次执行时也要能响应。
    transport.keep_rules_forever();
    let client = client_with(&transport);

    let result1 = patcher
        .apply_and_reload(&sets1, "US-WG", false, None, &client)
        .expect("apply");

    // TUN 状态与运行态对齐为 true，规则校验通过。
    assert!(result1.aligned_tun_enabled);
    assert!(result1.rule_validation.is_valid);
    let runtime_after1 = dir.read("clash-verge.yaml");
    assert!(runtime_after1.contains("  enable: true"));

    // 重载使用 payload + force=false，不使用 path。
    let requests = transport.requests();
    let payload_reloads: Vec<&ClashRequest> = requests
        .iter()
        .filter(|r| r.method == "PUT" && r.path == "/configs")
        .collect();
    assert_eq!(payload_reloads.len(), 1);
    assert_eq!(payload_reloads[0].query, "force=false");
    let body: serde_json::Value = serde_json::from_slice(payload_reloads[0].body.as_deref().expect("body")).expect("json");
    assert_eq!(body["payload"].as_str(), Some(runtime_after1.as_str()));
    assert_eq!(
        requests.iter().filter(|r| r.method == "GET" && r.path == "/rules").count(),
        1
    );

    // 四个文件各自保留单一初始备份。
    assert_eq!(read_backup(&merge_path), initial_merge);
    assert_eq!(read_backup(&script_path), initial_script);
    assert_eq!(read_backup(&dns_path), initial_dns);
    assert_eq!(read_backup(&runtime_path), initial_runtime);

    // 二次修补（更换应用与阻断状态）：备份不得被覆盖，Script.js 不得二次包装。
    let slack = app("Slack", r"C:\Users\me\AppData\Local\slack\slack.exe");
    let apps = vec![discord, slack];
    let sets2 = RuleGenerator::generate(&apps, true, true, false, None);
    // 内核重载后的规则集条数应与新的规则集一致；把它加到一直生效的规则前面，
    // 让第二轮修补读到新的条数。
    transport.prepend_ok(
        Some("GET"),
        Some("/providers/rules"),
        json_response(
            200,
            &serde_json::json!({ "providers": {
                "managed-apps-block": { "name": "managed-apps-block", "behavior": "classical", "ruleCount": sets2.block_rules.len() },
                "managed-apps": { "name": "managed-apps", "behavior": "classical", "ruleCount": sets2.managed_rules.len() }
            } }),
        ),
    );

    let result2 = patcher
        .apply_and_reload(&sets2, "US-WG", false, None, &client)
        .expect("apply");
    assert!(result2.rule_validation.is_valid);

    assert_eq!(read_backup(&merge_path), initial_merge);
    assert_eq!(read_backup(&script_path), initial_script);
    assert_eq!(read_backup(&dns_path), initial_dns);
    assert_eq!(read_backup(&runtime_path), initial_runtime);

    let final_script = dir.read("profiles/Script.js");
    assert_eq!(final_script.matches("function __rgUserMain(").count(), 1);
    // Script.js 中的规则是 JSON 字符串，反斜杠在 JS 源码里是转义后的 `\\.`。
    assert!(final_script.contains(r"PROCESS-NAME-REGEX,^slack\\.exe( |$)"));
}

#[test]
fn apply_and_reload_preserves_tun_on_transient_get_config_failure() {
    let dir = TempDir::new("verge-tun");
    let patcher = ClashVergeConfigPatcher::new(dir.path());
    let _runtime = dir.write(
        "clash-verge.yaml",
        "mode: rule\ntun:\n  enable: true\n  stack: gvisor\n  auto-route: true\nrules:\n  - MATCH,DIRECT\n",
    );

    let chrome = app("Google Chrome", CHROME);
    let rule_sets = sets(&[chrome]);
    assert!(rule_sets.managed_rules.len() >= 2);

    let mut transport = RecordingTransport::new();
    transport.push_err(Some("GET"), Some("/configs"), ClashAPIError::Timeout);
    transport.push_ok(Some("PUT"), Some("/configs"), empty_response(204));
    transport.push_ok(
        Some("GET"),
        Some("/rules"),
        json_response(200, &serde_json::json!({ "rules": [
            { "type": "RULE-SET", "payload": "managed-apps-block", "proxy": "REJECT" },
            { "type": "RULE-SET", "payload": "managed-apps", "proxy": "US-WG" },
            { "type": "MATCH", "payload": "", "proxy": "DIRECT" }
        ] })),
    );
    transport.push_ok(
        Some("GET"),
        Some("/providers/rules"),
        json_response(200, &serde_json::json!({ "providers": {
            "managed-apps-block": { "ruleCount": rule_sets.block_rules.len() },
            "managed-apps": { "ruleCount": rule_sets.managed_rules.len() }
        } })),
    );
    let client = client_with(&transport);

    // 读取运行态失败的瞬间，磁盘上的 `tun.enable: true` 必须保留，不能被改写成 false。
    let result = patcher
        .apply_and_reload(&rule_sets, "US-WG", false, None, &client)
        .expect("apply");
    assert!(result.aligned_tun_enabled);
    assert!(result.rule_validation.is_valid);
    let runtime_after = dir.read("clash-verge.yaml");
    assert!(runtime_after.contains("  enable: true"));
    assert!(!runtime_after.contains("  enable: false"));
}

#[test]
fn apply_and_reload_reports_stale_provider_rule_counts() {
    let dir = TempDir::new("verge-count");
    let patcher = ClashVergeConfigPatcher::new(dir.path());
    let chrome = app("Google Chrome", CHROME);
    let rule_sets = sets(std::slice::from_ref(&chrome));
    let blocked_sets = RuleGenerator::generate(&[chrome], true, true, false, None);
    assert!(blocked_sets.block_rules.len() >= 2);

    let rules = serde_json::json!({ "rules": [
        { "type": "RULE-SET", "payload": "managed-apps-block", "proxy": "REJECT" },
        { "type": "RULE-SET", "payload": "managed-apps", "proxy": "US-WG" },
        { "type": "MATCH", "payload": "", "proxy": "DIRECT" }
    ] });

    let run = |providers: serde_json::Value| -> rf_core::models::RuleOrderValidation {
        let mut transport = RecordingTransport::new();
        transport.push_ok(Some("GET"), Some("/configs"), json_response(200, &serde_json::json!({
            "mode": "rule", "tun": {"enable": true}
        })));
        transport.push_ok(Some("PUT"), Some("/configs"), empty_response(204));
        transport.push_ok(Some("GET"), Some("/rules"), json_response(200, &rules));
        transport.push_ok(Some("GET"), Some("/providers/rules"), json_response(200, &providers));
        let client = client_with(&transport);
        patcher
            .apply_and_reload(&rule_sets, "US-WG", false, None, &client)
            .expect("apply")
            .rule_validation
    };

    // 重载后 managed-apps 的条数不足时校验失败。
    let stale = run(serde_json::json!({ "providers": {
        "managed-apps-block": { "ruleCount": 0 },
        "managed-apps": { "ruleCount": 1 }
    } }));
    assert!(!stale.is_valid);
    assert!(stale
        .issues
        .iter()
        .any(|issue| issue.contains("managed-apps") && issue.contains('1')));

    // 阻断状态下 managed-apps-block 的条数不足时校验失败。
    let mut transport = RecordingTransport::new();
    transport.push_ok(Some("GET"), Some("/configs"), json_response(200, &serde_json::json!({
        "mode": "rule", "tun": {"enable": true}
    })));
    transport.push_ok(Some("PUT"), Some("/configs"), empty_response(204));
    transport.push_ok(Some("GET"), Some("/rules"), json_response(200, &rules));
    transport.push_ok(
        Some("GET"),
        Some("/providers/rules"),
        json_response(200, &serde_json::json!({ "providers": {
            "managed-apps-block": { "ruleCount": 0 },
            "managed-apps": { "ruleCount": blocked_sets.managed_rules.len() }
        } })),
    );
    let client = client_with(&transport);
    let stale_block = patcher
        .apply_and_reload(&blocked_sets, "US-WG", false, None, &client)
        .expect("apply")
        .rule_validation;
    assert!(!stale_block.is_valid);
    assert!(stale_block
        .issues
        .iter()
        .any(|issue| issue.contains("managed-apps-block")));

    // 缺少 provider 时校验失败。
    let missing = run(serde_json::json!({ "providers": {} }));
    assert!(!missing.is_valid);
    assert!(missing.issues.iter().any(|i| i.contains("缺少围栏规则集 provider")));
    assert!(missing.issues.iter().any(|i| i.contains("缺少阻断规则集 provider")));
}

#[test]
fn payload_reload_falls_back_to_path_only_when_payload_is_unsupported() {
    let dir = TempDir::new("verge-payload");
    let patcher = ClashVergeConfigPatcher::new(dir.path());
    let _runtime = dir.write(
        "clash-verge.yaml",
        "mode: rule\nexternal-controller: 127.0.0.1:9097\nproxies:\n  - name: US-Oregon-WG\n    type: wireguard\nrules:\n  - MATCH,DIRECT\n",
    );
    let rule_sets = sets(&[app("Google Chrome", CHROME)]);

    let valid_rules = serde_json::json!({ "rules": [
        { "type": "IP-CIDR", "payload": "203.0.113.88/32", "proxy": "DIRECT" },
        { "type": "RULE-SET", "payload": "managed-apps-block", "proxy": "REJECT" },
        { "type": "RULE-SET", "payload": "managed-apps", "proxy": "US-Oregon-WG" },
        { "type": "MATCH", "payload": "", "proxy": "DIRECT" }
    ] });
    let providers = serde_json::json!({ "providers": {
        "managed-apps-block": { "type": "inline", "behavior": "classical", "ruleCount": rule_sets.block_rules.len() },
        "managed-apps": { "type": "inline", "behavior": "classical", "ruleCount": rule_sets.managed_rules.len() }
    } });

    // 1. 内核不支持 payload：回退为按路径重载，force=false。
    let mut transport = RecordingTransport::new();
    transport.push_ok(Some("GET"), Some("/configs"), json_response(200, &serde_json::json!({
        "mode": "rule", "tun": {"enable": true}
    })));
    transport.push_err(
        Some("PUT"),
        Some("/configs"),
        ClashAPIError::HttpError {
            status_code: 400,
            body: String::from(r#"{"message":"payload reload is unsupported"}"#),
        },
    );
    transport.push_ok(Some("PUT"), Some("/configs"), empty_response(204));
    transport.push_ok(Some("GET"), Some("/rules"), json_response(200, &valid_rules));
    transport.push_ok(Some("GET"), Some("/providers/rules"), json_response(200, &providers));
    let client = client_with(&transport);

    let result = patcher
        .apply_and_reload(&rule_sets, "US-Oregon-WG", false, None, &client)
        .expect("apply");
    assert!(result.rule_validation.is_valid);
    assert!(result.aligned_tun_enabled);

    let all_requests = transport.requests();
    let reloads: Vec<&ClashRequest> = all_requests
        .iter()
        .filter(|r| r.method == "PUT" && r.path == "/configs")
        .collect();
    assert_eq!(reloads.len(), 2);
    assert_eq!(reloads[0].query, "force=false");
    assert!(reloads[0].body.is_some());
    let first_body: serde_json::Value =
        serde_json::from_slice(reloads[0].body.as_deref().expect("body")).expect("json");
    assert!(first_body.get("payload").is_some());
    assert_eq!(reloads[1].query, "force=false");
    let second_body: serde_json::Value =
        serde_json::from_slice(reloads[1].body.as_deref().expect("body")).expect("json");
    assert_eq!(
        second_body["path"].as_str(),
        Some(patcher.runtime_config_path().to_string_lossy().as_ref())
    );

    // 2. 真实的 YAML 错误不得被吞掉，也不得回退为按路径重载。
    let mut transport = RecordingTransport::new();
    transport.push_ok(Some("GET"), Some("/configs"), json_response(200, &serde_json::json!({
        "mode": "rule", "tun": {"enable": true}
    })));
    transport.push_err(Some("PUT"),
        Some("/configs"),
        ClashAPIError::HttpError {
            status_code: 400,
            body: String::from("yaml: line 10: did not find expected key"),
        });
    let client = client_with(&transport);
    let error = patcher
        .apply_and_reload(&rule_sets, "US-Oregon-WG", false, None, &client)
        .expect_err("real YAML errors must propagate");
    match error {
        rf_core::clash::flclash_patcher::ClashError::Api(ClashAPIError::HttpError { status_code, body }) => {
            assert_eq!(status_code, 400);
            assert!(body.contains("did not find expected key"));
        }
        other => panic!("unexpected error: {other}"),
    }
    let path_reloads = transport
        .requests()
        .iter()
        .filter(|r| r.method == "PUT" && r.path == "/configs")
        .count();
    assert_eq!(path_reloads, 1, "must not retry via path");
}

#[test]
fn fl_clash_apply_and_reload_is_idempotent_and_keeps_single_backup() {
    let dir = TempDir::new("flclash");
    let hash_rules = dir.0.join("profiles/providers/prof1/rules");
    std::fs::create_dir_all(&hash_rules).expect("mkdir");

    let patcher = FlClashConfigPatcher::new(dir.path());
    let managed_hash = hash_rules.join(rf_core::clash::flclash_patcher::md5_hex(
        &patcher.managed_rule_file_path().to_string_lossy(),
    ));
    let block_hash = hash_rules.join(rf_core::clash::flclash_patcher::md5_hex(
        &patcher.block_rule_file_path().to_string_lossy(),
    ));
    std::fs::write(&managed_hash, "old").expect("write");
    std::fs::write(&block_hash, "old").expect("write");

    let original_config = "mode: global\n\
                           ipv6: true\n\
                           dns:\n\
                           \x20 enable: true\n\
                           \x20 ipv6: true\n\
                           \x20 respect-rules: false\n\
                           rules:\n\
                           \x20 - IP-CIDR,203.0.113.5/32,DIRECT\n\
                           \x20 - DOMAIN-SUFFIX,example.com,DIRECT\n\
                           \x20 - MATCH,PROXY\n";
    let config_path = dir.write("config.yaml", original_config);

    let rule_sets = sets(&[app("Chrome", CHROME)]);

    let mut transport = RecordingTransport::new();
    transport.push_ok(Some("PUT"), Some("/configs"), empty_response(204));
    transport.push_ok(Some("PUT"), Some("/providers/rules/managed-apps-block"), empty_response(204));
    transport.push_ok(Some("PUT"), Some("/providers/rules/managed-apps"), empty_response(204));
    transport.push_ok(
        Some("GET"),
        Some("/rules"),
        json_response(200, &serde_json::json!({ "rules": [
            { "type": "IP-CIDR", "payload": "203.0.113.5/32", "proxy": "DIRECT" },
            { "type": "RULE-SET", "payload": "managed-apps-block", "proxy": "REJECT" },
            { "type": "RULE-SET", "payload": "managed-apps", "proxy": "US-WG" },
            { "type": "MATCH", "payload": "", "proxy": "PROXY" }
        ] })),
    );
    // 这个测试会连续执行两次 apply_and_reload，各接口在第二次执行时也要能响应。
    transport.keep_rules_forever();
    let client = client_with(&transport);

    let result1 = patcher
        .apply_and_reload(&rule_sets, "US-WG", false, None, &[], &[], &client)
        .expect("apply");
    assert_eq!(result1.rule_validation.as_ref().map(|v| v.is_valid), Some(true));
    assert_eq!(result1.synced_hashed_paths.len(), 2);
    assert_eq!(std::fs::read_to_string(&managed_hash).expect("read"), rule_sets.managed_yaml);
    assert_eq!(std::fs::read_to_string(&block_hash).expect("read"), rule_sets.block_yaml);

    let patched1 = dir.read("config.yaml");
    assert_eq!(read_backup(&config_path), original_config);

    // 规则顺序：`/32` 规则在前，随后 block -> managed -> 其余用户规则。
    let index_of = |needle: &str| patched1.lines().position(|l| l.contains(needle)).expect(needle);
    assert!(index_of("203.0.113.5/32") < index_of("RULE-SET,managed-apps-block,REJECT"));
    assert!(index_of("RULE-SET,managed-apps-block,REJECT") < index_of("RULE-SET,managed-apps,US-WG"));
    assert!(index_of("RULE-SET,managed-apps,US-WG") < index_of("DOMAIN-SUFFIX,example.com,DIRECT"));

    // 二次修补幂等，且不覆盖 `.routeguard.bak`。
    patcher
        .apply_and_reload(&rule_sets, "US-WG", false, None, &[], &[], &client)
        .expect("apply");
    assert_eq!(dir.read("config.yaml"), patched1);
    assert_eq!(read_backup(&config_path), original_config);

    // 两次重载都使用 force=true，并各刷新一次双规则集。
    let requests = transport.requests();
    let config_reloads: Vec<&ClashRequest> = requests
        .iter()
        .filter(|r| r.method == "PUT" && r.path == "/configs")
        .collect();
    assert_eq!(config_reloads.len(), 2);
    assert!(config_reloads.iter().all(|r| r.query == "force=true"));

    let updated: Vec<&str> = requests
        .iter()
        .filter(|r| r.method == "PUT" && r.path.starts_with("/providers/rules/"))
        .map(|r| r.path.strip_prefix("/providers/rules/").expect("prefix"))
        .collect();
    assert_eq!(
        updated,
        ["managed-apps-block", "managed-apps", "managed-apps-block", "managed-apps"]
    );
}

#[test]
fn fl_clash_sync_and_verify_detects_stale_or_missing_providers() {
    let dir = TempDir::new("flclash-verify");
    let patcher = FlClashConfigPatcher::new(dir.path());
    let rule_sets = sets(&[app("Chrome", CHROME)]);
    let expected_managed = rule_sets.managed_rules.len() as i64;
    let expected_block = rule_sets.block_rules.len() as i64;
    assert!(expected_managed > 0);
    assert_eq!(expected_block, 0);

    let run = |providers: serde_json::Value| -> bool {
        let mut transport = RecordingTransport::new();
        transport.push_ok(Some("PUT"), Some("/providers/rules/managed-apps-block"), empty_response(204));
        transport.push_ok(Some("PUT"), Some("/providers/rules/managed-apps"), empty_response(204));
        transport.push_ok(Some("GET"), Some("/providers/rules"), json_response(200, &providers));
        let client = client_with(&transport);
        patcher
            .sync_and_verify_rule_providers(&rule_sets, expected_managed, expected_block, &[], &[], &client)
            .expect("sync")
    };

    // 条数一致时通过。
    assert!(run(serde_json::json!({ "providers": {
        "managed-apps-block": { "ruleCount": expected_block },
        "managed-apps": { "ruleCount": expected_managed }
    } })));
    // 条数不足（陈旧的 0 条 provider）时不通过。
    assert!(!run(serde_json::json!({ "providers": {
        "managed-apps-block": { "ruleCount": 0 },
        "managed-apps": { "ruleCount": 0 }
    } })));
    // 缺少 provider 时不通过。
    assert!(!run(serde_json::json!({ "providers": {
        "managed-apps": { "ruleCount": expected_managed }
    } })));
}

#[test]
fn backup_is_never_overwritten() {
    let dir = TempDir::new("backup");
    let file = dir.write("config.yaml", "original\n");

    create_initial_backup_if_needed(&file).expect("first backup");
    assert_eq!(read_backup(&file), "original\n");

    std::fs::write(&file, "patched\n").expect("rewrite");
    create_initial_backup_if_needed(&file).expect("second backup");
    assert_eq!(read_backup(&file), "original\n", "backup must keep the initial content");

    // 源文件不存在时什么也不做。
    let missing = dir.path().join("missing.yaml");
    create_initial_backup_if_needed(&missing).expect("no-op");
    assert!(!missing.with_file_name("missing.yaml.routeguard.bak").exists());
}

#[test]
fn write_atomic_only_if_changed_reports_and_skips_identical_writes() {
    let dir = TempDir::new("atomic");
    let path = dir.path().join("rules.yaml");

    assert!(rf_core::clash::flclash_patcher::write_atomic("payload: []\n", &path, true).expect("write"));
    assert!(
        !rf_core::clash::flclash_patcher::write_atomic("payload: []\n", &path, true).expect("skip"),
        "unchanged content must not be rewritten"
    );
    assert!(rf_core::clash::flclash_patcher::write_atomic("payload:\n  - a\n", &path, true).expect("rewrite"));
    assert_eq!(dir.read("rules.yaml"), "payload:\n  - a\n");
}

#[test]
fn fl_clash_patch_rejects_empty_outbound() {
    let patcher = FlClashConfigPatcher::new(".");
    assert_eq!(
        patcher.patch_config_yaml("mode: rule\n", "  ", false, None, None),
        Err(ConfigPatchError::MissingOutboundName)
    );
}

#[test]
fn default_nameservers_match_swift() {
    assert_eq!(DEFAULT_PROXY_SERVER_NAMESERVERS, ["223.5.5.5", "1.1.1.1"]);
}
