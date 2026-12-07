//! 移植自 `Tests/RouteGuardTests/ClashValidationTests.swift` 中关于配置发现的部分：
//! 解析 FlClash 与 Clash Verge Rev 的配置文件，确定控制接口地址、Secret 与候选端点，
//! 以及从磁盘配置回退读取 DNS 设置。路径按 Windows 的目录结构构造，放在临时目录中。

use std::path::PathBuf;

use rf_core::clash::config_discovery::{
    ClashConfigDiscovery, ControllerEndpoint, default_clash_verge_directory,
    default_fl_clash_directory, normalize_controller_address, parse_dns_config,
    parse_top_level_yaml_value,
};
use rf_core::models::AccessMode;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let path = std::env::temp_dir().join(format!("routeguard-disc-{tag}-{}-{nonce}", std::process::id()));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn write(&self, relative: &str, content: &str) {
        let path = self.0.join(relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create parent");
        }
        std::fs::write(path, content).expect("write file");
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const UNUSED: &str = "unused";

fn discovery(fl: &TempDir, verge: &TempDir) -> ClashConfigDiscovery {
    ClashConfigDiscovery::new(fl.0.clone(), verge.0.clone(), None)
}

fn api_url(endpoint: &ControllerEndpoint) -> &str {
    &endpoint.result.api_url
}

fn pipe(endpoint: &ControllerEndpoint) -> Option<&str> {
    endpoint.pipe.as_deref()
}

// ---------------------------------------------------------------------------
// FlClash
// ---------------------------------------------------------------------------

#[test]
fn fl_clash_reads_controller_secret_and_active_profile() {
    let fl = TempDir::new("fl");
    fl.write(
        "config.yaml",
        "# FlClash generated\nexternal-controller: ':9090' # local port\nsecret: \"s3cret\"\nmode: rule\n",
    );
    fl.write("profiles/a.yaml", "proxies: []\n");
    fl.write("profiles/b.yaml", "proxies: []\n");
    let d = discovery(&fl, &TempDir::new(UNUSED));

    let found = d.discover_fl_clash().expect("fl_clash");
    assert_eq!(api_url(&found), "http://127.0.0.1:9090");
    assert_eq!(found.result.secret, "s3cret");
    assert!(!found.result.is_service_mode);
    assert!(pipe(&found).is_none());
    assert!(found.result.config_path.ends_with("config.yaml"));
    // 活动 profile 取 `profiles` 目录下的 YAML 文件。
    let profile = found.result.active_profile_path.expect("active profile");
    assert!(profile.ends_with(".yaml"), "{profile}");
    // 没有 Unix Socket 控制通道，所以只产生一个回环 HTTP 候选。
    let candidates = d.discover_candidates(AccessMode::FlClashController);
    assert_eq!(candidates.len(), 1);
    assert_eq!(api_url(&candidates[0]), "http://127.0.0.1:9090");
}

#[test]
fn fl_clash_defaults_when_controller_is_unset() {
    let fl = TempDir::new("fl");
    // FlClash 默认关闭外部控制：`external-controller` 为空字符串。
    fl.write("config.yaml", "external-controller: ''\nsecret: \"\"\nmode: rule\n");
    let d = discovery(&fl, &TempDir::new(UNUSED));

    let found = d.discover_fl_clash().expect("fl_clash");
    assert_eq!(api_url(&found), "http://127.0.0.1:9090");
    assert_eq!(found.result.secret, "");
}

#[test]
fn fl_clash_missing_config_is_not_installed() {
    let fl = TempDir::new("fl");
    let d = discovery(&fl, &TempDir::new(UNUSED));
    assert!(d.discover_fl_clash().is_none());
    assert!(d.discover_all().is_empty());
}

#[test]
fn fl_clash_rejects_non_loopback_controller() {
    let fl = TempDir::new("fl");
    fl.write("config.yaml", "external-controller: 192.168.1.10:9090\nsecret: s3cret\n");
    let d = discovery(&fl, &TempDir::new(UNUSED));
    // 非回环地址不能作为控制接口使用，按未发现处理。
    assert!(d.discover_fl_clash().is_none());
}

// ---------------------------------------------------------------------------
// Clash Verge Rev
// ---------------------------------------------------------------------------

const VERGE_RUNTIME: &str =
    "mode: rule\nexternal-controller: 127.0.0.1:9097\nsecret: runtime-secret\n";
const SIDECAR_PIPE: &str = r"\\.\pipe\verge-mihomo-sidecar-release-abc";

#[test]
fn verge_prefers_tcp_when_no_pipe_is_configured() {
    let verge = TempDir::new("verge");
    verge.write("clash-verge.yaml", VERGE_RUNTIME);
    let d = discovery(&TempDir::new(UNUSED), &verge);

    let found = d.discover_clash_verge().expect("verge");
    assert_eq!(api_url(&found), "http://127.0.0.1:9097");
    assert!(pipe(&found).is_none());
    assert_eq!(found.result.secret, "runtime-secret");
    assert!(!found.result.is_service_mode);
}

#[test]
fn verge_reads_named_pipe_from_config() {
    let verge = TempDir::new("verge");
    verge.write(
        "clash-verge.yaml",
        &format!(
            "mode: rule\nexternal-controller: ''\nexternal-controller-pipe: {SIDECAR_PIPE}\nsecret: runtime-secret\n"
        ),
    );
    let d = discovery(&TempDir::new(UNUSED), &verge);

    let found = d.discover_clash_verge().expect("verge");
    // 命名管道端点：`api_url` 仍是合法的回环地址，管道名单独保存。
    assert_eq!(api_url(&found), ControllerEndpoint::PIPE_ENDPOINT_URL);
    assert_eq!(pipe(&found), Some(SIDECAR_PIPE));
    assert!(!found.result.is_service_mode);
    assert_eq!(found.result.secret, "runtime-secret");
}

#[test]
fn verge_service_pipe_takes_priority() {
    let verge = TempDir::new("verge");
    verge.write("clash-verge.yaml", VERGE_RUNTIME);
    let d = ClashConfigDiscovery::new(
        TempDir::new(UNUSED).0.clone(),
        verge.0.clone(),
        Some(String::from(r"\\.\pipe\verge-mihomo-production-def")),
    );

    let candidates = d.discover_candidates(AccessMode::VergeController);
    // Service 模式的命名管道排在最前，其后是回环 HTTP。
    assert_eq!(candidates.len(), 2);
    assert!(candidates[0].result.is_service_mode);
    assert_eq!(pipe(&candidates[0]), Some(r"\\.\pipe\verge-mihomo-production-def"));
    assert!(!candidates[1].result.is_service_mode);
    assert_eq!(api_url(&candidates[1]), "http://127.0.0.1:9097");
    assert!(pipe(&candidates[1]).is_none());
}

#[test]
fn verge_disabled_tcp_controller_keeps_only_the_configured_pipe() {
    let verge = TempDir::new("verge");
    verge.write(
        "clash-verge.yaml",
        &format!(
            "mode: rule\nexternal-controller: ''\nexternal-controller-pipe: {SIDECAR_PIPE}\nsecret: runtime-secret\n"
        ),
    );
    verge.write("verge.yaml", "enable_external_controller: false\n");
    // 旧的 config.yaml 里残留着 TCP 控制口地址。
    verge.write("config.yaml", "external-controller: 127.0.0.1:9097\nsecret: runtime-secret\n");

    let d = discovery(&TempDir::new(UNUSED), &verge);
    let candidates = d.discover_candidates(AccessMode::VergeController);
    // 控制口关闭时不使用旧 config.yaml 里残留的 127.0.0.1:9097。
    assert_eq!(candidates.len(), 1);
    assert_eq!(pipe(&candidates[0]), Some(SIDECAR_PIPE));
}

#[test]
fn verge_falls_back_to_legacy_config_yaml() {
    let verge = TempDir::new("verge");
    // 旧版本安装只有 config.yaml。
    verge.write("config.yaml", "external-controller: 127.0.0.1:9097\nsecret: legacy-secret\n");
    let d = discovery(&TempDir::new(UNUSED), &verge);

    let found = d.discover_clash_verge().expect("verge");
    assert_eq!(api_url(&found), "http://127.0.0.1:9097");
    assert_eq!(found.result.secret, "legacy-secret");
}

#[test]
fn verge_missing_everything_is_not_installed() {
    let verge = TempDir::new("verge");
    let d = discovery(&TempDir::new(UNUSED), &verge);
    assert!(d.discover_clash_verge().is_none());
    assert!(d.discover_all().is_empty());
}

#[test]
fn discover_all_reports_every_detected_client() {
    let fl = TempDir::new("fl");
    fl.write("config.yaml", "external-controller: 127.0.0.1:9090\nsecret: fl\n");
    let verge = TempDir::new("verge");
    verge.write("clash-verge.yaml", VERGE_RUNTIME);

    let d = discovery(&fl, &verge);
    let all = d.discover_all();
    assert_eq!(all.len(), 2);
    assert!(all
        .iter()
        .all(|endpoint| endpoint.result.detected_clients.len() == 2));
    // 指定偏好时返回对应的客户端。
    let preferred = d
        .discover(Some(AccessMode::VergeController), &[])
        .expect("preferred");
    assert_eq!(preferred.result.access_mode, AccessMode::VergeController);
    // 正在运行的客户端优先。
    let running = d
        .discover(None, &[AccessMode::FlClashController])
        .expect("running");
    assert_eq!(running.result.access_mode, AccessMode::FlClashController);
}

#[test]
fn read_secret_and_dns_config_from_disk() {
    let fl = TempDir::new("fl");
    fl.write(
        "config.yaml",
        "mode: rule\nipv6: false\nsecret: fl-secret\ndns:\n  enable: true\n  ipv6: false\n  respect-rules: true # enabled\n  nameserver:\n    - https://doh.pub/dns-query\ntun:\n  enable: true\n",
    );
    let verge = TempDir::new("verge");
    verge.write("clash-verge.yaml", VERGE_RUNTIME);
    verge.write("dns_config.yaml", "enable: true\nipv6: false\nrespect-rules: true\n");
    let d = discovery(&fl, &verge);

    assert_eq!(d.read_secret(AccessMode::FlClashController), "fl-secret");
    assert_eq!(d.read_secret(AccessMode::VergeController), "runtime-secret");
    assert_eq!(d.read_secret(AccessMode::StandaloneCore), "");

    let fl_dns = d.read_dns_config(AccessMode::FlClashController).expect("fl dns");
    assert_eq!(fl_dns.enable, Some(true));
    assert_eq!(fl_dns.ipv6, Some(false));
    assert_eq!(fl_dns.respect_rules, Some(true));

    let verge_dns = d.read_dns_config(AccessMode::VergeController).expect("verge dns");
    assert_eq!(verge_dns.enable, Some(true));
    assert_eq!(verge_dns.ipv6, Some(false));
    assert_eq!(verge_dns.respect_rules, Some(true));

    assert!(d.read_dns_config(AccessMode::StandaloneCore).is_none());
}

// ---------------------------------------------------------------------------
// Parsing helpers
// ---------------------------------------------------------------------------

#[test]
fn parses_top_level_yaml_values() {
    let yaml = "# comment\nsecret: 'it''s'\nexternal-controller: 127.0.0.1:9090 # trailing\nmode: rule\ndns:\n  respect-rules: true\n";
    assert_eq!(parse_top_level_yaml_value("secret", yaml).as_deref(), Some("it's"));
    assert_eq!(
        parse_top_level_yaml_value("external-controller", yaml).as_deref(),
        Some("127.0.0.1:9090")
    );
    assert_eq!(parse_top_level_yaml_value("mode", yaml).as_deref(), Some("rule"));
    // 缩进中的同名键不算顶层键。
    assert_eq!(parse_top_level_yaml_value("respect-rules", yaml), None);
    assert_eq!(parse_top_level_yaml_value("missing", yaml), None);
}

#[test]
fn normalizes_controller_addresses() {
    assert_eq!(normalize_controller_address(":9090"), "http://127.0.0.1:9090");
    assert_eq!(normalize_controller_address(" 127.0.0.1:9097 "), "http://127.0.0.1:9097");
    assert_eq!(normalize_controller_address("http://127.0.0.1:9090"), "http://127.0.0.1:9090");
    assert_eq!(normalize_controller_address(""), "");
}

#[test]
fn parses_dns_config_from_yaml() {
    let nested = "dns:\n  enable: true\n  ipv6: false\n  respect-rules: yes\n";
    let dns = parse_dns_config(nested, false).expect("dns");
    assert_eq!(dns.respect_rules, Some(true));

    let flat = "enable: true\nipv6: true\nrespect-rules: false\n";
    let dns = parse_dns_config(flat, true).expect("dns");
    assert_eq!(dns.enable, Some(true));
    assert_eq!(dns.ipv6, Some(true));
    assert_eq!(dns.respect_rules, Some(false));

    // 三个字段都读不到时返回 `None`。
    assert!(parse_dns_config("mode: rule\n", false).is_none());
}

#[test]
fn default_directories_are_under_appdata() {
    // 两个客户端的数据目录都在 `%APPDATA%` 下。
    let fl = default_fl_clash_directory();
    let verge = default_clash_verge_directory();
    // FlClash 用 path_provider 的 `%APPDATA%\<CompanyName>\<ProductName>`，即 `com.follow\clash`。
    assert_eq!(fl.file_name(), Some(std::ffi::OsStr::new("clash")));
    assert!(
        fl.parent().is_some_and(|parent| parent.ends_with("com.follow")),
        "{}",
        fl.display()
    );
    assert!(verge
        .ends_with("io.github.clash-verge-rev.clash-verge-rev"));
}
