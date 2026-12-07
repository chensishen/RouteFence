//! TUN 网卡判定的纯逻辑测试。对应 Swift `BypassInspectorScanTests` 中的
//! `activeTUNLocalIPsExcludesGuardianSelf`，并覆盖 Windows 版新增的按网卡类型判定。

#[allow(unused_imports)]
use rf_core::verification::tun_inspector::{
    AdapterType, NetworkAdapter, SystemTunProbe, TUNInterfaceInfo, TUNInterfaceInspector, TunProbeError,
};

/// 以太网（`IF_TYPE_ETHERNET_CSMACD` = 6）。
fn ethernet(name: &str, addresses: &[&str]) -> NetworkAdapter {
    NetworkAdapter {
        name: String::from(name),
        if_type: 6,
        up: true,
        running: true,
        addresses: addresses.iter().map(|a| String::from(*a)).collect(),
    }
}

/// wintun 隧道网卡（`IF_TYPE_PPP` = 23）。
fn tunnel(name: &str, addresses: &[&str]) -> NetworkAdapter {
    NetworkAdapter {
        if_type: 23,
        ..ethernet(name, addresses)
    }
}

fn strings<'a>(values: impl IntoIterator<Item = &'a String>) -> Vec<String> {
    values.into_iter().cloned().collect()
}

#[test]
fn adapter_type_from_if_type() {
    assert_eq!(AdapterType::from_if_type(23), AdapterType::PointToPoint);
    assert_eq!(AdapterType::from_if_type(131), AdapterType::Tunnel);
    assert_eq!(AdapterType::from_if_type(6), AdapterType::Other);
    assert_eq!(AdapterType::from_if_type(71), AdapterType::Other);
}

#[test]
fn only_connected_tunnel_adapters_are_tun() {
    let active = tunnel("Mihomo", &["198.18.0.1"]);
    assert!(TUNInterfaceInspector::is_adapter_tun(&active));

    let disconnected = NetworkAdapter {
        running: false,
        ..tunnel("Mihomo", &["198.18.0.1"])
    };
    assert!(!TUNInterfaceInspector::is_adapter_tun(&disconnected));

    let disabled = NetworkAdapter {
        up: false,
        ..tunnel("Mihomo", &["198.18.0.1"])
    };
    assert!(!TUNInterfaceInspector::is_adapter_tun(&disabled));

    let lan = ethernet("Ethernet", &["192.168.1.10"]);
    assert!(!TUNInterfaceInspector::is_adapter_tun(&lan));

    let wifi = NetworkAdapter {
        if_type: 71,
        ..ethernet("Wi-Fi", &["192.168.1.11"])
    };
    assert!(!TUNInterfaceInspector::is_adapter_tun(&wifi));
}

#[test]
fn active_tun_interfaces_lists_connected_tunnels_sorted() {
    let adapters = [
        ethernet("Ethernet", &["192.168.1.10"]),
        tunnel("Meta", &["198.18.0.1", "fdfe::1"]),
        tunnel("Clash", &["10.99.0.2"]),
        NetworkAdapter {
            running: false,
            ..tunnel("StaleTunnel", &["172.16.0.1"])
        },
    ];
    let active = TUNInterfaceInspector::active_tun_interfaces(&adapters);
    assert_eq!(
        active,
        vec![
            TUNInterfaceInfo::new("Clash", vec![String::from("10.99.0.2")]),
            TUNInterfaceInfo::new("Meta", vec![String::from("198.18.0.1"), String::from("fdfe::1")]),
        ]
    );
    assert!(TUNInterfaceInspector::is_tun_interface_active(&adapters));
}

#[test]
fn guardian_self_tun_is_excluded_and_link_local_dropped() {
    let adapters = [
        // 守护自用网卡：绑定了 198.20.0.1，整张网卡排除
        tunnel("Guardian", &["198.20.0.1", "198.20.0.9"]),
        tunnel("GuardianV6", &["fdfe:dcba:9877::1"]),
        // VPN 网卡上的链路本地地址被忽略，区域标识被去掉
        tunnel("Mihomo", &["fe80::1234%12", "fdfe::2%eth0", "2001:db8::1"]),
    ];
    let active = TUNInterfaceInspector::active_tun_interfaces(&adapters);
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].name, "Mihomo");
    assert_eq!(active[0].addresses, ["2001:db8::1", "fdfe::2"]);
}

#[test]
fn active_tun_local_ips_excludes_guardian_self() {
    // 对应 Swift 测试 `activeTUNLocalIPsExcludesGuardianSelf`
    let configured = [
        String::from("198.20.0.1/30"),
        String::from("fdfe:dcba:9877::1/126"),
        String::from("198.18.0.1/30"),
        String::from("10.77.0.2/24"),
    ];
    let ips = TUNInterfaceInspector::active_tun_local_ips(&[], &configured);
    assert!(!ips.contains("198.20.0.1"));
    assert!(!ips.contains("fdfe:dcba:9877::1"));
    assert!(ips.contains("198.18.0.1"));
    assert!(ips.contains("10.77.0.2"));
    assert_eq!(strings(&ips), ["10.77.0.2", "198.18.0.1"]);
}

#[test]
fn active_tun_local_ips_merges_system_and_configured() {
    let adapters = [tunnel("Mihomo", &["198.18.0.1", "  "])];
    let ips = TUNInterfaceInspector::active_tun_local_ips(&adapters, &[String::from(" 10.0.0.1/8 "), String::from("")]);
    assert_eq!(strings(&ips), ["10.0.0.1", "198.18.0.1"]);
}

#[test]
fn empty_snapshot_has_no_tun() {
    assert!(TUNInterfaceInspector::active_tun_interfaces(&[]).is_empty());
    assert!(!TUNInterfaceInspector::is_tun_interface_active(&[]));
    assert!(TUNInterfaceInspector::active_tun_local_ips(&[], &[]).is_empty());
}

#[cfg(not(windows))]
#[test]
fn system_probe_is_unsupported_off_windows() {
    assert!(matches!(SystemTunProbe::new(), Err(TunProbeError::Unsupported)));
    assert_eq!(TunProbeError::System(232).to_string(), "网卡枚举失败（系统错误 232）");
}
