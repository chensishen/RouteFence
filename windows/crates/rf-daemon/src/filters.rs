//! WFP 过滤器规划的纯函数部分：把"要阻断的应用 + 选项"变成一张与 Windows API 无关的
//! 过滤器蓝图（[`FilterSpec`]）。真正调用 `FwpmFilterAdd0` 的代码在 `wfp_win.rs`，保持很薄。
//!
//! # 设计依据（均已对照微软文档核对，未在 Windows 上运行验证）
//!
//! ## 层
//!
//! 用 ALE（Application Layer Enforcement）授权层，因为只有这些层提供
//! `FWPM_CONDITION_ALE_APP_ID`。"Filtering conditions available at each filtering layer"
//! （https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer ）
//! 列出 `FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6` 与 `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4/V6`
//! 均支持 `FWPM_CONDITION_ALE_APP_ID`、`FWPM_CONDITION_IP_REMOTE_ADDRESS` 与
//! `FWPM_CONDITION_FLAGS`。
//!
//! - 出站：`FWPM_LAYER_ALE_AUTH_CONNECT_V4` / `_V6`
//! - 入站：`FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4` / `_V6`（阻断围栏内应用的监听端口被外部连入）
//!
//! 同时覆盖 IPv4 与 IPv6 两套层，避免应用经 IPv6 绕过。
//!
//! ## 过滤器评估顺序与子层权重
//!
//! "Filter Arbitration"（https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration ）：
//!
//! > Each filter layer is divided into sub-layers ordered by priority (also called weight).
//! > Network traffic traverses sub-layers from the highest priority to the lowest priority.
//! > Within each sub-layer, filters are ordered by weight.
//! > Within a sub-layer: Evaluate matching filters in order until a "Permit" or a "Block" is
//! > returned. Skip the remaining filters and return the action from the last evaluated filter.
//! > Within a layer: Perform filter arbitration at every sub-layer in order from highest priority
//! > to lowest priority. **Evaluate all sub-layers even if a higher priority sub-layer has decided
//! > to block the traffic.**
//! > "Block" overrides "Permit". "Block" is final (cannot be overridden).
//!
//! 由此得到两条结论，直接决定本模块的结构：
//!
//! 1. **子层权重只决定评估先后，不决定谁能赢。** 所有子层都会被评估，且跨子层时
//!    Block 永远压过 Permit。因此把 RouteFence 的子层权重设得比 VPN 客户端低，作用是
//!    让 mihomo / VPN 客户端自己的过滤器**先**被评估（它们的 Permit/重定向先生效，未被
//!    接管的剩余流量随后由我们的 Block 处理）；但即使某个更高优先级的子层返回 Permit，
//!    我们的 Block 仍然生效。这正是"失效即断网"需要的性质：没有别的提供程序能通过
//!    高权重放行过滤器把围栏内的应用放出去。
//! 2. **"放行局域网"必须放在我们自己的子层里、且权重高于阻断过滤器。** 同一子层内
//!    权重最高的匹配过滤器一返回动作，该子层的评估即结束（"The only way for a filter to
//!    be bypassed is if a higher weight filter has permitted or blocked the traffic within the
//!    same sub-layer"）。所以 Permit-LAN 过滤器必须满足：应用在围栏内 **且** 目标在局域网
//!    网段内。它与我们自己的 Block 过滤器互斥匹配，不会影响其他提供程序。
//!
//! 子层权重取 [`SUBLAYER_WEIGHT`]。内置的 universal 子层权重为 0xFFFF（最高）；我们取一个
//! 较低的值，使自己的过滤器在 VPN/防火墙提供程序之后评估（见上文第 1 点，这只影响顺序）。
//!
//! ## 阻断动作的硬度
//!
//! 过滤器 Block 动作默认是 hard block（不带 `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT`），
//! "cannot be permitted at another sub-layer"。本模块不设置该标志。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::app_id::PlannedApp;

/// RouteFence 子层权重。内置子层的取值从 0（最低）到 0xFFFF（universal，最高）。
pub const SUBLAYER_WEIGHT: u16 = 0x0010;

/// 同一子层内过滤器权重（越高越先评估）。数值本身只在我们的子层内有意义。
/// 依次为：环回放行 > 局域网放行 > 阻断。
pub const FILTER_WEIGHT_PERMIT_LOOPBACK: u64 = 30;
pub const FILTER_WEIGHT_PERMIT_LAN: u64 = 20;
pub const FILTER_WEIGHT_BLOCK_APP: u64 = 10;

/// 与 macOS 版 `GuardianConfigGenerator.lanBypassIPv4CIDRs` / `lanBypassIPv6CIDRs` 相同的网段。
pub const LAN_BYPASS_IPV4_CIDRS: [Ipv4Addr; 4] = [
    Ipv4Addr::new(10, 0, 0, 0),
    Ipv4Addr::new(172, 16, 0, 0),
    Ipv4Addr::new(192, 168, 0, 0),
    Ipv4Addr::new(169, 254, 0, 0),
];
pub const LAN_BYPASS_IPV4_PREFIX: [u8; 4] = [8, 12, 16, 16];
pub const LAN_BYPASS_IPV6_CIDRS: [(Ipv6Addr, u8); 2] = [
    (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
    (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
];

/// 一个地址网段。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    pub address: IpAddr,
    pub prefix: u8,
}

impl Cidr {
    pub const fn v4(a: u8, b: u8, c: u8, d: u8, prefix: u8) -> Self {
        Self { address: IpAddr::V4(Ipv4Addr::new(a, b, c, d)), prefix }
    }

    pub const fn v6(segments: [u16; 8], prefix: u8) -> Self {
        Self { address: IpAddr::V6(Ipv6Addr::new(
            segments[0], segments[1], segments[2], segments[3], segments[4], segments[5], segments[6], segments[7],
        )), prefix }
    }

    /// 网络掩码字节数组（IPv4 为 4 字节，IPv6 为 16 字节）。
    pub fn mask_bytes(self) -> Vec<u8> {
        let bytes = match self.address {
            IpAddr::V4(addr) => addr.octets().to_vec(),
            IpAddr::V6(addr) => addr.octets().to_vec(),
        };
        let total_bits = bytes.len() * 8;
        let mut mask = vec![0u8; bytes.len()];
        for (i, octet) in mask.iter_mut().enumerate() {
            let bits_in_octet = self.prefix.saturating_sub(i as u8 * 8).min(8);
            *octet = match bits_in_octet {
                0 => 0,
                8 => 0xff,
                n => 0xffu8 << (8 - n),
            };
        }
        debug_assert_eq!(mask.len(), total_bits / 8);
        mask
    }

    /// 网络地址（已应用掩码）。
    pub fn network_bytes(self) -> Vec<u8> {
        let bytes = match self.address {
            IpAddr::V4(addr) => addr.octets().to_vec(),
            IpAddr::V6(addr) => addr.octets().to_vec(),
        };
        bytes.iter().zip(self.mask_bytes()).map(|(b, m)| b & m).collect()
    }

    pub fn is_ipv6(self) -> bool {
        matches!(self.address, IpAddr::V6(_))
    }
}

/// 过滤器将要安装到的层。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FilterLayer {
    AuthConnectV4,
    AuthConnectV6,
    AuthRecvAcceptV4,
    AuthRecvAcceptV6,
}

impl FilterLayer {
    pub const ALL: [FilterLayer; 4] = [
        FilterLayer::AuthConnectV4,
        FilterLayer::AuthConnectV6,
        FilterLayer::AuthRecvAcceptV4,
        FilterLayer::AuthRecvAcceptV6,
    ];

    pub fn is_ipv6(self) -> bool {
        matches!(self, FilterLayer::AuthConnectV6 | FilterLayer::AuthRecvAcceptV6)
    }

    pub fn is_inbound(self) -> bool {
        matches!(self, FilterLayer::AuthRecvAcceptV4 | FilterLayer::AuthRecvAcceptV6)
    }
}

/// 过滤器动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterAction {
    Block,
    Permit,
}

/// 过滤器的匹配条件（全部满足才匹配，即 AND）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterCondition {
    /// `FWPM_CONDITION_ALE_APP_ID` == 应用 ID（小写 NT 设备路径的 UTF-16LE 字节）。
    AppId(Vec<u16>),
    /// `FWPM_CONDITION_IP_REMOTE_ADDRESS` 落在网段内（`FWP_V4_ADDR_MASK` / `FWP_V6_ADDR_AND_MASK`）。
    RemoteAddressIn(Cidr),
    /// `FWPM_CONDITION_FLAGS` 的 `FWP_CONDITION_FLAG_IS_LOOPBACK` 位置位。
    IsLoopback,
}

/// 与 Windows API 无关的过滤器蓝图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterSpec {
    /// 稳定的标识，用于日志与测试；同时用作 `filterKey` 的派生来源。
    pub id: String,
    pub layer: FilterLayer,
    pub weight: u64,
    pub conditions: Vec<FilterCondition>,
    pub action: FilterAction,
}

/// 生成阻断一组应用所需的全部过滤器。
///
/// 结构（每个层各一份，共 4 个层）：
///
/// | 权重 | 条件 | 动作 | 说明 |
/// |---|---|---|---|
/// | 30 | 应用在围栏内 ∧ 环回 | Permit | 本机回环始终放行，与 macOS 版一致（环回流量不进入 TUN） |
/// | 20 | 应用在围栏内 ∧ 远端在局域网网段 | Permit | 仅当 `allow_lan` |
/// | 10 | 应用在围栏内 | Block | 阻断该应用的全部出站/入站 |
///
/// 所有过滤器都带 `AppId` 条件，因此只匹配围栏内的应用；其他应用（包括 Clash / VPN
/// 客户端与 RouteFence 自身）不会被这些过滤器匹配，也就不会被误伤。
pub fn plan_filters(apps: &[PlannedApp], allow_lan: bool) -> Vec<FilterSpec> {
    let mut filters = Vec::new();
    for layer in FilterLayer::ALL {
        for app in apps {
            let ipv6 = layer.is_ipv6();
            let tag = format!(
                "{}-{}",
                if layer.is_inbound() { "in" } else { "out" },
                if ipv6 { "v6" } else { "v4" }
            );

            // 1. 环回放行
            filters.push(FilterSpec {
                id: format!("routefence-loopback-{tag}-{}", app.win32_path),
                layer,
                weight: FILTER_WEIGHT_PERMIT_LOOPBACK,
                conditions: vec![FilterCondition::AppId(app.app_id.clone()), FilterCondition::IsLoopback],
                action: FilterAction::Permit,
            });

            // 2. 局域网放行（可选）
            if allow_lan {
                let cidrs: Vec<Cidr> = if ipv6 {
                    LAN_BYPASS_IPV6_CIDRS
                        .iter()
                        .map(|(addr, prefix)| Cidr { address: IpAddr::V6(*addr), prefix: *prefix })
                        .collect()
                } else {
                    LAN_BYPASS_IPV4_CIDRS
                        .iter()
                        .zip(LAN_BYPASS_IPV4_PREFIX)
                        .map(|(addr, prefix)| Cidr { address: IpAddr::V4(*addr), prefix })
                        .collect()
                };
                for (index, cidr) in cidrs.iter().enumerate() {
                    filters.push(FilterSpec {
                        id: format!("routefence-lan-{tag}-{index}-{}", app.win32_path),
                        layer,
                        weight: FILTER_WEIGHT_PERMIT_LAN,
                        conditions: vec![
                            FilterCondition::AppId(app.app_id.clone()),
                            FilterCondition::RemoteAddressIn(*cidr),
                        ],
                        action: FilterAction::Permit,
                    });
                }
            }

            // 3. 阻断
            filters.push(FilterSpec {
                id: format!("routefence-block-{tag}-{}", app.win32_path),
                layer,
                weight: FILTER_WEIGHT_BLOCK_APP,
                conditions: vec![FilterCondition::AppId(app.app_id.clone())],
                action: FilterAction::Block,
            });
        }
    }
    filters
}

/// `allowLAN` 关闭时的网段列表（空）；开启时为上面列出的网段。供状态与诊断输出使用。
pub fn active_lan_bypass_cidrs(allow_lan: bool, ipv6: bool) -> Vec<Cidr> {
    if !allow_lan {
        return Vec::new();
    }
    if ipv6 {
        LAN_BYPASS_IPV6_CIDRS
            .iter()
            .map(|(addr, prefix)| Cidr { address: IpAddr::V6(*addr), prefix: *prefix })
            .collect()
    } else {
        LAN_BYPASS_IPV4_CIDRS
            .iter()
            .zip(LAN_BYPASS_IPV4_PREFIX)
            .map(|(addr, prefix)| Cidr { address: IpAddr::V4(*addr), prefix })
            .collect()
    }
}

/// 模拟单个过滤器对一次连接的匹配结果（纯函数，用于测试与诊断）。
pub fn filter_matches(spec: &FilterSpec, app_id: &[u16], remote: IpAddr, is_loopback: bool) -> bool {
    spec.conditions.iter().all(|condition| match condition {
        FilterCondition::AppId(id) => id == app_id,
        FilterCondition::IsLoopback => is_loopback,
        FilterCondition::RemoteAddressIn(cidr) => cidr_contains(*cidr, remote),
    })
}

/// 判断地址是否落在网段内。
pub fn cidr_contains(cidr: Cidr, address: IpAddr) -> bool {
    match (cidr.address, address) {
        (IpAddr::V4(net), IpAddr::V4(addr)) => {
            let m = cidr.mask_bytes();
            let mask = u32::from_be_bytes([m[0], m[1], m[2], m[3]]);
            (u32::from(net) & mask) == (u32::from(addr) & mask)
        }
        (IpAddr::V6(net), IpAddr::V6(addr)) => {
            let mask = cidr.mask_bytes();
            net.octets()
                .iter()
                .zip(addr.octets())
                .zip(mask)
                .all(|((n, a), m)| (n & m) == (a & m))
        }
        // IPv4 与 IPv6 分属不同的层，不会互相匹配。
        _ => false,
    }
}

/// 按"同一子层内权重从高到低，首个匹配的动作生效"的规则，对一组过滤器做仲裁。
/// 返回 `None` 表示没有过滤器匹配（流量未被本子层处理）。
pub fn arbitrate(filters: &[FilterSpec], app_id: &[u16], remote: IpAddr, is_loopback: bool) -> Option<FilterAction> {
    filters
        .iter()
        .filter(|spec| filter_matches(spec, app_id, remote, is_loopback))
        .max_by_key(|spec| spec.weight)
        .map(|spec| spec.action)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(name: &str) -> PlannedApp {
        PlannedApp { win32_path: format!(r"C:\{name}.exe"), app_id: name.to_lowercase().encode_utf16().collect() }
    }

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn v6(a: u16, b: u16) -> IpAddr {
        IpAddr::V6(Ipv6Addr::new(a, b, 0, 0, 0, 0, 0, 1))
    }

    #[test]
    fn cidr_masks_are_correct() {
        let ten = Cidr::v4(10, 0, 0, 0, 8);
        assert_eq!(ten.mask_bytes(), vec![255, 0, 0, 0]);
        assert_eq!(ten.network_bytes(), vec![10, 0, 0, 0]);
        let wall = Cidr::v4(172, 16, 0, 0, 12);
        assert_eq!(wall.mask_bytes(), vec![255, 240, 0, 0]);
        let link = Cidr::v6([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10);
        assert_eq!(&link.mask_bytes()[..2], &[0xff, 0xc0]);
        assert_eq!(Cidr::v4(1, 2, 3, 4, 0).mask_bytes(), vec![0, 0, 0, 0]);
    }

    #[test]
    fn cidr_membership_matches_macos_bypass_ranges() {
        assert!(cidr_contains(Cidr::v4(10, 0, 0, 0, 8), v4(10, 255, 1, 2)));
        assert!(cidr_contains(Cidr::v4(172, 16, 0, 0, 12), v4(172, 31, 255, 254)));
        assert!(!cidr_contains(Cidr::v4(172, 16, 0, 0, 12), v4(172, 32, 0, 1)));
        assert!(!cidr_contains(Cidr::v4(172, 16, 0, 0, 12), v4(172, 15, 255, 255)));
        assert!(cidr_contains(Cidr::v4(192, 168, 0, 0, 16), v4(192, 168, 1, 1)));
        assert!(!cidr_contains(Cidr::v4(192, 168, 0, 0, 16), v4(192, 169, 0, 1)));
        assert!(cidr_contains(Cidr::v6([0xfc00, 0, 0, 0, 0, 0, 0, 0], 7), v6(0xfd12, 1)));
        assert!(cidr_contains(Cidr::v6([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10), v6(0xfebf, 0xffff)));
        assert!(!cidr_contains(Cidr::v6([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10), v6(0xfec0, 0)));
        // 跨地址族永不匹配。
        assert!(!cidr_contains(Cidr::v4(10, 0, 0, 0, 8), v6(0xfd00, 0)));
        assert!(!cidr_contains(Cidr::v6([0xfc00, 0, 0, 0, 0, 0, 0, 0], 7), v4(10, 0, 0, 1)));
    }

    #[test]
    fn plan_covers_four_layers_and_both_families() {
        let filters = plan_filters(&[app("Telegram")], false);
        let layers: std::collections::HashSet<FilterLayer> = filters.iter().map(|f| f.layer).collect();
        assert_eq!(layers.len(), 4);
        assert!(layers.contains(&FilterLayer::AuthConnectV4));
        assert!(layers.contains(&FilterLayer::AuthConnectV6));
        assert!(layers.contains(&FilterLayer::AuthRecvAcceptV4));
        assert!(layers.contains(&FilterLayer::AuthRecvAcceptV6));
    }

    #[test]
    fn without_allow_lan_only_loopback_is_permitted() {
        let filters = plan_filters(&[app("Telegram")], false);
        let telegram = app("Telegram").app_id;
        let layer = FilterLayer::AuthConnectV4;
        let at: Vec<FilterSpec> = filters.iter().filter(|f| f.layer == layer).cloned().collect();

        assert_eq!(arbitrate(&at, &telegram, v4(1, 1, 1, 1), false), Some(FilterAction::Block));
        assert_eq!(arbitrate(&at, &telegram, v4(192, 168, 1, 1), false), Some(FilterAction::Block));
        assert_eq!(arbitrate(&at, &telegram, v4(127, 0, 0, 1), true), Some(FilterAction::Permit));
        // 其他应用不受影响。
        let chrome = app("Chrome").app_id;
        assert_eq!(arbitrate(&at, &chrome, v4(1, 1, 1, 1), false), None);
    }

    #[test]
    fn with_allow_lan_private_ranges_are_permitted_before_block() {
        let filters = plan_filters(&[app("Telegram")], true);
        let telegram = app("Telegram").app_id;
        let layer = FilterLayer::AuthConnectV4;
        let at: Vec<FilterSpec> = filters.iter().filter(|f| f.layer == layer).cloned().collect();

        assert_eq!(arbitrate(&at, &telegram, v4(192, 168, 1, 1), false), Some(FilterAction::Permit));
        assert_eq!(arbitrate(&at, &telegram, v4(10, 2, 3, 4), false), Some(FilterAction::Permit));
        assert_eq!(arbitrate(&at, &telegram, v4(8, 8, 8, 8), false), Some(FilterAction::Block));
        assert_eq!(arbitrate(&at, &telegram, v4(172, 32, 0, 1), false), Some(FilterAction::Block));
        assert_eq!(arbitrate(&at, &telegram, v4(127, 0, 0, 1), true), Some(FilterAction::Permit), "环回始终放行");
    }

    #[test]
    fn with_allow_lan_ipv6_private_ranges_are_permitted() {
        let filters = plan_filters(&[app("Telegram")], true);
        let telegram = app("Telegram").app_id;
        let at: Vec<FilterSpec> =
            filters.iter().filter(|f| f.layer == FilterLayer::AuthConnectV6).cloned().collect();
        assert_eq!(arbitrate(&at, &telegram, v6(0xfd12, 1), false), Some(FilterAction::Permit));
        assert_eq!(arbitrate(&at, &telegram, v6(0xfe80, 1), false), Some(FilterAction::Permit));
        assert_eq!(arbitrate(&at, &telegram, v6(0x2606, 0x4700), false), Some(FilterAction::Block));
    }

    #[test]
    fn every_filter_is_scoped_to_a_fenced_app() {
        let filters = plan_filters(&[app("Telegram"), app("Chrome")], true);
        assert!(!filters.is_empty());
        for spec in &filters {
            assert!(
                spec.conditions.iter().any(|c| matches!(c, FilterCondition::AppId(_))),
                "{} 未限定应用",
                spec.id
            );
        }
        // 两个应用、4 个层、每层每应用 1 环回 + 4 局域网(v4) 或 2 (v6) + 1 阻断。
        let per_app_v4 = 1 + LAN_BYPASS_IPV4_CIDRS.len() + 1;
        let per_app_v6 = 1 + LAN_BYPASS_IPV6_CIDRS.len() + 1;
        let expected = 2 * (2 * per_app_v4 + 2 * per_app_v6);
        assert_eq!(filters.len(), expected);
    }

    #[test]
    fn permit_filters_outweigh_block_in_the_same_sublayer() {
        let filters = plan_filters(&[app("X")], true);
        let block = filters.iter().find(|f| f.action == FilterAction::Block).unwrap();
        let lan = filters.iter().find(|f| matches!(f.conditions[1], FilterCondition::RemoteAddressIn(_))).unwrap();
        let loopback = filters.iter().find(|f| f.conditions.contains(&FilterCondition::IsLoopback)).unwrap();
        assert!(loopback.weight > lan.weight && lan.weight > block.weight);
        const { assert!(SUBLAYER_WEIGHT < 0xFFFF) };
    }

    #[test]
    fn inbound_layers_are_covered_too() {
        let filters = plan_filters(&[app("X")], false);
        let telegram = app("X").app_id;
        for layer in [FilterLayer::AuthRecvAcceptV4, FilterLayer::AuthRecvAcceptV6] {
            let at: Vec<FilterSpec> = filters.iter().filter(|f| f.layer == layer).cloned().collect();
            let remote = if layer.is_ipv6() { v6(0x2606, 1) } else { v4(203, 0, 113, 1) };
            assert_eq!(arbitrate(&at, &telegram, remote, false), Some(FilterAction::Block));
        }
    }
}
