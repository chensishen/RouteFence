//! 系统 TUN 网卡探测器（对应 Swift `TUNInterfaceInspector`）。
//!
//! 扫描当前系统处于连接状态的 TUN 适配器及其地址，供看门狗与旁路巡检共用。看门狗据此判断
//! VPN 是否真的在运行：它从不轻信 Clash 配置里的 `tun.enable`，而是以真实网卡为准。
//!
//! 设计取舍：
//! - **判定方式**：Swift 版用 `getifaddrs` 找 `utun*` 接口。Windows 上 mihomo 的 TUN 适配器是
//!   一张名为 `Mihomo` / `Meta` / `clash` 等的虚拟网卡（wintun 驱动），没有统一的命名前缀，
//!   所以判定依据改为**接口类型**：类型为虚拟专用网络或隧道适配器（`IF_TYPE_PPP` /
//!   `IF_TYPE_TUNNEL`）且处于连接状态。类型判断是纯逻辑，可在 macOS 上测试。
//! - 网卡与地址的枚举通过 [`TunProbe`] 抽象。Windows 实现调用 IP Helper API
//!   （`GetAdaptersAddresses`）；macOS 等平台返回"不支持"。
//! - 排除守护自用的 TUN 地址，避免把守护自身的网卡当成 VPN。
//!
//! 公开接口：
//! - [`TUNInterfaceInfo`]
//! - [`TunProbe`]、[`TunProbeError`]
//! - [`SystemTunProbe`]
//! - [`NetworkAdapter`]、[`AdapterType`]
//! - [`TUNInterfaceInspector::is_adapter_tun`]
//! - [`TUNInterfaceInspector::active_tun_interfaces`]
//! - [`TUNInterfaceInspector::active_tun_local_ips`]
//! - [`TUNInterfaceInspector::is_tun_interface_active`]
//! - [`GUARDIAN_SELF_TUN_IPS`]

use std::collections::BTreeMap;
use std::net::IpAddr;

/// 守护自用 TUN 地址（对应 Swift `GuardianRouteTable.guardianSelfTUNIPs`）。
/// 这些地址属于守护进程自己的网卡，不应被当作 VPN 的 TUN。
pub const GUARDIAN_SELF_TUN_IPS: [&str; 2] = ["198.20.0.1", "fdfe:dcba:9877::1"];

/// 一张处于连接状态的 TUN 网卡及其地址（对应 Swift `TUNInterfaceInfo`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TUNInterfaceInfo {
    pub name: String,
    pub addresses: Vec<String>,
}

impl TUNInterfaceInfo {
    pub fn new(name: impl Into<String>, addresses: Vec<String>) -> Self {
        Self {
            name: name.into(),
            addresses,
        }
    }
}

/// 网卡类型（对应 Windows `IF_TYPE` 中与隧道相关的取值）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdapterType {
    /// 点对点协议隧道（`IF_TYPE_PPP` = 23）：wintun / WireGuard 适配器上报的类型。
    PointToPoint,
    /// 隧道适配器（`IF_TYPE_TUNNEL` = 131）。
    Tunnel,
    /// 其他类型（以太网、Wi-Fi、回环等）。
    Other,
}

impl AdapterType {
    /// 由接口类型编号判断网卡类型。
    pub fn from_if_type(if_type: u32) -> Self {
        match if_type {
            23 => Self::PointToPoint,
            131 => Self::Tunnel,
            _ => Self::Other,
        }
    }
}

/// 系统网卡快照中的一张网卡（可注入的系统接口）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkAdapter {
    pub name: String,
    pub if_type: u32,
    /// 网卡处于启用状态。
    pub up: bool,
    /// 网卡已连接（有链路）。
    pub running: bool,
    pub addresses: Vec<String>,
}

/// TUN 探测错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunProbeError {
    /// 当前平台未实现网卡枚举（非 Windows）。
    Unsupported,
    /// 系统调用失败，附带系统错误码。
    System(i32),
}

impl std::fmt::Display for TunProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported => f.write_str("当前平台不支持网卡枚举"),
            Self::System(code) => write!(f, "网卡枚举失败（系统错误 {code}）"),
        }
    }
}

impl std::error::Error for TunProbeError {}

/// 系统网卡来源（可注入的系统接口）。
pub trait TunProbe: Send + Sync {
    fn adapters(&self) -> Result<Vec<NetworkAdapter>, TunProbeError>;
}

/// 系统 TUN 网卡探测器。
pub struct TUNInterfaceInspector;

impl TUNInterfaceInspector {
    /// 判断一张网卡是否为活跃的 TUN 网卡：类型为隧道、处于启用且已连接状态。
    pub fn is_adapter_tun(adapter: &NetworkAdapter) -> bool {
        adapter.up
            && adapter.running
            && matches!(
                AdapterType::from_if_type(adapter.if_type),
                AdapterType::PointToPoint | AdapterType::Tunnel
            )
    }

    /// 清洗网卡地址：去掉 IPv6 区域标识，忽略空地址与链路本地地址（`fe80:`）。
    fn clean_address(raw: &str) -> Option<String> {
        let mut ip = raw.trim();
        if let Some(zone) = ip.find('%') {
            ip = &ip[..zone];
        }
        if ip.is_empty() || ip.to_lowercase().starts_with("fe80:") {
            return None;
        }
        Some(ip.to_string())
    }

    /// 由网卡快照算出活跃的 TUN 网卡，按名称排序，地址去重后排序。
    ///
    /// 绑定了守护自用 TUN 地址的网卡整张排除。
    pub fn active_tun_interfaces(adapters: &[NetworkAdapter]) -> Vec<TUNInterfaceInfo> {
        let mut by_interface: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for adapter in adapters {
            if !Self::is_adapter_tun(adapter) {
                continue;
            }
            for raw in &adapter.addresses {
                if let Some(ip) = Self::clean_address(raw) {
                    by_interface.entry(adapter.name.clone()).or_default().push(ip);
                }
            }
        }

        let mut result = Vec::new();
        for (name, mut addresses) in by_interface {
            addresses.sort();
            addresses.dedup();
            // 若该网卡绑定了守护自用 TUN 地址，则整张网卡排除
            let is_guardian_self = addresses
                .iter()
                .any(|ip| GUARDIAN_SELF_TUN_IPS.contains(&ip.as_str()));
            if is_guardian_self || addresses.is_empty() {
                continue;
            }
            result.push(TUNInterfaceInfo::new(name, addresses));
        }
        result
    }

    /// 是否存在活跃的 TUN 网卡。
    pub fn is_tun_interface_active(adapters: &[NetworkAdapter]) -> bool {
        !Self::active_tun_interfaces(adapters).is_empty()
    }

    /// 活跃 TUN 的本地 IP 集合：来自系统网卡，再加上调用方给出的已配置地址。
    ///
    /// 已配置地址去掉 CIDR 前缀长度后并入，但不包含守护自用地址。
    pub fn active_tun_local_ips(
        adapters: &[NetworkAdapter],
        configured_addresses: &[String],
    ) -> std::collections::BTreeSet<String> {
        let mut ips: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for interface in Self::active_tun_interfaces(adapters) {
            for ip in interface.addresses {
                ips.insert(ip);
            }
        }
        for raw in configured_addresses {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let ip_only = trimmed.split('/').next().unwrap_or(trimmed).to_string();
            if !GUARDIAN_SELF_TUN_IPS.contains(&ip_only.as_str()) {
                ips.insert(ip_only);
            }
        }
        ips
    }

    /// 判断一个 IP 字符串是否为合法地址。
    pub fn is_valid_ip(raw: &str) -> bool {
        raw.parse::<IpAddr>().is_ok()
    }
}

/// 当前平台的系统网卡来源。
pub struct SystemTunProbe {
    inner: platform::PlatformTunProbe,
}

impl SystemTunProbe {
    /// 构造系统实现。当前平台不支持网卡枚举时返回 [`TunProbeError::Unsupported`]。
    pub fn new() -> Result<Self, TunProbeError> {
        Ok(Self {
            inner: platform::PlatformTunProbe::new()?,
        })
    }
}

impl TunProbe for SystemTunProbe {
    fn adapters(&self) -> Result<Vec<NetworkAdapter>, TunProbeError> {
        self.inner.adapters()
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod platform {
    //! Windows 实现：`GetAdaptersAddresses` 枚举网卡与单播地址，`GetIfEntry2` 读取网卡别名。
    //! 两者都只读取信息，不修改网络配置。

    use super::{NetworkAdapter, TunProbe, TunProbeError};
    use windows::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GetIfEntry2, MIB_IF_ROW2, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_FRIENDLY_NAME, GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_IN, SOCKADDR_IN6};

    /// `AF_UNSPEC`：同时枚举 IPv4 与 IPv6。
    const AF_UNSPEC: u32 = 0;
    /// 链表遍历的节点上限，防止损坏的链表导致无限循环。
    const MAX_NODES: usize = 4_096;

    pub(super) struct PlatformTunProbe;

    impl PlatformTunProbe {
        pub(super) fn new() -> Result<Self, TunProbeError> {
            Ok(Self)
        }
    }

    impl TunProbe for PlatformTunProbe {
        fn adapters(&self) -> Result<Vec<NetworkAdapter>, TunProbeError> {
            enumerate_adapters()
        }
    }

    fn failure(code: u32) -> TunProbeError {
        TunProbeError::System(code as i32)
    }

    /// 把调用方传入的缓冲区视为网卡链表的字节存储。
    ///
    /// # Safety
    /// `buffer` 必须是由 `vec![0u8; n]` 分配的、长度为 `n` 字节的可写内存，且 `n >= size`。
    fn adapter_bytes(size: u32) -> Vec<u64> {
        // 以 `u64` 为单位分配以保证对齐要求（该结构体的最大字段对齐为 8 字节）。
        let units = (size as usize).div_ceil(8);
        vec![0u64; units.max(1)]
    }

    fn enumerate_adapters() -> Result<Vec<NetworkAdapter>, TunProbeError> {
        // 第一次调用：仅查询所需的缓冲区字节数。
        let mut size: u32 = 0;
        // SAFETY: `adapteraddresses` 传 `None`、`sizepointer` 指向有效的 `u32`，是查询大小的
        // 规定用法；此时函数只写入 `sizepointer`。
        let code = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC,
                GAA_FLAG_SKIP_FRIENDLY_NAME | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_SKIP_ANYCAST,
                None,
                None,
                &mut size,
            )
        };
        if code != ERROR_BUFFER_OVERFLOW.0 && code != 0 {
            return Err(failure(code));
        }
        if size as usize > 16 * 1024 * 1024 {
            return Err(TunProbeError::System(0));
        }

        // 网卡可能在两次调用之间增减，所以最多尝试几次，直到缓冲区足够为止。
        let mut last_code = 0;
        // 缓冲区声明在循环之外：它的生命周期必须覆盖后面整个链表遍历过程。
        let mut units = adapter_bytes(size);
        for _ in 0..4 {
            units = adapter_bytes(size);
            size = (units.len() * 8) as u32;
            // SAFETY: `units` 是刚分配的缓冲区，长度不小于 `size` 字节，可写；
            // `sizepointer` 指向有效的 `u32`，其值为缓冲区容量。
            last_code = unsafe {
                GetAdaptersAddresses(
                    AF_UNSPEC,
                    GAA_FLAG_SKIP_FRIENDLY_NAME | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_SKIP_ANYCAST,
                    None,
                    Some(units.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>()),
                    &mut size,
                )
            };
            if last_code != ERROR_BUFFER_OVERFLOW.0 {
                break;
            }
        }
        if last_code != 0 {
            return Err(failure(last_code));
        }
        if (size as usize) < std::mem::size_of::<IP_ADAPTER_ADDRESSES_LH>() {
            return Ok(Vec::new());
        }

        // SAFETY: `GetAdaptersAddresses` 返回 0，表示它已在 `units` 中写入了 `size` 字节的
        // 合法网卡链表；`units` 长度不小于 `size` 字节且按 8 字节对齐，满足结构体的对齐要求。
        // SAFETY: 同上，`units` 中是 `GetAdaptersAddresses` 写入的有效网卡链表；
        // `collect_adapters` 的前置条件（节点与地址链表均位于该缓冲区内）由此满足。
        let head = units.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        Ok(unsafe { collect_adapters(head) })
    }

    /// 遍历网卡链表并读出名称、类型、状态与单播地址。
    ///
    /// # Safety
    /// `head` 必须指向由 `GetAdaptersAddresses` 写入缓冲区中的第一个节点（或为空指针），
    /// 且其 `Next` 链全部位于同一块有效缓冲区内。
    unsafe fn collect_adapters(head: *const IP_ADAPTER_ADDRESSES_LH) -> Vec<NetworkAdapter> {
        let mut adapters = Vec::new();
        let mut node = head;
        for _ in 0..MAX_NODES {
            if node.is_null() {
                break;
            }
            // SAFETY: 调用方保证 `node` 指向缓冲区内的有效网卡节点。
            let entry = &*node;
            adapters.push(adapter_from_entry(entry));
            node = entry.Next;
        }
        adapters
    }

    /// 把一张网卡节点转换为快照。
    ///
    /// # Safety
    /// `entry` 必须指向 `GetAdaptersAddresses` 写入缓冲区中的有效节点，其地址链表同样位于该缓冲区内。
    unsafe fn adapter_from_entry(entry: &IP_ADAPTER_ADDRESSES_LH) -> NetworkAdapter {
        let name = adapter_alias(entry.Anonymous1.Anonymous.IfIndex).unwrap_or_default();
        let mut addresses = Vec::new();
        let mut address = entry.FirstUnicastAddress;
        for _ in 0..MAX_NODES {
            if address.is_null() {
                break;
            }
            // SAFETY: 调用方保证地址链表位于有效缓冲区内。
            let unicast = &*address;
            if let Some(ip) = sockaddr_to_ip(unicast.Address) {
                addresses.push(ip);
            }
            address = unicast.Next;
        }
        NetworkAdapter {
            name,
            if_type: entry.IfType,
            up: entry.OperStatus.0 == 1,
            running: entry.OperStatus.0 == 1,
            addresses,
        }
    }

    /// 读取网卡的用户可见名称（`GetIfEntry2` 的 `Alias`）。读取失败时返回 `None`。
    fn adapter_alias(if_index: u32) -> Option<String> {
        // SAFETY: `MIB_IF_ROW2` 是纯数据结构，全零是合法的初始状态；`InterfaceIndex` 是输入字段。
        let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
        row.InterfaceIndex = if_index;
        // SAFETY: `row` 指向有效的 `MIB_IF_ROW2`，其 `InterfaceIndex` 已设置。
        if unsafe { GetIfEntry2(&mut row) }.is_err() {
            return None;
        }
        let units: Vec<u16> = row.Alias.iter().copied().take_while(|unit| *unit != 0).collect();
        if units.is_empty() {
            None
        } else {
            Some(String::from_utf16_lossy(&units))
        }
    }

    /// 把套接字地址解析为 IP 文本。
    ///
    /// # Safety
    /// 调用方保证 `address.lpSockaddr` 为空指针，或指向长度不小于 `address.iSockaddrLength` 的有效套接字地址。
    unsafe fn sockaddr_to_ip(address: windows::Win32::Networking::WinSock::SOCKET_ADDRESS) -> Option<String> {
        if address.lpSockaddr.is_null() || address.iSockaddrLength <= 0 {
            return None;
        }
        let length = address.iSockaddrLength as usize;
        // SAFETY: 调用方保证 `lpSockaddr` 指向长度不小于 `iSockaddrLength` 的有效内存。
        let family = (*address.lpSockaddr).sa_family;
        if family == AF_INET {
            if length < std::mem::size_of::<SOCKADDR_IN>() {
                return None;
            }
            // SAFETY: 已校验 `iSockaddrLength` 不小于 `SOCKADDR_IN` 的大小，且 `sa_family` 为 `AF_INET`。
            let v4 = &*(address.lpSockaddr.cast::<SOCKADDR_IN>());
            let octets = v4.sin_addr.S_un.S_un_b;
            return Some(format!("{}.{}.{}.{}", octets.s_b1, octets.s_b2, octets.s_b3, octets.s_b4));
        }
        if family == AF_INET6 {
            if length < std::mem::size_of::<SOCKADDR_IN6>() {
                return None;
            }
            // SAFETY: 已校验 `iSockaddrLength` 不小于 `SOCKADDR_IN6` 的大小，且 `sa_family` 为 `AF_INET6`。
            let v6 = &*(address.lpSockaddr.cast::<SOCKADDR_IN6>());
            let bytes = v6.sin6_addr.u.Byte;
            return Some(ip6_text(&bytes));
        }
        None
    }

    /// 把 16 字节的 IPv6 地址写成规范的八组十六进制文本（含零段压缩）。
    fn ip6_text(bytes: &[u8; 16]) -> String {
        let mut groups = [0u16; 8];
        for (index, group) in groups.iter_mut().enumerate() {
            *group = u16::from_be_bytes([bytes[index * 2], bytes[index * 2 + 1]]);
        }
        // 找到最长的连续零段（长度至少为 2）。
        let mut best_start = usize::MAX;
        let mut best_len = 0;
        let mut index = 0;
        while index < 8 {
            if groups[index] != 0 {
                index += 1;
                continue;
            }
            let mut end = index;
            while end < 8 && groups[end] == 0 {
                end += 1;
            }
            if end - index > best_len {
                best_len = end - index;
                best_start = index;
            }
            index = end;
        }
        if best_len < 2 {
            best_start = usize::MAX;
        }
        let mut parts: Vec<String> = Vec::new();
        let mut index = 0;
        while index < 8 {
            if index == best_start {
                parts.push(String::new());
                index += best_len;
                continue;
            }
            parts.push(format!("{:x}", groups[index]));
            index += 1;
        }
        if best_start != usize::MAX && best_start + best_len == 8 {
            parts.push(String::new());
        }
        parts.join(":")
    }
}

#[cfg(not(windows))]
mod platform {
    //! 非 Windows 平台：不提供系统实现，调用方得到"不支持"的错误。

    use super::{NetworkAdapter, TunProbe, TunProbeError};

    pub(super) struct PlatformTunProbe;

    impl PlatformTunProbe {
        pub(super) fn new() -> Result<Self, TunProbeError> {
            Err(TunProbeError::Unsupported)
        }
    }

    impl TunProbe for PlatformTunProbe {
        fn adapters(&self) -> Result<Vec<NetworkAdapter>, TunProbeError> {
            Err(TunProbeError::Unsupported)
        }
    }
}
