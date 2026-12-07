//! WFP 过滤器的 Windows 实装（仅 `cfg(windows)`）。这一层很薄：把 [`FilterSpec`] 逐条翻译成
//! `FWPM_FILTER0` 并调用 `FwpmFilterAdd0`，其余判定全部在纯函数模块里。
//!
//! # 设计（依据见 `filters.rs` 顶部注释，均对照微软文档核对，未在 Windows 上运行验证）
//!
//! - **会话**：`FwpmEngineOpen0` 打开一个 `FWPM_SESSION_FLAG_DYNAMIC` 动态会话。动态会话由 BFE
//!   托管，进程结束（正常退出或崩溃）时其内添加的过滤器被自动删除，满足失效安全：服务崩溃后
//!   不会残留「围栏已关但应用仍断网」。参考：
//!   https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmengineopen0
//!   （`FWPM_SESSION0.flags` 取 `FWPM_SESSION_FLAG_DYNAMIC`）。
//! - **Provider / 子层持久化**：Provider 与子层带 `FWPM_PROVIDER_FLAG_PERSISTENT` /
//!   `FWPM_SUBLAYER_FLAG_PERSISTENT`，跨会话存在，卸载时按固定 KEY 删除；**过滤器本身不带**
//!   `FWPM_FILTER_FLAG_PERSISTENT`，随动态会话回收。
//! - **子层权重**：`SUBLAYER_WEIGHT = 0x0010`，低于 universal 子层（0xFFFF）。按
//!   https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration ，子层按 weight 从高到低
//!   评估、所有子层都会被评估、且 Block 永远压过 Permit；因此把我们的子层排在 VPN 客户端之后
//!   只影响评估顺序（先让 VPN 的 Permit/重定向生效），并不妨碍我们的 Block 兜底。
//! - **App ID**：`FWPM_CONDITION_ALE_APP_ID` 需要 NT 设备路径。优先用权威的
//!   `FwpmGetAppIdFromFileName0`（能正确处理重解析点/8.3 短名），失败时退回 `app_id` 模块的
//!   `QueryDosDeviceW` 盘符映射。

use std::ffi::OsStr;
use std::mem;
use std::net::IpAddr;
use std::os::windows::ffi::OsStrExt;
use std::process::Command;

use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    HANDLE, ERROR_SUCCESS, FWP_E_ALREADY_EXISTS, FWP_E_FILTER_NOT_FOUND, FWP_E_NOT_FOUND,
};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows::Win32::Storage::FileSystem::QueryDosDeviceW;

use crate::app_id::{self, AppIdError, AppIdResolver, DriveMapResolver};
use crate::engine::FenceBackend;
use crate::filters::{
    FilterAction, FilterCondition, FilterLayer, FilterSpec, SUBLAYER_WEIGHT,
};

// ---------------------------------------------------------------------------
// 固定的 Provider / 子层 KEY
// ---------------------------------------------------------------------------

/// RouteFence WFP Provider 的固定 GUID。卸载/启动清理按此 KEY 定位本程序的全部对象。
const PROVIDER_KEY: GUID = GUID::from_u128(0x7b7c9e10_4f2a_4b9e_9c1d_2a5f6e8d9012);
/// RouteFence WFP 子层（persistent）的固定 GUID。
const SUBLAYER_KEY: GUID = GUID::from_u128(0x3f2e1d0c_9b8a_4765_8432_10fedcba9876);

/// `RPC_C_AUTHN_WINNT`。`FwpmEngineOpen0` 的认证服务参数。
const RPC_C_AUTHN_WINNT: u32 = 10;
// `RPC_C_AUTHN_LEVEL_PKT_PRIVACY` 未用到；本地会话使用 WINNT 认证即可。

fn layer_guid(layer: FilterLayer) -> GUID {
    match layer {
        FilterLayer::AuthConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FilterLayer::AuthConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        FilterLayer::AuthRecvAcceptV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        FilterLayer::AuthRecvAcceptV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    }
}

fn action_type(action: FilterAction) -> FWP_ACTION_TYPE {
    match action {
        FilterAction::Block => FWP_ACTION_BLOCK,
        FilterAction::Permit => FWP_ACTION_PERMIT,
    }
}

/// WFP 引擎句柄包装。`Send` 由调用方以 `Mutex` 串行化后安全使用。
pub struct WfpBackend {
    engine: HANDLE,
    /// 本次会话中已安装过滤器的 filterId，`replace_filters` / `clear_filters` 用其精确删除。
    filter_ids: Vec<u64>,
}

// SAFETY: WFP 引擎句柄由 BFE 管理，可在任意线程上调用；本类型由服务层放进 `Mutex`，所有调用都被串行化。
unsafe impl Send for WfpBackend {}

impl WfpBackend {
    /// 打开动态会话，安装持久 Provider 与子层，并清理上次残留的同 Provider 过滤器。
    pub fn open() -> Result<Self, String> {
        let mut session: FWPM_SESSION0 = unsafe { mem::zeroed() };
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        let mut engine = HANDLE::default();
        let code = unsafe {
            FwpmEngineOpen0(
                PCWSTR::null(),
                RPC_C_AUTHN_WINNT,
                None,
                Some(&session),
                &mut engine,
            )
        };
        if code != ERROR_SUCCESS.0 {
            return Err(format!("FwpmEngineOpen0 失败：Win32 错误 {code}"));
        }

        let backend = Self { engine, filter_ids: Vec::new() };
        backend.ensure_provider_and_sublayer()?;
        // 尽力清理上次崩溃可能残留的同 Provider 过滤器；失败不致命（动态会话本应已回收）。
        let _ = cleanup_provider_filters(backend.engine);
        Ok(backend)
    }

    /// 为 `uninstall` 打开一个非动态会话，用于删除持久 Provider/子层与残留过滤器。
    pub fn open_for_cleanup() -> Result<Self, String> {
        let mut engine = HANDLE::default();
        let code = unsafe {
            FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, None, &mut engine)
        };
        if code != ERROR_SUCCESS.0 {
            return Err(format!("FwpmEngineOpen0 失败：Win32 错误 {code}"));
        }
        Ok(Self { engine, filter_ids: Vec::new() })
    }

    fn ensure_provider_and_sublayer(&self) -> Result<(), String> {
        // Provider
        let mut provider: FWPM_PROVIDER0 = unsafe { mem::zeroed() };
        provider.providerKey = PROVIDER_KEY;
        provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
        provider.serviceName = PWSTR::null();
        let code = unsafe { FwpmProviderAdd0(self.engine, &provider, None) };
        if code != ERROR_SUCCESS.0 && code != FWP_E_ALREADY_EXISTS.0 as u32 {
            return Err(format!("FwpmProviderAdd0 失败：Win32 错误 {code}"));
        }

        // 子层（persistent，权重低于 universal）
        let mut sublayer: FWPM_SUBLAYER0 = unsafe { mem::zeroed() };
        sublayer.subLayerKey = SUBLAYER_KEY;
        sublayer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
        sublayer.providerKey = &PROVIDER_KEY as *const _ as *mut GUID;
        sublayer.weight = SUBLAYER_WEIGHT;
        let code = unsafe { FwpmSubLayerAdd0(self.engine, &sublayer, None) };
        if code != ERROR_SUCCESS.0 && code != FWP_E_ALREADY_EXISTS.0 as u32 {
            return Err(format!("FwpmSubLayerAdd0 失败：Win32 错误 {code}"));
        }
        Ok(())
    }

    /// 删除本 Provider 下的全部过滤器、子层与 Provider（卸载用）。
    pub fn remove_all_objects(&self) -> Result<(), String> {
        let mut errors: Vec<String> = Vec::new();
        if let Err(err) = cleanup_provider_filters(self.engine) {
            errors.push(err);
        }
        let code = unsafe { FwpmSubLayerDeleteByKey0(self.engine, &SUBLAYER_KEY) };
        if code != ERROR_SUCCESS.0 && code != FWP_E_NOT_FOUND.0 as u32 {
            errors.push(format!("FwpmSubLayerDeleteByKey0 失败：Win32 错误 {code}"));
        }
        let code = unsafe { FwpmProviderDeleteByKey0(self.engine, &PROVIDER_KEY) };
        if code != ERROR_SUCCESS.0 && code != FWP_E_NOT_FOUND.0 as u32 {
            errors.push(format!("FwpmProviderDeleteByKey0 失败：Win32 错误 {code}"));
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }
}

impl Drop for WfpBackend {
    fn drop(&mut self) {
        let _ = self.clear_filters();
        if !self.engine.is_invalid() {
            unsafe {
                let _ = FwpmEngineClose0(self.engine);
            }
        }
    }
}

impl FenceBackend for WfpBackend {
    fn replace_filters(&mut self, filters: &[FilterSpec]) -> Result<(), String> {
        // 删除旧过滤器与安装新过滤器放在同一事务里，避免两者之间出现「短暂放行」的空窗。
        let old_ids = std::mem::take(&mut self.filter_ids);

        let code = unsafe { FwpmTransactionBegin0(self.engine, 0) };
        if code != ERROR_SUCCESS.0 {
            self.filter_ids = old_ids;
            return Err(format!("FwpmTransactionBegin0 失败：Win32 错误 {code}"));
        }

        // 事务内删除旧过滤器（不存在的忽略）。
        for id in &old_ids {
            let code = unsafe { FwpmFilterDeleteById0(self.engine, *id) };
            if code != ERROR_SUCCESS.0 && code != FWP_E_FILTER_NOT_FOUND.0 as u32 {
                // 删除失败：中止事务以回滚，旧过滤器保持原状。
                unsafe {
                    let _ = FwpmTransactionAbort0(self.engine);
                }
                self.filter_ids = old_ids;
                return Err(format!("删除旧过滤器失败：Win32 错误 {code}"));
            }
        }

        let mut newly_added: Vec<u64> = Vec::with_capacity(filters.len());
        for spec in filters {
            match add_filter(self.engine, spec) {
                Ok(id) => newly_added.push(id),
                Err(err) => {
                    unsafe {
                        let _ = FwpmTransactionAbort0(self.engine);
                    }
                    self.filter_ids = old_ids;
                    return Err(err);
                }
            }
        }

        let code = unsafe { FwpmTransactionCommit0(self.engine) };
        if code != ERROR_SUCCESS.0 {
            unsafe {
                let _ = FwpmTransactionAbort0(self.engine);
            }
            self.filter_ids = old_ids;
            return Err(format!("FwpmTransactionCommit0 失败：Win32 错误 {code}"));
        }
        self.filter_ids = newly_added;
        Ok(())
    }

    fn clear_filters(&mut self) -> Result<(), String> {
        self.delete_all_tracked();
        Ok(())
    }

    fn flush_dns(&mut self) -> Result<(), String> {
        // Windows 没有稳定的公开「刷新 DNS 缓存」Rust 绑定；调用系统自带 ipconfig 最稳妥。
        match Command::new("ipconfig").arg("/flushdns").output() {
            Ok(output) if output.status.success() => Ok(()),
            Ok(output) => Err(format!(
                "ipconfig /flushdns 退出码 {:?}: {}",
                output.status.code(),
                String::from_utf8_lossy(&output.stderr)
            )),
            Err(err) => Err(format!("无法运行 ipconfig /flushdns：{err}")),
        }
    }
}

impl WfpBackend {
    fn delete_all_tracked(&mut self) {
        let ids: Vec<u64> = std::mem::take(&mut self.filter_ids);
        for id in ids {
            let code = unsafe { FwpmFilterDeleteById0(self.engine, id) };
            // 已不存在视作成功。
            if code != ERROR_SUCCESS.0 && code != FWP_E_FILTER_NOT_FOUND.0 as u32 {
                // 删除失败无更好补救，交由上层日志；不中断清空其它过滤器。
            }
        }
    }
}

/// 一条过滤器的条件值后备存储，保证在 `FwpmFilterAdd0` 调用期间指针有效。
///
/// 这里必须用 `Vec<Box<T>>` 而不是 `Vec<T>`：各条件里保存的是指向这些结构体的裸指针，
/// `Vec<T>` 在后续 push 触发扩容时会把已取址的元素搬走，导致先前写入的指针悬空；
/// 装箱后 `Box` 的地址在其生命周期内稳定。
#[allow(clippy::vec_box)]
#[derive(Default)]
struct ConditionKeepalive {
    blobs: Vec<Box<FWP_BYTE_BLOB>>,
    v4_masks: Vec<Box<FWP_V4_ADDR_AND_MASK>>,
    v6_masks: Vec<Box<FWP_V6_ADDR_AND_MASK>>,
}

fn add_filter(engine: HANDLE, spec: &FilterSpec) -> Result<u64, String> {
    let mut keepalive = ConditionKeepalive::default();
    let mut conditions: Vec<FWPM_FILTER_CONDITION0> =
        Vec::with_capacity(spec.conditions.len());

    for condition in &spec.conditions {
        let mut entry: FWPM_FILTER_CONDITION0 = unsafe { mem::zeroed() };
        match condition {
            FilterCondition::AppId(app_id) => {
                entry.fieldKey = FWPM_CONDITION_ALE_APP_ID;
                entry.matchType = FWP_MATCH_EQUAL;
                entry.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
                let blob = Box::new(FWP_BYTE_BLOB {
                    size: (app_id.len() * mem::size_of::<u16>()) as u32,
                    data: app_id.as_ptr() as *mut u8,
                });
                entry.conditionValue.Anonymous.byteBlob = &*blob as *const _ as *mut FWP_BYTE_BLOB;
                keepalive.blobs.push(blob);
            }
            FilterCondition::RemoteAddressIn(cidr) => {
                entry.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                entry.matchType = FWP_MATCH_EQUAL;
                match cidr.address {
                    IpAddr::V4(_) => {
                        let net = cidr.network_bytes();
                        let mask = cidr.mask_bytes();
                        // `FWP_V4_ADDR_AND_MASK.addr/mask` 是"网络字节序"的 UINT32。Windows 为小端，
                        // 要让内存字节等于网段字节（10,0,0,0），整数须按 `init_addr` 约定用 from_le_bytes
                        // 组装（等价于大端写法在内存中的字节序）。用 from_be_bytes 会把字节序弄反。
                        let addr = u32::from_le_bytes([net[0], net[1], net[2], net[3]]);
                        let mask = u32::from_le_bytes([mask[0], mask[1], mask[2], mask[3]]);
                        let mut value = Box::new(FWP_V4_ADDR_AND_MASK { addr, mask });
                        entry.conditionValue.r#type = FWP_V4_ADDR_MASK;
                        entry.conditionValue.Anonymous.v4AddrMask = &mut *value;
                        keepalive.v4_masks.push(value);
                    }
                    IpAddr::V6(_) => {
                        let net = cidr.network_bytes();
                        let mut addr = [0u8; 16];
                        addr.copy_from_slice(&net);
                        let mut value = Box::new(FWP_V6_ADDR_AND_MASK {
                            addr,
                            prefixLength: cidr.prefix,
                        });
                        entry.conditionValue.r#type = FWP_V6_ADDR_MASK;
                        entry.conditionValue.Anonymous.v6AddrMask = &mut *value;
                        keepalive.v6_masks.push(value);
                    }
                }
            }
            FilterCondition::IsLoopback => {
                entry.fieldKey = FWPM_CONDITION_FLAGS;
                entry.matchType = FWP_MATCH_FLAGS_ALL_SET;
                entry.conditionValue.r#type = FWP_UINT32;
                entry.conditionValue.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
            }
        }
        conditions.push(entry);
    }

    let mut weight: Box<u64> = Box::new(spec.weight);
    let mut filter: FWPM_FILTER0 = unsafe { mem::zeroed() };
    filter.filterKey = guid_from_id(&spec.id);
    filter.flags = FWPM_FILTER_FLAGS(0);
    filter.providerKey = &PROVIDER_KEY as *const _ as *mut GUID;
    filter.layerKey = layer_guid(spec.layer);
    filter.subLayerKey = SUBLAYER_KEY;
    filter.weight = FWP_VALUE0 {
        r#type: FWP_UINT64,
        Anonymous: FWP_VALUE0_0 {
            uint64: &mut *weight as *mut u64,
        },
    };
    filter.numFilterConditions = conditions.len() as u32;
    filter.filterCondition = conditions.as_mut_ptr();
    filter.action = FWPM_ACTION0 {
        r#type: action_type(spec.action),
        Anonymous: FWPM_ACTION0_0 {
            filterType: GUID::from_u128(0),
        },
    };

    let mut id: u64 = 0;
    let code = unsafe { FwpmFilterAdd0(engine, &filter, None, Some(&mut id)) };
    // keepalive / conditions / weight 在此 Drop；FwpmFilterAdd0 已同步复制所需数据。
    drop((keepalive, conditions, weight));
    if code != ERROR_SUCCESS.0 {
        return Err(format!("FwpmFilterAdd0 失败（{}）：Win32 错误 {code}", spec.id));
    }
    Ok(id)
}

/// 枚举并删除本 Provider 下的全部过滤器。
fn cleanup_provider_filters(engine: HANDLE) -> Result<(), String> {
    let template: FWPM_FILTER_ENUM_TEMPLATE0 = FWPM_FILTER_ENUM_TEMPLATE0 {
        providerKey: &PROVIDER_KEY as *const _ as *mut GUID,
        enumType: FWP_FILTER_ENUM_FULLY_CONTAINED,
        actionMask: FWP_ACTION_FLAG_TERMINATING | FWP_ACTION_FLAG_NON_TERMINATING,
        ..Default::default()
    };

    let mut enum_handle = HANDLE::default();
    let code = unsafe { FwpmFilterCreateEnumHandle0(engine, Some(&template), &mut enum_handle) };
    if code != ERROR_SUCCESS.0 {
        return Err(format!("FwpmFilterCreateEnumHandle0 失败：Win32 错误 {code}"));
    }

    let mut result = Ok(());
    loop {
        let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
        let mut returned: u32 = 0;
        let code = unsafe {
            FwpmFilterEnum0(engine, enum_handle, 16, &mut entries, &mut returned)
        };
        if code != ERROR_SUCCESS.0 {
            result = Err(format!("FwpmFilterEnum0 失败：Win32 错误 {code}"));
            break;
        }
        if returned == 0 || entries.is_null() {
            break;
        }
        for i in 0..returned as usize {
            let filter = unsafe { *entries.add(i) };
            if filter.is_null() {
                continue;
            }
            let id = unsafe { (*filter).filterId };
            unsafe {
                let _ = FwpmFilterDeleteById0(engine, id);
            }
        }
        // 释放枚举返回的数组。
        unsafe {
            FwpmFreeMemory0(&mut entries as *mut *mut *mut FWPM_FILTER0 as *mut *mut core::ffi::c_void);
        }
    }

    unsafe {
        let _ = FwpmFilterDestroyEnumHandle0(engine, enum_handle);
    }
    result
}

/// 由过滤器字符串 id 派生稳定的 filterKey GUID（FNV-1a 128 位，无需额外依赖）。
fn guid_from_id(id: &str) -> GUID {
    let bytes = id.as_bytes();
    let h1 = fnv1a64(bytes, 0xcbf2_9ce4_8422_2325);
    let h2 = fnv1a64(bytes, 0x8422_2325_cbf2_9ce4);
    GUID::from_u128(((h1 as u128) << 64) | (h2 as u128))
}

fn fnv1a64(bytes: &[u8], seed: u64) -> u64 {
    let mut hash = seed;
    for byte in bytes {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

// ---------------------------------------------------------------------------
// App ID 解析器（优先 FwpmGetAppIdFromFileName0，回退 QueryDosDeviceW）
// ---------------------------------------------------------------------------

/// 真实的 App ID 解析器。
pub struct WindowsAppIdResolver;

impl AppIdResolver for WindowsAppIdResolver {
    fn resolve(&self, win32_path: &str) -> Result<Vec<u16>, AppIdError> {
        match app_id_via_api(win32_path) {
            Ok(app_id) => Ok(app_id),
            Err(_) => drive_map_fallback(win32_path),
        }
    }
}

/// 用权威 API `FwpmGetAppIdFromFileName0` 计算 App ID（小写 NT 设备路径的 UTF-16LE 字节）。
fn app_id_via_api(win32_path: &str) -> Result<Vec<u16>, String> {
    let wide: Vec<u16> = OsStr::new(win32_path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
    let code = unsafe { FwpmGetAppIdFromFileName0(PCWSTR(wide.as_ptr()), &mut blob) };
    if code != ERROR_SUCCESS.0 {
        return Err(format!("FwpmGetAppIdFromFileName0 失败：Win32 错误 {code}"));
    }
    if blob.is_null() {
        return Err("FwpmGetAppIdFromFileName0 返回空指针".into());
    }
    let result = unsafe {
        let size = (*blob).size as usize;
        let data = (*blob).data;
        if data.is_null() || size == 0 {
            Err("FwpmGetAppIdFromFileName0 返回空 App ID".into())
        } else {
            // App ID 为 UTF-16LE 字节（可能不以 NUL 结尾），按 u16 复制。
            let units = std::slice::from_raw_parts(data as *const u16, size / 2);
            Ok(units.to_vec())
        }
    };
    unsafe {
        FwpmFreeMemory0(&mut blob as *mut *mut FWP_BYTE_BLOB as *mut *mut core::ffi::c_void);
    }
    result
}

/// 回退：`QueryDosDeviceW("C:")` 取卷设备名，再拼 NT 路径（纯函数 `app_id` 模块）。
fn drive_map_fallback(win32_path: &str) -> Result<Vec<u16>, AppIdError> {
    let resolver = DriveMapResolver::new(|drive: char| query_dos_device(drive));
    resolver.resolve(win32_path)
}

fn query_dos_device(drive: char) -> Option<String> {
    let target = format!("{drive}:");
    let wide: Vec<u16> = OsStr::new(&target)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut buffer = vec![0u16; 1024];
    let len = unsafe { QueryDosDeviceW(PCWSTR(wide.as_ptr()), Some(&mut buffer)) };
    if len == 0 {
        return None;
    }
    // len 为写入的字符数（不含结尾 NUL）。截取到第一个 NUL 为止。
    let end = buffer.iter().position(|&c| c == 0).unwrap_or(len as usize);
    String::from_utf16(&buffer[..end]).ok().filter(|s| !s.is_empty())
}

/// 供状态输出/日志使用的 App ID 可读形式（供 `service_win` 调试打印）。
pub fn describe_app_id(app_id: &[u16]) -> String {
    app_id::app_id_to_string(app_id)
}
