//! IPC 对端身份与放行决策（纯函数，不依赖 Windows API）。
//!
//! Windows 层只负责从对端进程令牌取出原始字段并构造 [`PeerIdentity`]；"是否放行"
//! 的判定全部在本模块，可在 macOS 上单元测试。
//!
//! 这是 macOS 版守护进程用 `getpeereid` 比对 UID 的鉴权（`UnixIPCServer.swift`）在
//! Windows 上的等价物。

use std::cmp::Ordering;
use std::fmt;

/// 安全标识符（SID），字符串形式为 `S-1-5-21-...`。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Sid {
    revision: u8,
    authority: u64,
    sub_authorities: Vec<u32>,
}

/// SID 子授权数量上限（`SID_MAX_SUB_AUTHORITIES`）。
const MAX_SUB_AUTHORITIES: usize = 15;

impl Sid {
    /// 解析二进制 SID。布局：Revision(1) SubAuthorityCount(1) IdentifierAuthority(6, 大端)
    /// SubAuthority[](各 4 字节小端)。多余的尾部字节忽略（调用方按 `GetLengthSid` 取长）。
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let head: [u8; 8] = bytes
            .get(..8)
            .ok_or_else(|| "SID 字节不足 8 字节".to_string())?
            .try_into()
            .expect("切片长度已校验为 8");
        let revision = head[0];
        let count = head[1] as usize;
        if revision != 1 {
            return Err(format!("SID 修订版本 {revision} 不受支持"));
        }
        if count > MAX_SUB_AUTHORITIES {
            return Err(format!("SID 子授权计数 {count} 越界"));
        }
        let mut sub_authorities = Vec::with_capacity(count);
        for i in 0..count {
            let at = 8 + i * 4;
            let raw: [u8; 4] = bytes
                .get(at..at + 4)
                .ok_or_else(|| format!("SID 字节不足：需要 {}，实际 {}", at + 4, bytes.len()))?
                .try_into()
                .expect("切片长度已校验为 4");
            sub_authorities.push(u32::from_le_bytes(raw));
        }
        Ok(Self {
            revision,
            // IdentifierAuthority 是 48 位大端；左补两个零字节成为 u64。
            authority: {
                let mut wide = [0u8; 8];
                wide[2..].copy_from_slice(&head[2..8]);
                u64::from_be_bytes(wide)
            },
            sub_authorities,
        })
    }

    /// 字符串形式，与 `ConvertSidToStringSidW` 的输出一致。
    pub fn to_string_sid(&self) -> String {
        let mut out = format!("S-{}-{}", self.revision, self.authority);
        for sub in &self.sub_authorities {
            out.push('-');
            out.push_str(&sub.to_string());
        }
        out
    }

    fn last_sub_authority(&self) -> Option<u32> {
        self.sub_authorities.last().copied()
    }
}

impl fmt::Display for Sid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_string_sid())
    }
}

/// 完整性级别（Mandatory Integrity Level），由完整性 SID 的 RID 表示。
///
/// Windows 上的 `TOKEN_MANDATORY_LABEL_RID` 常量。未知 RID 保留原值参与比较。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IntegrityLevel {
    Untrusted,
    Low,
    Medium,
    High,
    System,
    Protected,
    Unknown(u32),
}

impl IntegrityLevel {
    pub const UNTRUSTED_RID: u32 = 0x0000;
    pub const LOW_RID: u32 = 0x1000;
    pub const MEDIUM_RID: u32 = 0x2000;
    pub const HIGH_RID: u32 = 0x3000;
    pub const SYSTEM_RID: u32 = 0x4000;
    pub const PROTECTED_RID: u32 = 0x5000;

    pub fn from_rid(rid: u32) -> Self {
        match rid {
            Self::UNTRUSTED_RID => Self::Untrusted,
            Self::LOW_RID => Self::Low,
            Self::MEDIUM_RID => Self::Medium,
            Self::HIGH_RID => Self::High,
            Self::SYSTEM_RID => Self::System,
            Self::PROTECTED_RID => Self::Protected,
            other => Self::Unknown(other),
        }
    }

    /// 数值序，用于与阈值比较。
    pub fn rank(self) -> u32 {
        match self {
            Self::Untrusted => Self::UNTRUSTED_RID,
            Self::Low => Self::LOW_RID,
            Self::Medium => Self::MEDIUM_RID,
            Self::High => Self::HIGH_RID,
            Self::System => Self::SYSTEM_RID,
            Self::Protected => Self::PROTECTED_RID,
            Self::Unknown(rid) => rid,
        }
    }
}

/// 放行所需的最低完整性级别：中。
pub const MIN_INTEGRITY_RANK: u32 = IntegrityLevel::MEDIUM_RID;

/// 对端进程令牌的快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    /// 令牌所属进程的 PID；模拟令牌样本无法取得 PID，为 `None`。
    pub pid: Option<u32>,
    /// 令牌用户 SID。
    pub user_sid: Sid,
    /// 完整性 RID；令牌没有完整性标签时为 `None`。
    pub integrity_rid: Option<u32>,
    /// 终端服务会话 ID。
    pub session_id: u32,
    /// 是否为 AppContainer 令牌。
    pub is_app_container: bool,
}

/// 鉴权失败原因。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerRejection {
    /// 用户 SID 与授权用户 SID 不同。
    UserMismatch { peer: String, authorized: String },
    /// 完整性级别低于中。
    IntegrityTooLow,
    /// AppContainer 进程。
    AppContainer,
    /// 两份身份样本不一致。
    SampleMismatch,
}

impl fmt::Display for PeerRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeerRejection::UserMismatch { peer, authorized } => {
                write!(f, "对端用户 {peer} 不是授权用户 {authorized}")
            }
            PeerRejection::IntegrityTooLow => f.write_str("对端进程完整性级别低于中"),
            PeerRejection::AppContainer => f.write_str("对端进程是 AppContainer"),
            PeerRejection::SampleMismatch => f.write_str("对端身份样本不一致"),
        }
    }
}

/// 判断单个对端身份是否可信：用户 SID 等于授权用户 SID、完整性级别不低于中、
/// 不是 AppContainer。
pub fn identity_is_trusted(
    identity: &PeerIdentity,
    authorized_sid: &str,
) -> Result<(), PeerRejection> {
    // S-1-5-21-... 只含十进制数字，规范形式唯一，直接比较即可。
    if identity.user_sid.to_string_sid() != authorized_sid {
        return Err(PeerRejection::UserMismatch {
            peer: identity.user_sid.to_string_sid(),
            authorized: authorized_sid.to_string(),
        });
    }
    match identity.integrity_rid {
        Some(rid) if rid >= MIN_INTEGRITY_RANK => {}
        _ => return Err(PeerRejection::IntegrityTooLow),
    }
    if identity.is_app_container {
        return Err(PeerRejection::AppContainer);
    }
    Ok(())
}

/// 综合两份独立取得的身份样本做放行决策。
///
/// - `via_process`：`GetNamedPipeClientProcessId` → `OpenProcess` → `OpenProcessToken`
///   取得的令牌（任务指定的路径）。
/// - `via_impersonation`：`ImpersonateNamedPipeClient` 后读线程令牌，来自真正持有管道
///   另一端的进程，不受 PID 复用影响；其中不含 PID。
///
/// 两份都必须可信，且（若第一份带 PID）会话 ID 一致，才放行。
pub fn authorize_peer(
    via_process: &PeerIdentity,
    via_impersonation: Option<&PeerIdentity>,
    authorized_sid: &str,
) -> Result<(), PeerRejection> {
    identity_is_trusted(via_process, authorized_sid)?;
    if let Some(sample) = via_impersonation {
        identity_is_trusted(sample, authorized_sid)?;
        if sample.user_sid != via_process.user_sid || sample.session_id != via_process.session_id {
            return Err(PeerRejection::SampleMismatch);
        }
    }
    Ok(())
}

/// 由完整性 SID 的二进制（`TOKEN_MANDATORY_LABEL.Label.Sid`）推导完整性 RID。
pub fn integrity_rid_from_sid_bytes(bytes: &[u8]) -> Result<u32, String> {
    let sid = Sid::from_bytes(bytes)?;
    // 完整性标签形如 S-1-16-<RID>；其他授权值的标签不是完整性级别。
    if sid.authority != 16 {
        return Err(format!("不是完整性 SID：{sid}"));
    }
    sid.last_sub_authority()
        .ok_or_else(|| format!("完整性 SID 无子授权：{sid}"))
}

/// 比较两个完整性 RID。
pub fn compare_integrity_rid(a: u32, b: u32) -> Ordering {
    a.cmp(&b)
}
