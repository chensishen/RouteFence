//! 手动 Clash API Secret 的安全存储（对应 Swift `SecretStore`）。
//!
//! 只有用户在 GUI 里**手动覆盖** Clash API Secret 时才调用本模块保存/读取/删除；自动发现模式
//! 直接从客户端配置文件读取 Secret，绝不写入凭据库，也绝不会触发系统弹窗。
//!
//! 平台实现：
//! - **Windows**：使用凭据保管库（Credential Manager），通过 `windows` crate 调用
//!   `CredWriteW` / `CredReadW` / `CredDeleteW`。凭据类型为通用凭据（`CRED_TYPE_GENERIC`），
//!   目标名形如 `<service>/<account>`，持久化级别为 `CRED_PERSIST_LOCAL_MACHINE`。
//! - **其他平台**：一律返回 [`SecretStoreError::Unsupported`]（对应 Swift 的 macOS Keychain 在
//!   Windows 端口没有等价物；macOS 主机上编译测试时不应调用真实系统凭据库）。
//!
//! 公开接口：
//! - [`SecretStore`]、[`SecretStoreError`]
//! - [`SecretStore::new`]、[`SecretStore::service`]
//! - [`SecretStore::load_manual_secret`]、[`SecretStore::save_manual_secret`]、[`SecretStore::delete_manual_secret`]

/// 默认服务名（对应 Swift `SecretStore.defaultService`）。
pub const DEFAULT_SERVICE: &str = "com.routeguard.app.clash-secret";
/// 默认账户名（对应 Swift `SecretStore.defaultAccount`）。
pub const DEFAULT_ACCOUNT: &str = "default";

/// 凭据存储错误（对应 Swift `SecretStoreError`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretStoreError {
    /// 账户标识为空。
    InvalidAccount,
    /// 密钥文本无法编码（理论上 UTF-8 字符串不会失败，保留以对齐 Swift）。
    EncodingFailed,
    /// 系统凭据库操作失败，附带错误码。
    Platform(i32),
    /// 当前平台未实现凭据库。
    Unsupported,
}

impl std::fmt::Display for SecretStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidAccount => f.write_str("凭据账户标识不能为空"),
            Self::EncodingFailed => f.write_str("密钥文本编码失败"),
            Self::Platform(code) => write!(f, "凭据库操作失败（错误码 {code}）"),
            Self::Unsupported => f.write_str("当前平台不支持凭据存储"),
        }
    }
}

impl std::error::Error for SecretStoreError {}

/// 手动 Clash API Secret 的凭据库封装（对应 Swift `SecretStore`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretStore {
    service: String,
}

impl Default for SecretStore {
    fn default() -> Self {
        Self::new(DEFAULT_SERVICE)
    }
}

impl SecretStore {
    /// 以给定服务名构造。
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    /// 服务名。
    pub fn service(&self) -> &str {
        &self.service
    }

    /// 校验并清洗账户名（对应 Swift `validateAccount`）：去首尾空白，空则报错。
    fn validate_account(account: &str) -> Result<String, SecretStoreError> {
        let cleaned = account.trim().to_string();
        if cleaned.is_empty() {
            return Err(SecretStoreError::InvalidAccount);
        }
        Ok(cleaned)
    }

    /// 凭据库中的目标名：`<service>/<account>`。
    fn target_name(&self, account: &str) -> String {
        format!("{}/{}", self.service, account)
    }

    /// 读取手动保存的 Secret；不存在时返回 `Ok(None)`。
    pub fn load_manual_secret(&self, account: &str) -> Result<Option<String>, SecretStoreError> {
        let cleaned = Self::validate_account(account)?;
        let target = self.target_name(&cleaned);
        platform::load(&target)
    }

    /// 保存手动 Secret。`secret` 为空等价于删除（对应 Swift 行为）。
    pub fn save_manual_secret(&self, secret: &str, account: &str) -> Result<(), SecretStoreError> {
        let cleaned = Self::validate_account(account)?;
        if secret.is_empty() {
            return self.delete_manual_secret(&cleaned);
        }
        let target = self.target_name(&cleaned);
        platform::save(&target, secret.as_bytes())
    }

    /// 删除手动 Secret；不存在视为成功。
    pub fn delete_manual_secret(&self, account: &str) -> Result<(), SecretStoreError> {
        let cleaned = Self::validate_account(account)?;
        let target = self.target_name(&cleaned);
        platform::delete(&target)
    }
}

// ---------------------------------------------------------------------------
// Windows Credential Manager 实现
// ---------------------------------------------------------------------------

/// `HRESULT`（`windows` crate 的 `Error::code()`）是否表示 Win32 的 `ERROR_NOT_FOUND`。
///
/// 这些 Win32 API 经 `windows` crate 包装后返回的是 `HRESULT_FROM_WIN32(code)`
/// 形式的值（例如 `ERROR_NOT_FOUND` 1168 变为 `0x80070490`），而不是裸的 1168。
/// 只比较完整的 `HRESULT` 会永远不相等——这个 bug 曾让「读取不存在的手动 Secret」
/// 在真实 Windows 上被当成错误上报。
#[cfg_attr(not(windows), allow(dead_code))] // 非 Windows 构建只由本文件的单元测试使用。
pub(crate) fn is_not_found_hr(hr: i32) -> bool {
    /// Win32 `ERROR_NOT_FOUND`。
    const ERROR_NOT_FOUND_CODE: u32 = 1168;
    let raw = hr as u32;
    raw == ERROR_NOT_FOUND_CODE || (raw >> 16 == 0x8007 && (raw & 0xFFFF) == ERROR_NOT_FOUND_CODE)
}

#[cfg(test)]
mod not_found_hresult_tests {
    use super::is_not_found_hr;

    #[test]
    fn win32_not_found_wrapped_in_hresult_is_recognised() {
        // ERROR_NOT_FOUND 1168 -> HRESULT_FROM_WIN32 -> 0x80070490 (-2147023728)
        assert!(is_not_found_hr(0x8007_0490u32 as i32));
        assert!(is_not_found_hr(1168));
    }

    #[test]
    fn other_errors_are_not_mistaken_for_not_found() {
        assert!(!is_not_found_hr(0x8007_0005u32 as i32)); // ERROR_ACCESS_DENIED
        assert!(!is_not_found_hr(0));
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod platform {
    use super::SecretStoreError;
    use std::ptr::null_mut;

    use windows::core::HSTRING;
    use windows::Win32::Security::Credentials::{
        CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_TYPE_GENERIC,
        CRED_PERSIST_LOCAL_MACHINE,
    };

    /// 把 UTF-8 文本转为以 NUL 结尾的 UTF-16 缓冲区（凭据目标名用）。
    fn to_wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn code_of(err: &windows::core::Error) -> i32 {
        err.code().0
    }

    /// 系统错误是否为「未找到」。
    fn is_not_found(err: &windows::core::Error) -> bool {
        super::is_not_found_hr(err.code().0)
    }

    pub(super) fn load(target: &str) -> Result<Option<String>, SecretStoreError> {
        let target_wide = HSTRING::from(target);
        let mut credential: *mut CREDENTIALW = null_mut();
        // SAFETY: `target_wide` 是有效的以 NUL 结尾的 UTF-16 字符串；`credential` 指向有效指针。
        // 成功时系统分配一块 CREDENTIALW，必须用 `CredFree` 释放。
        let result = unsafe {
            CredReadW(&target_wide, CRED_TYPE_GENERIC, None, &mut credential)
        };
        if let Err(err) = result {
            if is_not_found(&err) {
                return Ok(None);
            }
            return Err(SecretStoreError::Platform(code_of(&err)));
        }
        if credential.is_null() {
            return Ok(None);
        }

        // SAFETY: `CredReadW` 成功后 `credential` 指向有效的 CREDENTIALW；其 `CredentialBlob`
        // 指向 `CredentialBlobSize` 字节的凭据数据。我们只复制字节，随后释放。
        let text = unsafe {
            let entry = &*credential;
            let bytes = if entry.CredentialBlob.is_null() || entry.CredentialBlobSize == 0 {
                Vec::new()
            } else {
                std::slice::from_raw_parts(
                    entry.CredentialBlob as *const u8,
                    entry.CredentialBlobSize as usize,
                )
                .to_vec()
            };
            CredFree(credential as *const core::ffi::c_void);
            bytes
        };
        String::from_utf8(text)
            .map(Some)
            .map_err(|_| SecretStoreError::EncodingFailed)
    }

    pub(super) fn save(target: &str, secret: &[u8]) -> Result<(), SecretStoreError> {
        let mut target_wide = to_wide(target);
        let mut blob = secret.to_vec();
        let credential = CREDENTIALW {
            Type: CRED_TYPE_GENERIC,
            TargetName: windows::core::PWSTR(target_wide.as_mut_ptr()),
            CredentialBlobSize: blob.len() as u32,
            CredentialBlob: if blob.is_empty() { null_mut() } else { blob.as_mut_ptr() },
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            ..Default::default()
        };
        // SAFETY: `target_wide` 与 `blob` 在调用期间保持有效；`credential` 各指针均指向它们。
        // `CredWriteW` 只读取这些数据，不接管所有权。
        unsafe { CredWriteW(&credential, 0) }
            .map_err(|err| SecretStoreError::Platform(code_of(&err)))
    }

    pub(super) fn delete(target: &str) -> Result<(), SecretStoreError> {
        let target_wide = HSTRING::from(target);
        // SAFETY: `target_wide` 是有效的以 NUL 结尾的 UTF-16 字符串。
        match unsafe { CredDeleteW(&target_wide, CRED_TYPE_GENERIC, None) } {
            Ok(()) => Ok(()),
            Err(err) if is_not_found(&err) => Ok(()),
            Err(err) => Err(SecretStoreError::Platform(code_of(&err))),
        }
    }
}

// ---------------------------------------------------------------------------
// 非 Windows 平台：不支持
// ---------------------------------------------------------------------------

#[cfg(not(windows))]
mod platform {
    use super::SecretStoreError;

    pub(super) fn load(_target: &str) -> Result<Option<String>, SecretStoreError> {
        Err(SecretStoreError::Unsupported)
    }

    pub(super) fn save(_target: &str, _secret: &[u8]) -> Result<(), SecretStoreError> {
        Err(SecretStoreError::Unsupported)
    }

    pub(super) fn delete(_target: &str) -> Result<(), SecretStoreError> {
        Err(SecretStoreError::Unsupported)
    }
}
