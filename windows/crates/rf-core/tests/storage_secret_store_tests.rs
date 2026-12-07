//! 凭据存储测试（对应 Swift `SecretStore` 的账户校验语义；Windows 凭据库在 macOS 主机上不可用）。

use rf_core::storage::secret_store::{SecretStore, SecretStoreError, DEFAULT_SERVICE};

#[test]
fn empty_account_is_rejected_on_all_platforms() {
    let store = SecretStore::default();
    assert_eq!(store.service(), DEFAULT_SERVICE);
    assert_eq!(store.load_manual_secret("   "), Err(SecretStoreError::InvalidAccount));
    assert_eq!(store.save_manual_secret("x", ""), Err(SecretStoreError::InvalidAccount));
    assert_eq!(store.delete_manual_secret("\t\n"), Err(SecretStoreError::InvalidAccount));
}

#[test]
fn custom_service_name_is_preserved() {
    let store = SecretStore::new("my.service");
    assert_eq!(store.service(), "my.service");
}

#[cfg(not(windows))]
#[test]
fn non_windows_platform_reports_unsupported() {
    let store = SecretStore::default();
    assert_eq!(store.load_manual_secret("default"), Err(SecretStoreError::Unsupported));
    assert_eq!(
        store.save_manual_secret("secret", "default"),
        Err(SecretStoreError::Unsupported)
    );
    // 空 secret 等价于删除，最终仍因平台不支持而返回 Unsupported。
    assert_eq!(
        store.save_manual_secret("", "default"),
        Err(SecretStoreError::Unsupported)
    );
    assert_eq!(
        store.delete_manual_secret("default"),
        Err(SecretStoreError::Unsupported)
    );
}
