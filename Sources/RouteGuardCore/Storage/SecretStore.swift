import Foundation
import Security

public enum SecretStoreError: Error, LocalizedError, Equatable, Sendable {
    case invalidAccount
    case encodingFailed
    case keychainError(OSStatus)

    public var errorDescription: String? {
        switch self {
        case .invalidAccount:
            return "Keychain 账户标识不能为空"
        case .encodingFailed:
            return "密钥 UTF-8 编码失败"
        case .keychainError(let status):
            if let msg = SecCopyErrorMessageString(status, nil) as String? {
                return "Keychain 操作失败（\(status)）：\(msg)"
            }
            return "Keychain 操作失败（OSStatus=\(status)）"
        }
    }
}

/// 手动 Clash API Secret 的 macOS Keychain 封装。
/// 仅在用户显式手动填写/读取/删除密钥时调用；自动发现流程直接读客户端配置，绝不触发 Keychain 弹窗。
public struct SecretStore: Sendable {
    public static let defaultService = "com.routeguard.app.clash-secret"
    public static let defaultAccount = "default"

    public let service: String

    public init(service: String = SecretStore.defaultService) {
        self.service = service
    }

    public func loadManualSecret(account: String = SecretStore.defaultAccount) throws -> String? {
        let cleanedAccount = try validateAccount(account)
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: cleanedAccount,
            kSecReturnData: true,
            kSecMatchLimit: kSecMatchLimitOne
        ]

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw SecretStoreError.keychainError(status)
        }
        guard let data = item as? Data, let secret = String(data: data, encoding: .utf8) else {
            throw SecretStoreError.encodingFailed
        }
        return secret
    }

    public func saveManualSecret(_ secret: String, account: String = SecretStore.defaultAccount) throws {
        let cleanedAccount = try validateAccount(account)
        if secret.isEmpty {
            try deleteManualSecret(account: cleanedAccount)
            return
        }
        guard let data = secret.data(using: .utf8) else {
            throw SecretStoreError.encodingFailed
        }

        let matchQuery: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: cleanedAccount
        ]
        let attributesToUpdate: [CFString: Any] = [
            kSecValueData: data
        ]

        let updateStatus = SecItemUpdate(matchQuery as CFDictionary, attributesToUpdate as CFDictionary)
        if updateStatus == errSecSuccess {
            return
        }
        if updateStatus != errSecItemNotFound {
            throw SecretStoreError.keychainError(updateStatus)
        }

        var addQuery = matchQuery
        addQuery[kSecValueData] = data
        addQuery[kSecAttrAccessible] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly

        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            throw SecretStoreError.keychainError(addStatus)
        }
    }

    public func deleteManualSecret(account: String = SecretStore.defaultAccount) throws {
        let cleanedAccount = try validateAccount(account)
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: cleanedAccount
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw SecretStoreError.keychainError(status)
        }
    }

    private func validateAccount(_ account: String) throws -> String {
        let cleaned = account.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty else {
            throw SecretStoreError.invalidAccount
        }
        return cleaned
    }
}
