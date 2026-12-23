import Foundation
import Security

enum Vault {
    private static let item: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: "marmot",
        kSecAttrAccount as String: "identity",
    ]

    static func load() -> String? {
        var query = item
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var found: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &found) == errSecSuccess, let data = found as? Data else {
            return nil
        }
        return String(data: data, encoding: .utf8)
    }

    static func save(_ secret: String) throws {
        clear()
        var entry = item
        entry[kSecValueData as String] = Data(secret.utf8)
        entry[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let outcome = SecItemAdd(entry as CFDictionary, nil)
        guard outcome == errSecSuccess else {
            throw CoreFailure(message: "The keychain refused this device's identity (\(outcome)).")
        }
    }

    static func clear() {
        SecItemDelete(item as CFDictionary)
    }
}
