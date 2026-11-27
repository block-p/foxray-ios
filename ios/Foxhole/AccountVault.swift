import Foundation
import Security

struct MozillaAccount: Codable {
    let email: String
    let uid: String
    let accessToken: String
}

enum AccountVault {
    private static let service = "com.diercohen.foxhole.mozilla-account"
    private static let account = "vpn-access-token"

    static func load() -> MozillaAccount? {
        var query = baseQuery()
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data else { return nil }
        return try? JSONDecoder().decode(MozillaAccount.self, from: data)
    }

    static func save(_ value: MozillaAccount) throws {
        let data = try JSONEncoder().encode(value)
        let query = baseQuery()
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            var insertion = query
            attributes.forEach { insertion[$0.key] = $0.value }
            let insertStatus = SecItemAdd(insertion as CFDictionary, nil)
            guard insertStatus == errSecSuccess else {
                throw NSError(domain: NSOSStatusErrorDomain, code: Int(insertStatus))
            }
        } else if status != errSecSuccess {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
        }
    }

    static func clear() {
        SecItemDelete(baseQuery() as CFDictionary)
    }

    private static func baseQuery() -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        if let group = Bundle.main.object(forInfoDictionaryKey: "FoxholeKeychainAccessGroup") as? String,
           !group.isEmpty {
            query[kSecAttrAccessGroup as String] = group
        }
        return query
    }
}
