import Foundation
import Security

internal protocol ALEFIDRefreshCredentialStore: Sendable {
    func load() throws -> String?
    func save(_ credential: String) throws
    func delete() throws
}

public struct ALEFIDKeychainRefreshCredentialStore: ALEFIDRefreshCredentialStore, Sendable {
    private let service: String
    private let accessGroup: String?
    private let account = "refresh-token"

    public init(service: String, accessGroup: String? = nil) {
        self.service = service
        self.accessGroup = accessGroup
    }

    public func load() throws -> String? {
        var query = baseQuery()
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw ALEFIDError.keychain(status: status)
        }
        guard let data = result as? Data, let credential = String(data: data, encoding: .utf8) else {
            throw ALEFIDError.keychain(status: errSecDecode)
        }
        return credential
    }

    public func save(_ credential: String) throws {
        let data = Data(credential.utf8)
        var query = baseQuery()
        let updateStatus = SecItemUpdate(
            query as CFDictionary,
            [
                kSecValueData as String: data,
                kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            ] as CFDictionary
        )
        if updateStatus == errSecSuccess {
            return
        }
        guard updateStatus == errSecItemNotFound else {
            throw ALEFIDError.keychain(status: updateStatus)
        }

        query[kSecValueData as String] = data
        query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let addStatus = SecItemAdd(query as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            throw ALEFIDError.keychain(status: addStatus)
        }
    }

    public func delete() throws {
        let status = SecItemDelete(baseQuery() as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw ALEFIDError.keychain(status: status)
        }
    }

    private func baseQuery() -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: false
        ]
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        return query
    }
}
