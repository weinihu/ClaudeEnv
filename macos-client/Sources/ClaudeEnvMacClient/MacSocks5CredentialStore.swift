import Foundation

public protocol MacSocks5CredentialStore: AnyObject {
    func save(endpoint: Socks5Endpoint) throws -> String
    func load(reference: String) throws -> Socks5Endpoint
    func remove(reference: String) throws
}

public enum MacCredentialStoreError: Error, Equatable, Sendable {
    case invalidReference
    case unavailable
    case failed(String)
}

#if os(macOS)
import Security

public final class MacKeychainCredentialStore: MacSocks5CredentialStore {
    private struct StoredEndpoint: Codable {
        let host: String
        let port: Int
        let username: String?
        let password: String?
    }

    private let service: String
    private let accessGroup: String?

    public init(service: String = "com.claudeenv.socks5", accessGroup: String? = nil) {
        self.service = service
        self.accessGroup = accessGroup
    }

    public func save(endpoint: Socks5Endpoint) throws -> String {
        let reference = UUID().uuidString
        let stored = StoredEndpoint(
            host: endpoint.host,
            port: endpoint.port,
            username: endpoint.username,
            password: endpoint.password)
        let data: Data
        do {
            data = try JSONEncoder().encode(stored)
        } catch {
            throw MacCredentialStoreError.failed("Could not encode SOCKS5 credentials")
        }

        var attributes = baseAttributes(reference: reference)
        attributes[kSecValueData as String] = data
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
        let status = SecItemAdd(attributes as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw MacCredentialStoreError.failed("Keychain save failed: \(status)")
        }
        return reference
    }

    public func load(reference: String) throws -> Socks5Endpoint {
        guard isValidReference(reference) else { throw MacCredentialStoreError.invalidReference }
        var query = baseAttributes(reference: reference)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess else {
            if status == errSecItemNotFound { throw MacCredentialStoreError.invalidReference }
            throw MacCredentialStoreError.failed("Keychain load failed: \(status)")
        }
        guard let data = result as? Data else {
            throw MacCredentialStoreError.failed("Keychain returned invalid data")
        }
        do {
            let stored = try JSONDecoder().decode(StoredEndpoint.self, from: data)
            return try Socks5Endpoint(
                host: stored.host,
                port: stored.port,
                username: stored.username,
                password: stored.password)
        } catch {
            throw MacCredentialStoreError.failed("Keychain credential data is invalid")
        }
    }

    public func remove(reference: String) throws {
        guard isValidReference(reference) else { throw MacCredentialStoreError.invalidReference }
        let status = SecItemDelete(baseAttributes(reference: reference) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw MacCredentialStoreError.failed("Keychain removal failed: \(status)")
        }
    }

    private func baseAttributes(reference: String) -> [String: Any] {
        var attributes: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: reference
        ]
        if let accessGroup { attributes[kSecAttrAccessGroup as String] = accessGroup }
        return attributes
    }

    private func isValidReference(_ reference: String) -> Bool {
        !reference.isEmpty && reference.utf8.count <= 128 &&
            reference.unicodeScalars.allSatisfy {
                !$0.properties.isWhitespace && $0.value >= 0x20 && $0.value != 0x7f
            }
    }
}
#endif
