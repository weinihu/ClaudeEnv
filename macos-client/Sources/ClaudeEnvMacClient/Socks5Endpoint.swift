import Foundation

public struct Socks5Endpoint: Equatable, Sendable {
    public let host: String
    public let port: Int
    public let username: String?
    public let password: String?

    public init(host: String, port: Int, username: String? = nil, password: String? = nil) throws {
        guard !host.isEmpty, (1...65535).contains(port) else {
            throw MacProtectionError.invalidEndpoint("SOCKS5 host or port is invalid")
        }
        if let username, username.utf8.count > 255 || username.isEmpty {
            throw MacProtectionError.invalidEndpoint("SOCKS5 username is invalid")
        }
        if let password, password.utf8.count > 255 || password.isEmpty {
            throw MacProtectionError.invalidEndpoint("SOCKS5 password is invalid")
        }
        self.host = host
        self.port = port
        self.username = username
        self.password = password
    }

    public static func parse(_ raw: String) throws -> Socks5Endpoint {
        let value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let components = URLComponents(string: value),
              components.scheme?.lowercased() == "socks5",
              let host = components.host,
              let port = components.port,
              components.query == nil,
              components.fragment == nil,
              components.path.isEmpty || components.path == "/" else {
            throw MacProtectionError.invalidEndpoint("Expected socks5://host:port")
        }
        let normalizedHost = host.hasPrefix("[") && host.hasSuffix("]")
            ? String(host.dropFirst().dropLast())
            : host
        return try Socks5Endpoint(
            host: normalizedHost,
            port: port,
            username: components.user,
            password: components.password
        )
    }

    public var redactedDescription: String {
        let displayHost = host.contains(":") && !host.hasPrefix("[") ? "[\(host)]" : host
        return "socks5://\(displayHost):\(port)"
    }
}
