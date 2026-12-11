import Foundation

public enum MacSocks5ProviderProtocol {
    public static func connectRequest(host: String, port: Int) throws -> Data {
        guard !host.isEmpty, (1...65535).contains(port) else {
            throw MacProtectionError.invalidEndpoint("SOCKS5 destination is invalid")
        }
        let hostBytes = Array(host.utf8)
        guard hostBytes.count <= 255 else {
            throw MacProtectionError.invalidEndpoint("SOCKS5 destination host is too long")
        }

        if let address = ipv4Bytes(host) {
            return Data([0x05, 0x01, 0x00, 0x01]) + Data(address) + portBytes(port)
        }
        return Data([0x05, 0x01, 0x00, 0x03, UInt8(hostBytes.count)]) + Data(hostBytes) + portBytes(port)
    }

    public static func methodNegotiation(username: String?, password: String?) -> Data {
        if username != nil || password != nil { return Data([0x05, 0x02, 0x00, 0x02]) }
        return Data([0x05, 0x01, 0x00])
    }

    public static func userPasswordAuthentication(username: String, password: String) throws -> Data {
        let user = Array(username.utf8)
        let secret = Array(password.utf8)
        guard !user.isEmpty, !secret.isEmpty, user.count <= 255, secret.count <= 255 else {
            throw MacProtectionError.invalidEndpoint("SOCKS5 credentials are invalid")
        }
        return Data([0x01, UInt8(user.count)]) + Data(user) + Data([UInt8(secret.count)]) + Data(secret)
    }

    private static func portBytes(_ port: Int) -> Data {
        Data([UInt8((port >> 8) & 0xff), UInt8(port & 0xff)])
    }

    private static func ipv4Bytes(_ host: String) -> [UInt8]? {
        let parts = host.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var bytes = [UInt8]()
        for part in parts {
            guard let value = UInt8(part), String(value) == part else { return nil }
            bytes.append(value)
        }
        return bytes
    }
}
