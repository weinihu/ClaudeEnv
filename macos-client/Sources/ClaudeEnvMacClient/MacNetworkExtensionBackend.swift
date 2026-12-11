import Foundation

public struct MacNetworkExtensionConfiguration: Equatable, Sendable {
    public let providerBundleIdentifier: String
    public let claudeBundleIdentifiers: [String]
    public let claudeDesignatedRequirements: [String: String]
    public let providerConfiguration: [String: String]
    public let redactedEndpoint: String

    public init(endpoint: Socks5Endpoint, providerBundleIdentifier: String,
                claudeBundleIdentifiers: [String],
                claudeDesignatedRequirements: [String: String] = [:]) throws {
        let provider = providerBundleIdentifier.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !provider.isEmpty else {
            throw MacProtectionError.backendFailed("Network Extension bundle identifier is required")
        }
        let applications = claudeBundleIdentifiers
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        guard !applications.isEmpty else {
            throw MacProtectionError.backendFailed("At least one Claude application bundle identifier is required")
        }

        var values: [String: String] = [
            "host": endpoint.host,
            "port": String(endpoint.port),
            "redactedEndpoint": endpoint.redactedDescription
        ]
        if let username = endpoint.username { values["username"] = username }
        if let password = endpoint.password { values["password"] = password }

        self.providerBundleIdentifier = provider
        self.claudeBundleIdentifiers = applications
        self.claudeDesignatedRequirements = Dictionary(uniqueKeysWithValues: applications.map { identifier in
            let requirement = claudeDesignatedRequirements[identifier]
                ?? "anchor apple generic and identifier \"\(identifier)\""
            return (identifier, requirement)
        })
        self.providerConfiguration = values
        self.redactedEndpoint = endpoint.redactedDescription
    }
}

#if os(macOS)
import NetworkExtension

public final class SystemNetworkExtensionBackend: MacNetworkExtensionBackend {
    private let providerBundleIdentifier: String
    private let claudeBundleIdentifiers: [String]
    private let claudeDesignatedRequirements: [String: String]
    private let operationTimeout: DispatchTimeInterval

    public init(providerBundleIdentifier: String, claudeBundleIdentifiers: [String],
                claudeDesignatedRequirements: [String: String] = [:],
                operationTimeout: DispatchTimeInterval = .seconds(15)) {
        self.providerBundleIdentifier = providerBundleIdentifier
        self.claudeBundleIdentifiers = claudeBundleIdentifiers
        self.claudeDesignatedRequirements = claudeDesignatedRequirements
        self.operationTimeout = operationTimeout
    }

    public func install(endpoint: Socks5Endpoint) throws {
        let configuration = try MacNetworkExtensionConfiguration(
            endpoint: endpoint,
            providerBundleIdentifier: providerBundleIdentifier,
            claudeBundleIdentifiers: claudeBundleIdentifiers,
            claudeDesignatedRequirements: claudeDesignatedRequirements)
        guard let manager = try loadManager(createIfMissing: true) else {
            throw MacProtectionError.backendFailed("Network Extension manager could not be created")
        }
        let tunnel = NETunnelProviderProtocol()
        tunnel.providerBundleIdentifier = configuration.providerBundleIdentifier
        tunnel.serverAddress = configuration.redactedEndpoint
        tunnel.providerConfiguration = configuration.providerConfiguration
        manager.protocolConfiguration = tunnel
        manager.localizedDescription = "ClaudeEnv protected Claude traffic"
        manager.appRules = configuration.claudeBundleIdentifiers.map { identifier in
            NEAppRule(
                signingIdentifier: identifier,
                designatedRequirement: configuration.claudeDesignatedRequirements[identifier]!)
        }
        manager.isEnabled = true

        try save(manager)
        do {
            try manager.connection.startVPNTunnel()
        } catch {
            try? remove(manager)
            throw MacProtectionError.backendFailed("Network Extension could not start: \(error)")
        }
    }

    public func remove() throws {
        guard let manager = try loadManager(createIfMissing: false) else { return }
        try remove(manager)
    }

    public func healthCheck() throws -> Bool {
        guard let manager = try loadManager(createIfMissing: false) else { return false }
        let deadline = Date().addingTimeInterval(15)
        while Date() < deadline {
            switch manager.connection.status {
            case .connected:
                return true
            case .invalid, .disconnected, .disconnecting:
                return false
            default:
                Thread.sleep(forTimeInterval: 0.1)
            }
        }
        return manager.connection.status == .connected
    }

    private func loadManager(createIfMissing: Bool) throws -> NETunnelProviderManager? {
        let managers: [NETunnelProviderManager] = try waitForResult { completion in
            NETunnelProviderManager.loadAllFromPreferences { values, error in
                completion(values ?? [], error)
            }
        }
        if let manager = managers.first(where: { manager in
            guard let tunnel = manager.protocolConfiguration as? NETunnelProviderProtocol else { return false }
            return tunnel.providerBundleIdentifier == providerBundleIdentifier
        }) { return manager }
        return createIfMissing ? NETunnelProviderManager.forPerAppVPN() : nil
    }

    private func save(_ manager: NETunnelProviderManager) throws {
        try waitForVoid { completion in
            manager.saveToPreferences { error in completion(error) }
        }
    }

    private func remove(_ manager: NETunnelProviderManager) throws {
        manager.connection.stopVPNTunnel()
        try waitForVoid { completion in
            manager.removeFromPreferences { error in completion(error) }
        }
    }

    private func waitForVoid(_ operation: (@escaping (Error?) -> Void) -> Void) throws {
        var failure: Error?
        let semaphore = DispatchSemaphore(value: 0)
        operation { error in
            failure = error
            semaphore.signal()
        }
        guard semaphore.wait(timeout: .now() + operationTimeout) == .success else {
            throw MacProtectionError.backendFailed("Network Extension operation timed out")
        }
        if let failure { throw MacProtectionError.backendFailed(String(describing: failure)) }
    }

    private func waitForResult<T>(_ operation: (@escaping (T, Error?) -> Void) -> Void) throws -> T {
        var result: T?
        var failure: Error?
        let semaphore = DispatchSemaphore(value: 0)
        operation { value, error in
            result = value
            failure = error
            semaphore.signal()
        }
        guard semaphore.wait(timeout: .now() + operationTimeout) == .success else {
            throw MacProtectionError.backendFailed("Network Extension operation timed out")
        }
        if let failure { throw MacProtectionError.backendFailed(String(describing: failure)) }
        guard let result else { throw MacProtectionError.backendFailed("Network Extension returned no manager") }
        return result
    }
}
#endif
