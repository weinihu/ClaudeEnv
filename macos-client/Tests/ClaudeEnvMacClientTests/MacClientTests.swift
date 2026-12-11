import XCTest
@testable import ClaudeEnvMacClient

final class MacClientTests: XCTestCase {
    final class FakeCredentialStore: MacSocks5CredentialStore {
        var values: [String: Socks5Endpoint] = [:]
        var removeCalls: [String] = []

        func save(endpoint: Socks5Endpoint) throws -> String {
            let reference = "fixture-\(values.count + 1)"
            values[reference] = endpoint
            return reference
        }

        func load(reference: String) throws -> Socks5Endpoint {
            guard let endpoint = values[reference] else {
                throw MacCredentialStoreError.invalidReference
            }
            return endpoint
        }

        func remove(reference: String) throws {
            removeCalls.append(reference)
            values.removeValue(forKey: reference)
        }
    }

    final class FakeBackend: MacNetworkExtensionBackend {
        var installed: Socks5Endpoint?
        var installCalls = 0
        var removeCalls = 0
        var failInstall = false
        var failRemove = false

        func install(endpoint: Socks5Endpoint) throws {
            installed = endpoint
            installCalls += 1
            if failInstall { throw MacProtectionError.backendFailed("install failed") }
        }

        func remove() throws {
            removeCalls += 1
            if failRemove { throw MacProtectionError.backendFailed("remove failed") }
            installed = nil
        }
    }

    func testParsesAndRedactsSocks5Credentials() throws {
        let endpoint = try Socks5Endpoint.parse("socks5://user:p%40ss@[2001:db8::1]:50101")
        XCTAssertEqual(endpoint.host, "2001:db8::1")
        XCTAssertEqual(endpoint.port, 50101)
        XCTAssertEqual(endpoint.username, "user")
        XCTAssertEqual(endpoint.password, "p@ss")
        XCTAssertEqual(endpoint.redactedDescription, "socks5://[2001:db8::1]:50101")
    }

    func testNetworkExtensionConfigurationCarriesEndpointWithoutRedactingCredentials() throws {
        let endpoint = try Socks5Endpoint.parse("socks5://user:p%40ss@example.com:1080")
        let configuration = try MacNetworkExtensionConfiguration(
            endpoint: endpoint,
            providerBundleIdentifier: "com.example.ClaudeEnv.NetworkExtension",
            claudeBundleIdentifiers: ["com.anthropic.claude"],
            credentialReference: "fixture-reference",
            keychainAccessGroup: "TEAMID.com.example.ClaudeEnv.shared")

        XCTAssertEqual(configuration.providerBundleIdentifier, "com.example.ClaudeEnv.NetworkExtension")
        XCTAssertEqual(configuration.claudeBundleIdentifiers, ["com.anthropic.claude"])
        XCTAssertEqual(
            configuration.claudeDesignatedRequirements["com.anthropic.claude"],
            "anchor apple generic and identifier \"com.anthropic.claude\"")
        XCTAssertEqual(configuration.providerConfiguration["credentialReference"], "fixture-reference")
        XCTAssertEqual(configuration.providerConfiguration["keychainAccessGroup"], "TEAMID.com.example.ClaudeEnv.shared")
        XCTAssertEqual(configuration.keychainAccessGroup, "TEAMID.com.example.ClaudeEnv.shared")
        XCTAssertNil(configuration.providerConfiguration["username"])
        XCTAssertNil(configuration.providerConfiguration["password"])
        XCTAssertEqual(configuration.redactedEndpoint, "socks5://example.com:1080")
    }

    func testNetworkExtensionConfigurationRejectsEmptyCredentialReference() throws {
        let endpoint = try Socks5Endpoint.parse("socks5://example.com:1080")
        XCTAssertThrowsError(try MacNetworkExtensionConfiguration(
            endpoint: endpoint,
            providerBundleIdentifier: "com.example.ClaudeEnv.NetworkExtension",
            claudeBundleIdentifiers: ["com.anthropic.claude"],
            credentialReference: " ",
            keychainAccessGroup: "TEAMID.com.example.ClaudeEnv.shared"))
    }

    func testCredentialStoreRoundTripsAndDeletesEndpoint() throws {
        let store = FakeCredentialStore()
        let endpoint = try Socks5Endpoint.parse("socks5://user:p%40ss@example.com:1080")
        let reference = try store.save(endpoint: endpoint)

        XCTAssertEqual(try store.load(reference: reference), endpoint)
        try store.remove(reference: reference)
        XCTAssertEqual(store.removeCalls, [reference])
        XCTAssertThrowsError(try store.load(reference: reference))
    }

    func testNetworkExtensionConfigurationRejectsEmptyProviderIdentifier() throws {
        let endpoint = try Socks5Endpoint.parse("socks5://example.com:1080")
        XCTAssertThrowsError(try MacNetworkExtensionConfiguration(
            endpoint: endpoint,
            providerBundleIdentifier: " ",
            claudeBundleIdentifiers: [],
            credentialReference: "fixture-reference",
            keychainAccessGroup: "TEAMID.com.example.ClaudeEnv.shared"))
    }

    func testSocks5ProviderConnectRequestUsesDomainAndNetworkByteOrder() throws {
        let request = try MacSocks5ProviderProtocol.connectRequest(host: "claude.ai", port: 443)
        XCTAssertEqual(Array(request), [
            0x05, 0x01, 0x00, 0x03, 0x09,
            0x63, 0x6c, 0x61, 0x75, 0x64, 0x65, 0x2e, 0x61, 0x69,
            0x01, 0xbb
        ])
    }

    func testSocks5ProviderRejectsOversizedDomain() throws {
        XCTAssertThrowsError(try MacSocks5ProviderProtocol.connectRequest(
            host: String(repeating: "a", count: 256), port: 443))
    }

    func testHealthFailureNeverBecomesProtected() throws {
        let backend = FakeBackend()
        let controller = MacProtectionController(backend: backend)
        XCTAssertThrowsError(try controller.deploy(endpoint: "socks5://user:pass@example.com:1080") { false })
        XCTAssertEqual(controller.state, .tripped(reason: "health verification failed"))
        XCTAssertEqual(backend.removeCalls, 1)
    }

    func testHealthCheckErrorRemovesInstalledBackendBeforeFailing() throws {
        let backend = FakeBackend()
        let controller = MacProtectionController(backend: backend)

        XCTAssertThrowsError(try controller.deploy(endpoint: "socks5://example.com:1080") {
            throw MacProtectionError.backendFailed("health check failed")
        })
        XCTAssertEqual(backend.removeCalls, 1)
        XCTAssertNil(backend.installed)
        if case .failed(_) = controller.state { } else { XCTFail("health check errors must leave a failed state") }
    }

    func testInstallErrorAttemptsCleanupBeforeFailing() throws {
        let backend = FakeBackend()
        backend.failInstall = true
        let controller = MacProtectionController(backend: backend)

        XCTAssertThrowsError(try controller.deploy(endpoint: "socks5://example.com:1080") { true })
        XCTAssertEqual(backend.removeCalls, 1)
        XCTAssertNil(backend.installed)
        if case .failed(_) = controller.state { } else { XCTFail("install errors must leave a failed state") }
    }

    func testTripAndRestoreReturnToUnprotected() throws {
        let backend = FakeBackend()
        let controller = MacProtectionController(backend: backend)
        try controller.deploy(endpoint: "socks5://example.com:1080") { true }
        XCTAssertEqual(controller.state, .protected(endpoint: "socks5://example.com:1080"))
        try controller.trip(reason: "upstream unavailable")
        XCTAssertEqual(controller.state, .tripped(reason: "upstream unavailable"))
        try controller.restore()
        XCTAssertEqual(controller.state, .unprotected)
    }

    func testUnavailableNetworkExtensionFailsClosed() {
        let controller = MacProtectionController()
        XCTAssertThrowsError(try controller.deploy(endpoint: "socks5://example.com:1080") { true })
        if case .failed(_) = controller.state { } else { XCTFail("unavailable Network Extension must never report Protected") }
    }

    func testPersistentStateRoundTripsAndInterruptedStatesFailClosed() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let store = MacProtectionStateStore(url: directory.appendingPathComponent("state.json"))
        try store.write(.protected(endpoint: "socks5://example.com:1080"))
        XCTAssertEqual(try store.read(), .protected(endpoint: "socks5://example.com:1080"))
        try store.write(.provisioning)
        XCTAssertEqual(try store.read(), .failed(reason: "previous protection operation was interrupted"))
        try store.clear()
        XCTAssertEqual(try store.read(), .unprotected)
    }
}
