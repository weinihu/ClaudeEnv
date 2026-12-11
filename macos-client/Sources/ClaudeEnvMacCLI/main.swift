import ClaudeEnvMacClient
import Darwin
import Foundation

@main
struct ClaudeEnvMacCLI {
    static func main() {
        let arguments = Array(CommandLine.arguments.dropFirst())
        do {
            let store = MacProtectionStateStore()
            switch arguments.first {
            case "validate":
                guard arguments.count == 2 else { throw MacProtectionError.invalidEndpoint("Usage: validate socks5://host:port") }
                print(try Socks5Endpoint.parse(arguments[1]).redactedDescription)
            case "deploy":
                guard arguments.count == 2 else { throw MacProtectionError.invalidEndpoint("Usage: deploy socks5://host:port") }
                #if os(macOS)
                let backend = try makeSystemBackend()
                let controller = MacProtectionController(backend: backend)
                try controller.deploy(endpoint: arguments[1]) { try backend.healthCheck() }
                #else
                let controller = MacProtectionController()
                try controller.deploy(endpoint: arguments[1]) { false }
                #endif
                try store.write(controller.state)
                print(controller.state)
            case "restore":
                guard arguments.count == 1 else { throw MacProtectionError.invalidTransition }
                #if os(macOS)
                let controller = try makeSystemController()
                #else
                let controller = MacProtectionController()
                #endif
                try controller.restorePersistedState()
                try store.write(.unprotected)
                print(ProtectionState.unprotected)
            case "status":
                guard arguments.count == 1 else { throw MacProtectionError.invalidTransition }
                print(try store.read())
            default:
                throw MacProtectionError.invalidTransition
            }
        } catch {
            fputs("ClaudeEnv macOS client refused the operation: \(error)\n", stderr)
            Darwin.exit(1)
        }
    }

    #if os(macOS)
    private static func makeSystemController() throws -> MacProtectionController {
        return MacProtectionController(backend: try makeSystemBackend())
    }

    private static func makeSystemBackend() throws -> SystemNetworkExtensionBackend {
        guard let providerBundleIdentifier = ProcessInfo.processInfo.environment["CLAUDEENV_NETWORK_EXTENSION_BUNDLE_ID"],
              !providerBundleIdentifier.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              let rawClaudeBundleIdentifiers = ProcessInfo.processInfo.environment["CLAUDEENV_CLAUDE_BUNDLE_IDS"],
              let keychainAccessGroup = ProcessInfo.processInfo.environment["CLAUDEENV_KEYCHAIN_ACCESS_GROUP"],
              !keychainAccessGroup.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw MacProtectionError.backendFailed("Set CLAUDEENV_NETWORK_EXTENSION_BUNDLE_ID, CLAUDEENV_CLAUDE_BUNDLE_IDS, and CLAUDEENV_KEYCHAIN_ACCESS_GROUP before using the Network Extension")
        }
        let claudeBundleIdentifiers = rawClaudeBundleIdentifiers
            .split(separator: ",")
            .map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        var claudeDesignatedRequirements: [String: String] = [:]
        if let rawRequirements = ProcessInfo.processInfo.environment["CLAUDEENV_CLAUDE_REQUIREMENTS_JSON"] {
            guard let data = rawRequirements.data(using: .utf8),
                  let decoded = try? JSONSerialization.jsonObject(with: data) as? [String: String] else {
                throw MacProtectionError.backendFailed("CLAUDEENV_CLAUDE_REQUIREMENTS_JSON must be a JSON object")
            }
            claudeDesignatedRequirements = decoded
        }
        return SystemNetworkExtensionBackend(
            providerBundleIdentifier: providerBundleIdentifier,
            claudeBundleIdentifiers: claudeBundleIdentifiers,
            claudeDesignatedRequirements: claudeDesignatedRequirements,
            keychainAccessGroup: keychainAccessGroup)
    }
    #endif
}
