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
                let controller = MacProtectionController()
                try controller.deploy(endpoint: arguments[1]) { false }
                try store.write(controller.state)
                print(controller.state)
            case "restore":
                guard arguments.count == 1 else { throw MacProtectionError.invalidTransition }
                let controller = MacProtectionController()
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
}
