import Foundation

public final class MacProtectionStateStore {
    private struct StoredState: Codable {
        let kind: String
        let value: String?
    }

    public let url: URL

    public init(url: URL? = nil) {
        if let url {
            self.url = url
        } else {
            let applicationSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
            self.url = applicationSupport.appendingPathComponent("ClaudeEnv/state.json", isDirectory: false)
        }
    }

    public func read() throws -> ProtectionState {
        guard FileManager.default.fileExists(atPath: url.path) else { return .unprotected }
        let data = try Data(contentsOf: url)
        let stored = try JSONDecoder().decode(StoredState.self, from: data)
        switch stored.kind {
        case "unprotected": return .unprotected
        case "protected":
            guard let endpoint = stored.value else { throw MacProtectionError.backendFailed("persisted state is invalid") }
            return .protected(endpoint: endpoint)
        case "tripped":
            return .tripped(reason: stored.value ?? "protection tripped")
        case "failed":
            return .failed(reason: stored.value ?? "protection failed")
        case "provisioning", "restoring":
            return .failed(reason: "previous protection operation was interrupted")
        default:
            throw MacProtectionError.backendFailed("persisted state is invalid")
        }
    }

    public func write(_ state: ProtectionState) throws {
        let stored: StoredState
        switch state {
        case .unprotected:
            stored = StoredState(kind: "unprotected", value: nil)
        case .protected(let endpoint):
            stored = StoredState(kind: "protected", value: endpoint)
        case .tripped(let reason):
            stored = StoredState(kind: "tripped", value: reason)
        case .failed(let reason):
            stored = StoredState(kind: "failed", value: reason)
        case .provisioning:
            stored = StoredState(kind: "provisioning", value: nil)
        case .restoring:
            stored = StoredState(kind: "restoring", value: nil)
        }
        let data = try JSONEncoder().encode(stored)
        let directory = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        try data.write(to: url, options: .atomic)
    }

    public func clear() throws {
        guard FileManager.default.fileExists(atPath: url.path) else { return }
        try FileManager.default.removeItem(at: url)
    }
}
