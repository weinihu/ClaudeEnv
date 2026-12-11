import Foundation

public enum MacProtectionError: Error, Equatable, Sendable {
    case invalidEndpoint(String)
    case invalidTransition
    case networkExtensionUnavailable
    case healthCheckFailed
    case backendFailed(String)
}

public enum ProtectionState: Equatable, Sendable {
    case unprotected
    case provisioning
    case protected(endpoint: String)
    case tripped(reason: String)
    case restoring
    case failed(reason: String)
}

public protocol MacNetworkExtensionBackend: AnyObject {
    func install(endpoint: Socks5Endpoint) throws
    func remove() throws
}

public final class UnavailableNetworkExtensionBackend: MacNetworkExtensionBackend {
    public init() {}

    public func install(endpoint: Socks5Endpoint) throws {
        throw MacProtectionError.networkExtensionUnavailable
    }

    public func remove() throws {
        throw MacProtectionError.networkExtensionUnavailable
    }
}

public final class MacProtectionController {
    private let operationLock = NSLock()
    private let lock = NSLock()
    private let backend: MacNetworkExtensionBackend
    private var currentState: ProtectionState = .unprotected

    public init(backend: MacNetworkExtensionBackend = UnavailableNetworkExtensionBackend()) {
        self.backend = backend
    }

    public var state: ProtectionState {
        lock.lock()
        defer { lock.unlock() }
        return currentState
    }

    public func deploy(endpoint rawEndpoint: String, healthCheck: () throws -> Bool) throws {
        operationLock.lock()
        defer { operationLock.unlock() }

        let endpoint = try Socks5Endpoint.parse(rawEndpoint)
        try beginProvisioning()
        do {
            do {
                try backend.install(endpoint: endpoint)
            } catch {
                recordInstallFailure(error)
                throw error
            }
            let healthy: Bool
            do {
                healthy = try healthCheck()
            } catch {
                try failAfterHealthCheckError(error)
                throw error
            }
            guard healthy else {
                try rollbackAfterFailedHealthCheck()
                throw MacProtectionError.healthCheckFailed
            }
            lock.lock()
            currentState = .protected(endpoint: endpoint.redactedDescription)
            lock.unlock()
        } catch {
            lock.lock()
            if case .provisioning = currentState {
                currentState = .failed(reason: String(describing: error))
            }
            lock.unlock()
            throw error
        }
    }

    public func trip(reason: String) throws {
        operationLock.lock()
        defer { operationLock.unlock() }

        lock.lock()
        let canTrip: Bool
        switch currentState {
        case .protected(_):
            canTrip = true
        default:
            canTrip = false
        }
        lock.unlock()
        guard canTrip else { throw MacProtectionError.invalidTransition }
        do {
            try backend.remove()
            lock.lock()
            currentState = .tripped(reason: reason)
            lock.unlock()
        } catch {
            lock.lock()
            currentState = .failed(reason: String(describing: error))
            lock.unlock()
            throw error
        }
    }

    public func restore() throws {
        operationLock.lock()
        defer { operationLock.unlock() }

        lock.lock()
        switch currentState {
        case .unprotected:
            lock.unlock()
            return
        case .restoring:
            lock.unlock()
            throw MacProtectionError.invalidTransition
        default:
            currentState = .restoring
            lock.unlock()
        }

        do {
            try backend.remove()
            lock.lock()
            currentState = .unprotected
            lock.unlock()
        } catch {
            lock.lock()
            currentState = .failed(reason: String(describing: error))
            lock.unlock()
            throw error
        }
    }

    public func restorePersistedState() throws {
        operationLock.lock()
        defer { operationLock.unlock() }

        do {
            try backend.remove()
            lock.lock()
            currentState = .unprotected
            lock.unlock()
        } catch {
            lock.lock()
            currentState = .failed(reason: String(describing: error))
            lock.unlock()
            throw error
        }
    }

    private func beginProvisioning() throws {
        lock.lock()
        defer { lock.unlock() }
        switch currentState {
        case .unprotected, .tripped(_):
            currentState = .provisioning
        default:
            throw MacProtectionError.invalidTransition
        }
    }

    private func rollbackAfterFailedHealthCheck() throws {
        do {
            try backend.remove()
            lock.lock()
            currentState = .tripped(reason: "health verification failed")
            lock.unlock()
        } catch {
            lock.lock()
            currentState = .failed(reason: String(describing: error))
            lock.unlock()
            throw error
        }
    }

    private func recordInstallFailure(_ installError: Error) {
        do {
            try backend.remove()
        } catch {
            lock.lock()
            currentState = .failed(reason: "install failed and cleanup failed: \(String(describing: error))")
            lock.unlock()
            return
        }
        lock.lock()
        currentState = .failed(reason: String(describing: installError))
        lock.unlock()
    }

    private func failAfterHealthCheckError(_ healthError: Error) throws {
        do {
            try backend.remove()
        } catch {
            lock.lock()
            currentState = .failed(reason: String(describing: error))
            lock.unlock()
            throw error
        }
        lock.lock()
        currentState = .failed(reason: String(describing: healthError))
        lock.unlock()
    }
}
