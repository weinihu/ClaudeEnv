#if os(macOS)
import Foundation
import Network
import NetworkExtension

public final class ClaudeEnvAppProxyProvider: NEAppProxyProvider {
    private let relayQueue = DispatchQueue(label: "com.claudeenv.network-extension.relay")
    private var endpoint: Socks5Endpoint?
    private var relays: [UUID: ClaudeEnvTCPRelay] = [:]
    private var stopped = true

    override public func startProxy(options: [String: Any]?, completionHandler: @escaping (Error?) -> Void) {
        guard let protocolConfiguration = protocolConfiguration as? NETunnelProviderProtocol,
              let values = protocolConfiguration.providerConfiguration,
              let host = values["host"] as? String,
              let portText = values["port"] as? String,
              let port = Int(portText) else {
            completionHandler(ClaudeEnvProviderError.invalidConfiguration)
            return
        }
        do {
            endpoint = try Socks5Endpoint(
                host: host,
                port: port,
                username: values["username"] as? String,
                password: values["password"] as? String)
            stopped = false
            completionHandler(nil)
        } catch {
            completionHandler(error)
        }
    }

    override public func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        relayQueue.sync {
            stopped = true
            relays.values.forEach { $0.close(error: ClaudeEnvProviderError.providerStopped, notifyProvider: false) }
            relays.removeAll()
            endpoint = nil
        }
        completionHandler()
    }

    override public func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        guard let tcpFlow = flow as? NEAppProxyTCPFlow,
              let endpoint,
              !stopped,
              let destination = ClaudeEnvTCPRelay.destination(from: tcpFlow) else {
            return false
        }

        let id = UUID()
        let relay = ClaudeEnvTCPRelay(
            id: id,
            flow: tcpFlow,
            destination: destination,
            proxy: endpoint,
            queue: relayQueue,
            onFailure: { [weak self] error in self?.trip(error) },
            onClose: { [weak self] id in self?.relayQueue.async { self?.relays.removeValue(forKey: id) } })
        relayQueue.async {
            guard !self.stopped else { return }
            self.relays[id] = relay
            relay.start()
        }
        return true
    }

    private func trip(_ error: Error) {
        relayQueue.async { [weak self] in
            guard let self, !self.stopped else { return }
            self.stopped = true
            self.cancelProxyWithError(error)
            self.relays.values.forEach { $0.close(error: error, notifyProvider: false) }
            self.relays.removeAll()
        }
    }
}

private enum ClaudeEnvProviderError: Error {
    case invalidConfiguration
    case providerStopped
    case unsupportedFlow
    case upstreamFailed
    case socks5Failed
}

private final class ClaudeEnvTCPRelay {
    private let id: UUID
    private let flow: NEAppProxyTCPFlow
    private let destination: (host: String, port: Int)
    private let proxy: Socks5Endpoint
    private let queue: DispatchQueue
    private let onFailure: (Error) -> Void
    private let onClose: (UUID) -> Void
    private var connection: NWConnection?
    private var closed = false

    init(id: UUID, flow: NEAppProxyTCPFlow, destination: (host: String, port: Int),
         proxy: Socks5Endpoint, queue: DispatchQueue, onFailure: @escaping (Error) -> Void,
         onClose: @escaping (UUID) -> Void) {
        self.id = id
        self.flow = flow
        self.destination = destination
        self.proxy = proxy
        self.queue = queue
        self.onFailure = onFailure
        self.onClose = onClose
    }

    static func destination(from flow: NEAppProxyTCPFlow) -> (host: String, port: Int)? {
        guard let remoteEndpoint = flow.remoteEndpoint as? NWHostEndpoint,
              let number = Int(remoteEndpoint.port) else { return nil }
        let value = remoteEndpoint.hostname
        guard !value.isEmpty, (1...65535).contains(number) else { return nil }
        return (value, number)
    }

    func start() {
        let connection = NWConnection(
            host: NWEndpoint.Host(proxy.host),
            port: NWEndpoint.Port(rawValue: UInt16(proxy.port))!,
            using: .tcp)
        self.connection = connection
        connection.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                self.negotiate()
            case .failed, .cancelled:
                self.close(error: ClaudeEnvProviderError.upstreamFailed)
            default:
                break
            }
        }
        connection.start(queue: queue)
    }

    func close(error: Error?, notifyProvider: Bool = true) {
        guard !closed else { return }
        closed = true
        connection?.cancel()
        if notifyProvider, let error { onFailure(error) }
        flow.closeReadWithError(error)
        flow.closeWriteWithError(error)
        onClose(id)
    }

    private func negotiate() {
        let methods = MacSocks5ProviderProtocol.methodNegotiation(
            username: proxy.username, password: proxy.password)
        send(methods) { [weak self] error in
            guard let self else { return }
            if error != nil { self.close(error: ClaudeEnvProviderError.socks5Failed); return }
            self.receiveExact(2) { [weak self] data in
                guard let self else { return }
                guard let data, data.count == 2, data[0] == 0x05 else {
                    self.close(error: ClaudeEnvProviderError.socks5Failed)
                    return
                }
                switch data[1] {
                case 0x00:
                    self.connectDestination()
                case 0x02:
                    guard let username = self.proxy.username, let password = self.proxy.password else {
                        self.close(error: ClaudeEnvProviderError.socks5Failed)
                        return
                    }
                    do {
                        let auth = try MacSocks5ProviderProtocol.userPasswordAuthentication(
                            username: username, password: password)
                        self.send(auth) { [weak self] error in
                            guard let self else { return }
                            if error != nil { self.close(error: ClaudeEnvProviderError.socks5Failed); return }
                            self.receiveExact(2) { [weak self] response in
                                guard let self, let response, response.count == 2,
                                      response[1] == 0x00 else {
                                    self?.close(error: ClaudeEnvProviderError.socks5Failed)
                                    return
                                }
                                self.connectDestination()
                            }
                        }
                    } catch { close(error: ClaudeEnvProviderError.socks5Failed) }
                default:
                    self.close(error: ClaudeEnvProviderError.socks5Failed)
                }
            }
        }
    }

    private func connectDestination() {
        do {
            let request = try MacSocks5ProviderProtocol.connectRequest(
                host: destination.host, port: destination.port)
            send(request) { [weak self] error in
                guard let self else { return }
                if error != nil { self.close(error: ClaudeEnvProviderError.socks5Failed); return }
                self.receiveExact(4) { [weak self] response in
                    guard let self, let response, response.count == 4,
                          response[0] == 0x05, response[1] == 0x00 else {
                        self?.close(error: ClaudeEnvProviderError.socks5Failed)
                        return
                    }
                    self.consumeBoundAddress(response[3])
                }
            }
        } catch { close(error: ClaudeEnvProviderError.socks5Failed) }
    }

    private func consumeBoundAddress(_ type: UInt8) {
        let addressLength: Int
        switch type {
        case 0x01: addressLength = 4
        case 0x04: addressLength = 16
        case 0x03:
            receiveExact(1) { [weak self] length in
                guard let self, let length, length.count == 1 else {
                    self?.close(error: ClaudeEnvProviderError.socks5Failed)
                    return
                }
                self.receiveExact(Int(length[0]) + 2) { [weak self] _ in
                    guard let self else { return }
                    self.openFlow()
                }
            }
            return
        default:
            close(error: ClaudeEnvProviderError.socks5Failed)
            return
        }
        receiveExact(addressLength + 2) { [weak self] _ in self?.openFlow() }
    }

    private func openFlow() {
        flow.open(withLocalEndpoint: nil) { [weak self] error in
            guard let self else { return }
            if error != nil { self.close(error: error); return }
            self.copyFromFlow()
            self.copyFromProxy()
        }
    }

    private func copyFromFlow() {
        flow.readData { [weak self] data, error in
            guard let self else { return }
            guard let data, !data.isEmpty, error == nil else {
                self.close(error: error)
                return
            }
            self.connection?.send(content: data, completion: .contentProcessed { [weak self] error in
                guard let self else { return }
                if error != nil { self.close(error: error); return }
                self.copyFromFlow()
            })
        }
    }

    private func copyFromProxy() {
        connection?.receive(minimumIncompleteLength: 1, maximumLength: 16 * 1024) { [weak self] data, _, complete, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                self.flow.write(data) { [weak self] error in
                    guard let self else { return }
                    if error != nil { self.close(error: error); return }
                    if complete { self.close(error: nil) } else { self.copyFromProxy() }
                }
            } else if complete || error != nil {
                self.close(error: error)
            } else {
                self.copyFromProxy()
            }
        }
    }

    private func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        connection?.send(content: data, completion: .contentProcessed(completion))
    }

    private func receiveExact(_ count: Int, completion: @escaping (Data?) -> Void) {
        guard count > 0 else { completion(Data()); return }
        var buffer = Data()
        func receiveNext() {
            connection?.receive(minimumIncompleteLength: 1, maximumLength: count - buffer.count) { [weak self] data, _, complete, error in
                guard let self else { return }
                if let data { buffer.append(data) }
                if error != nil { completion(nil); return }
                if buffer.count >= count { completion(buffer); return }
                if complete { completion(nil); return }
                receiveNext()
            }
        }
        receiveNext()
    }
}
#endif
