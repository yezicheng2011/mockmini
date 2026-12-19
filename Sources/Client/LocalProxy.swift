import Foundation
import Network

/// Local mixed proxy: SOCKS5 and HTTP CONNECT on one loopback port.
/// Each accepted TCP flow is dialed through the selected MockMini node.
final class LocalProxy {
    static let port: UInt16 = 17890

    private let queue = DispatchQueue(label: "mockmini.local-proxy")
    private var listener: NWListener?
    private var node: ProxyNode?
    private var sessions = [ObjectIdentifier: Relay]()
    private var blocking = false
    let traffic = TrafficMeter()
    var onStatus: ((String) -> Void)?
    var onFailure: ((String) -> Void)?

    func start(node: ProxyNode) throws {
        try node.validate()
        stop()
        blocking = false
        traffic.reset()
        self.node = node
        let parameters = NWParameters.tcp
        parameters.requiredInterfaceType = .loopback
        parameters.allowLocalEndpointReuse = true
        guard let nwPort = NWEndpoint.Port(rawValue: Self.port) else {
            throw ProxyError.configuration("Invalid local proxy port")
        }
        let listener = try NWListener(using: parameters, on: nwPort)
        listener.newConnectionHandler = { [weak self] connection in
            self?.accept(connection)
        }
        listener.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready:
                self?.onStatus?("本地代理已启动 127.0.0.1:\(Self.port)")
            case .failed(let error):
                let message = "本地代理失败：\(error.localizedDescription)"
                self?.onStatus?(message)
                self?.onFailure?(message)
            default:
                break
            }
        }
        listener.start(queue: queue)
        self.listener = listener
    }

    func stop() {
        listener?.cancel()
        listener = nil
        for relay in sessions.values { relay.close() }
        sessions.removeAll()
        node = nil
        blocking = false
    }

    /// Drop every current flow and refuse new ones. The listener stays up so system proxy
    /// settings still point at a closed door instead of falling back to a direct connection.
    func block() {
        queue.async {
            self.blocking = true
            for relay in self.sessions.values { relay.close() }
            self.sessions.removeAll()
        }
    }

    private func accept(_ connection: NWConnection) {
        guard let node, !blocking else { connection.cancel(); return }
        let relay = Relay(client: connection, node: node, queue: queue, traffic: traffic)
        sessions[ObjectIdentifier(relay)] = relay
        relay.onClose = { [weak self, weak relay] in
            guard let relay else { return }
            self?.sessions.removeValue(forKey: ObjectIdentifier(relay))
        }
        relay.start()
    }
}

private final class Relay {
    private let client: NWConnection
    private let node: ProxyNode
    private let queue: DispatchQueue
    private let traffic: TrafficMeter
    private var buffer = Data()
    private var proxy: ProxyConnection?
    private var handedOff = false
    private var socksGreetingDone = false
    var onClose: (() -> Void)?

    init(client: NWConnection, node: ProxyNode, queue: DispatchQueue, traffic: TrafficMeter) {
        self.client = client
        self.node = node
        self.queue = queue
        self.traffic = traffic
    }

    func start() {
        client.stateUpdateHandler = { [weak self] state in
            if case .failed = state { self?.close() }
            if case .cancelled = state { self?.close() }
        }
        client.start(queue: queue)
        readHandshake()
    }

    func close() {
        proxy?.close()
        proxy = nil
        client.cancel()
        onClose?()
        onClose = nil
    }

    private func readHandshake() {
        client.receive(minimumIncompleteLength: 1, maximumLength: 16_384) { [weak self] data, _, done, error in
            guard let self else { return }
            if let data { self.buffer.append(data) }
            if error != nil || (done && self.buffer.isEmpty) { self.close(); return }
            do {
                if try self.consumeHandshake() { return }
            } catch {
                self.close(); return
            }
            if done { self.close(); return }
            self.readHandshake()
        }
    }

    private func consumeHandshake() throws -> Bool {
        guard let first = buffer.first else { return false }
        if first == 0x05 { return try socksHandshake() }
        return try httpHandshake()
    }

    private func socksHandshake() throws -> Bool {
        var bytes = [UInt8](buffer)
        if !socksGreetingDone {
            guard bytes.count >= 2 else { return false }
            let methodCount = Int(bytes[1])
            guard bytes.count >= 2 + methodCount else { return false }
            buffer.removeFirst(2 + methodCount)
            socksGreetingDone = true
            client.send(content: Data([0x05, 0x00]), completion: .contentProcessed { _ in })
            bytes = [UInt8](buffer)
            if bytes.isEmpty { return false }
        }
        guard bytes.count >= 4 else { return false }
        guard bytes[0] == 0x05, bytes[1] == 0x01 else {
            client.send(content: Data([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]), completion: .contentProcessed { _ in })
            throw ProxyError.unsupported("Only SOCKS5 CONNECT is supported")
        }
        let parsed = try socksAddress(bytes, start: 3)
        guard let parsed else { return false }
        buffer.removeAll()
        handedOff = true
        dial(host: parsed.host, port: parsed.port) { [weak self] ok in
            guard let self else { return }
            let reply = Data([0x05, ok ? 0x00 : 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            self.client.send(content: reply, completion: .contentProcessed { _ in
                if ok { self.pumpClient() } else { self.close() }
            })
        }
        return true
    }

    private func socksAddress(_ bytes: [UInt8], start: Int) throws -> (host: String, port: UInt16)? {
        guard bytes.count > start else { return nil }
        switch bytes[start] {
        case 0x01:
            guard bytes.count >= start + 7 else { return nil }
            let host = "\(bytes[start+1]).\(bytes[start+2]).\(bytes[start+3]).\(bytes[start+4])"
            let port = UInt16(bytes[start+5]) << 8 | UInt16(bytes[start+6])
            return (host, port)
        case 0x03:
            guard bytes.count >= start + 2 else { return nil }
            let length = Int(bytes[start+1])
            guard bytes.count >= start + 2 + length + 2 else { return nil }
            let host = String(decoding: bytes[(start+2)..<(start+2+length)], as: UTF8.self)
            let portIndex = start + 2 + length
            let port = UInt16(bytes[portIndex]) << 8 | UInt16(bytes[portIndex+1])
            return (host, port)
        case 0x04:
            guard bytes.count >= start + 19 else { return nil }
            var parts = [String]()
            for index in 0..<8 {
                let value = UInt16(bytes[start+1+index*2]) << 8 | UInt16(bytes[start+2+index*2])
                parts.append(String(value, radix: 16))
            }
            let port = UInt16(bytes[start+17]) << 8 | UInt16(bytes[start+18])
            return (parts.joined(separator: ":"), port)
        default:
            throw ProxyError.malformed("Unsupported SOCKS address")
        }
    }

    private func httpHandshake() throws -> Bool {
        guard let text = String(data: buffer, encoding: .utf8), let range = text.range(of: "\r\n\r\n") else {
            if buffer.count > 65_536 { throw ProxyError.bufferLimit }
            return false
        }
        let header = String(text[..<range.lowerBound])
        let lines = header.split(separator: "\r\n", omittingEmptySubsequences: false)
        guard let request = lines.first else { throw ProxyError.malformed("Empty HTTP request") }
        let parts = request.split(separator: " ")
        guard parts.count >= 2 else { throw ProxyError.malformed("Invalid HTTP request") }
        let method = parts[0].uppercased()
        let target = String(parts[1])
        let leftover = Data(text[range.upperBound...].utf8)
        buffer.removeAll()
        if method == "CONNECT" {
            let (host, port) = try splitHostPort(target, defaultPort: 443)
            handedOff = true
            dial(host: host, port: port) { [weak self] ok in
                guard let self else { return }
                let reply = ok ? "HTTP/1.1 200 Connection Established\r\n\r\n" : "HTTP/1.1 502 Bad Gateway\r\n\r\n"
                self.client.send(content: Data(reply.utf8), completion: .contentProcessed { _ in
                    if ok {
                        if !leftover.isEmpty {
                            self.traffic.addUpload(leftover.count)
                            self.proxy?.send(leftover)
                        }
                        self.pumpClient()
                    } else {
                        self.close()
                    }
                })
            }
            return true
        }
        // Absolute-form HTTP proxy request: GET http://host/path HTTP/1.1
        guard let url = URL(string: target), let host = url.host else {
            client.send(content: Data("HTTP/1.1 400 Bad Request\r\n\r\n".utf8), completion: .contentProcessed { _ in })
            throw ProxyError.malformed("HTTP proxy request needs an absolute URL or CONNECT")
        }
        let port = UInt16(url.port ?? 80)
        var path = url.path.isEmpty ? "/" : url.path
        if let query = url.query { path += "?\(query)" }
        var rebuilt = "\(method) \(path) HTTP/1.1\r\n"
        for line in lines.dropFirst() {
            let lower = line.lowercased()
            if lower.hasPrefix("proxy-connection:") || lower.hasPrefix("connection:") { continue }
            rebuilt += line + "\r\n"
        }
        rebuilt += "Connection: close\r\n\r\n"
        var outbound = Data(rebuilt.utf8)
        outbound.append(leftover)
        handedOff = true
        dial(host: host, port: port) { [weak self] ok in
            guard let self else { return }
            if ok {
                self.traffic.addUpload(outbound.count)
                self.proxy?.send(outbound)
                self.pumpClient()
            } else {
                self.client.send(content: Data("HTTP/1.1 502 Bad Gateway\r\n\r\n".utf8), completion: .contentProcessed { _ in })
                self.close()
            }
        }
        return true
    }

    private func splitHostPort(_ text: String, defaultPort: UInt16) throws -> (String, UInt16) {
        if text.hasPrefix("["), let end = text.firstIndex(of: "]") {
            let host = String(text[text.index(after: text.startIndex)..<end])
            let rest = text[text.index(after: end)...]
            let port = rest.hasPrefix(":") ? UInt16(rest.dropFirst()) ?? defaultPort : defaultPort
            return (host, port)
        }
        if let colon = text.lastIndex(of: ":"), let port = UInt16(text[text.index(after: colon)...]) {
            return (String(text[..<colon]), port)
        }
        return (text, defaultPort)
    }

    private func dial(host: String, port: UInt16, completion: @escaping (Bool) -> Void) {
        var selected = node
        if selected.udp == nil { selected.udp = true }
        let connection = ProxyConnection(node: selected, destinationHost: host, destinationPort: port, udp: false, queue: queue)
        proxy = connection
        connection.onReady = { completion(true) }
        connection.onError = { _ in completion(false) }
        connection.onData = { [weak self] data in
            self?.traffic.addDownload(data.count)
            self?.client.send(content: data, completion: .contentProcessed { _ in })
        }
        connection.onClose = { [weak self] in self?.close() }
        connection.start()
    }

    private func pumpClient() {
        client.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { [weak self] data, _, done, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                self.traffic.addUpload(data.count)
                self.proxy?.send(data)
            }
            if done {
                self.proxy?.finishWriting()
                return
            }
            if error != nil { self.close(); return }
            self.pumpClient()
        }
    }
}
