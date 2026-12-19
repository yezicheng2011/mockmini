#if canImport(Network)   // drives the Network.framework transport stack
import Foundation
import Dispatch

/// One TCP stream or one fixed-destination UDP association. Callbacks run on `queue`.
/// For UDP, every send/onData invocation is exactly one datagram, including empty datagrams.
/// `onReady` means the transport is connected and the request header has been queued;
/// it does not assert that the remote proxy accepted credentials or reached the destination.
/// VMess standard framing rejects empty UDP datagrams because they encode stream termination.
/// Trojan UDP rides inside its proxy stream, so it dials TCP like every non-Shadowsocks protocol.
/// The connection drives one ProxySession over the transport stack its TransportPlan describes.
final class ProxyConnection {
    var onReady: (() -> Void)?
    var onData: ((Data) -> Void)?
    var onError: ((Error) -> Void)?
    var onClose: (() -> Void)?

    private let node: ProxyNode
    private let host: String
    private let port: UInt16
    private let datagram: Bool
    private let queue: DispatchQueue
    private var transport: ByteTransport?
    private var session: ProxySession?
    private var plan: TransportPlan?
    private var started = false
    private var ready = false
    private var closed = false
    private var writeEnded = false
    private var finishPending = false
    private var pending = [Data]()
    private var pendingBytes = 0
    private var timeout: DispatchWorkItem?

    init(node: ProxyNode, destinationHost: String, destinationPort: UInt16,
         udp: Bool, queue: DispatchQueue) {
        self.node = node; host = destinationHost; port = destinationPort
        datagram = udp; self.queue = queue
    }

    func start() { queue.async { self.startOnQueue() } }
    func send(_ data: Data) { queue.async { self.sendOnQueue(data) } }
    func close() { queue.async { self.closeOnQueue() } }
    /// Preserve incoming responses after the local TCP peer sends FIN.
    func finishWriting() { queue.async { self.finishWritingOnQueue() } }
    func setReadEnabled(_ enabled: Bool) { queue.async { self.transport?.setReadEnabled(enabled) } }

    private func startOnQueue() {
        guard !started, !closed else { return }
        started = true
        do {
            try node.validate()
            guard port != 0 else { throw ProxyError.configuration("Missing destination port") }
            if datagram && node.udp != true { throw ProxyError.unsupported("UDP is disabled for this server") }
            let session = try Self.makeSession(node: node, host: host, port: port, udp: datagram)
            if node.isQUIC {
                try startQUIC(session: session)
                return
            }
            let plan = try TransportPlan.make(for: node, datagramSocket: datagram && session.usesDatagramSocket)
            let channel = try TransportStack.make(node: node, plan: plan, queue: queue)
            self.session = session; self.plan = plan; transport = channel
            channel.onReady = { [weak self] in self?.transportReady() }
            channel.onData = { [weak self] in self?.receive($0) }
            channel.onError = { [weak self] in self?.fail($0) }
            channel.onClose = { [weak self] in self?.transportClosed() }
            let deadline = DispatchWorkItem { [weak self] in self?.fail(ProxyError.timeout) }
            timeout = deadline
            // Outer budget covers IPv4-then-IPv6 failover for SS/WS endpoints.
            queue.asyncAfter(deadline: .now() + 28, execute: deadline)
            channel.start()
        } catch { fail(error) }
    }

    private var quic: QUICGroup?

    private func startQUIC(session: ProxySession) throws {
        let name = node.serverName?.isEmpty == false ? node.serverName! : node.server
        let hysteria = ["hysteria2", "hy2"].contains(node.type.lowercased())
        let group = try QUICGroup(server: node.server, port: node.port, serverName: name,
                                  alpn: hysteria ? ["h3"] : ["h3", "tuic"],
                                  datagram: true, queue: queue)
        quic = group
        self.session = session
        self.plan = TransportPlan(dial: .tcp, security: .systemTLS(serverName: name), framing: .raw)
        group.onFailure = { [weak self] in self?.fail($0) }
        let deadline = DispatchWorkItem { [weak self] in self?.fail(ProxyError.timeout) }
        timeout = deadline
        queue.asyncAfter(deadline: .now() + 28, execute: deadline)
        group.start()
        group.whenReady { [weak self] in
            guard let self else { return }
            do {
                if hysteria {
                    try self.authenticateHysteria(group)
                } else {
                    try self.authenticateTUIC(group)
                }
            } catch { self.fail(error) }
        }
    }

    private func authenticateHysteria(_ group: QUICGroup) throws {
        let control = try group.openStream(unidirectional: true)
        let encoder = try group.openStream(unidirectional: true)
        let decoder = try group.openStream(unidirectional: true)
        control.start(queue: queue); encoder.start(queue: queue); decoder.start(queue: queue)
        control.send(content: Data([0x00, 0x04, 0x00]), completion: .idempotent) // control stream + empty SETTINGS
        encoder.send(content: Data([0x02]), completion: .idempotent)
        decoder.send(content: Data([0x03]), completion: .idempotent)
        let request = try group.openStream(unidirectional: false)
        let transport = QUICStreamTransport(connection: request, queue: queue)
        var collected = Data()
        transport.onData = { [weak self] data in
            collected.append(data)
            guard let status = try? HTTP3Auth.status(from: collected) else { return }
            guard status == 233 else { self?.fail(ProxyError.authentication); return }
            self?.openQUICPayload(group)
        }
        transport.onError = { [weak self] in self?.fail($0) }
        self.transport = transport
        transport.onReady = {
            transport.send(HTTP3Auth.request(password: self.node.password ?? ""))
            transport.finishWriting()
        }
        transport.start()
    }

    private func authenticateTUIC(_ group: QUICGroup) throws {
        guard let uuid = UUID(uuidString: node.uuid ?? "") else { throw ProxyError.configuration("Invalid TUIC UUID") }
        var identity = uuid.uuid
        let uuidBytes = withUnsafeBytes(of: &identity) { Data($0) }
        let token = try group.exportSecret(label: uuidBytes, context: Data((node.password ?? "").utf8), length: 32)
        let auth = try group.openStream(unidirectional: true)
        auth.start(queue: queue)
        auth.send(content: Data([0x05, 0x00]) + uuidBytes + token, completion: .contentProcessed { _ in
            auth.cancel()
        })
        openQUICPayload(group)
    }

    private func openQUICPayload(_ group: QUICGroup) {
        do {
            if datagram {
                group.onDatagram = { [weak self] data in self?.receive(data) }
                transportReady()
                return
            }
            let stream = try group.openStream(unidirectional: false)
            let channel = QUICStreamTransport(connection: stream, queue: queue)
            transport = channel
            channel.onReady = { [weak self] in self?.transportReady() }
            channel.onData = { [weak self] in self?.receive($0) }
            channel.onError = { [weak self] in self?.fail($0) }
            channel.onClose = { [weak self] in self?.transportClosed() }
            channel.start()
        } catch { fail(error) }
    }

    /// Protocol layer for a node type that `ProxyNode.validate()` accepted.
    static func makeSession(node: ProxyNode, host: String, port: UInt16, udp: Bool) throws -> ProxySession {
        switch node.type.lowercased() {
        case "ss", "shadowsocks":
            guard let password = node.password, !password.isEmpty else {
                throw ProxyError.configuration("Shadowsocks requires a non-empty password")
            }
            if let method = Shadowsocks2022Method(name: node.cipher) {
                return try Shadowsocks2022Session(password: password, method: method, destinationHost: host,
                                                  destinationPort: port, udp: udp)
            }
            guard let method = ShadowsocksCipher(name: node.cipher) else {
                throw ProxyError.unsupported("Unsupported Shadowsocks cipher")
            }
            return try ShadowsocksSession(password: password, destinationHost: host,
                                          destinationPort: port, udp: udp, cipher: method)
        case "vless":
            return try VLESSSession(uuid: node.uuid ?? "", destinationHost: host,
                                    destinationPort: port, udp: udp, flow: node.flow)
        case "trojan":
            return try TrojanSession(password: node.password ?? "", destinationHost: host,
                                     destinationPort: port, udp: udp)
        case "vmess":
            return try VMessSession(uuid: node.uuid ?? "", alterId: node.alterId ?? 0,
                                    destinationHost: host, destinationPort: port, udp: udp,
                                    security: VMessSecurity(name: node.cipher) ?? .aes128gcm)
        case "socks", "socks5":
            return try SOCKS5Session(destinationHost: host, destinationPort: port,
                                     username: node.username, password: node.password, udp: udp)
        case "http", "https":
            return try HTTPConnectSession(destinationHost: host, destinationPort: port,
                                          username: node.username, password: node.password)
        case "anytls":
            return try AnyTLSSession(password: node.password ?? "", destinationHost: host,
                                     destinationPort: port, udp: udp)
        case "snell":
            return try SnellSession(password: node.password ?? "", destinationHost: host,
                                    destinationPort: port, udp: udp)
        case "hysteria2", "hy2":
            return try HysteriaSession(destinationHost: host, destinationPort: port, udp: udp)
        case "tuic":
            return try TUICSession(destinationHost: host, destinationPort: port, udp: udp)
        default: throw ProxyError.unsupported("Unsupported proxy protocol")
        }
    }

    private func transportReady() {
        guard !closed else { return }
        do {
            ready = true
            timeout?.cancel(); timeout = nil
            let waiting = pending; pending.removeAll(); pendingBytes = 0
            if node.isQUIC && datagram {
                if let opening = try session?.openingBytes() {
                    for chunk in try session?.encode(opening) ?? [] { quic?.sendDatagram(chunk) }
                }
                for packet in waiting { try transmit(packet) }
            } else if streamWrites {
                // Header and early data leave together: one TLS record / WebSocket frame
                // instead of one per queued write, and no header-only first segment.
                var chunks = [Data]()
                if let opening = try session?.openingBytes() { chunks.append(opening) }
                for packet in waiting { chunks += try session?.encode(packet) ?? [] }
                for write in StreamCoalescer.coalesce(chunks) { transport?.send(write) }
            } else {
                if let opening = try session?.openingBytes() { transport?.send(opening) }
                for packet in waiting { try transmit(packet) }
            }
            if finishPending { try finishTransportWriting() }
            onReady?()
        } catch { fail(error) }
    }

    private func sendOnQueue(_ data: Data) {
        guard !closed else { return }
        guard !writeEnded else { fail(ProxyError.closed); return }
        guard datagram || !data.isEmpty else { return }
        guard ready else {
            guard pending.count < 1024, pendingBytes + data.count <= 512 * 1024 else {
                fail(ProxyError.bufferLimit); return
            }
            pending.append(data); pendingBytes += data.count; return
        }
        do {
            if node.isQUIC && datagram {
                for chunk in try session?.encode(data) ?? [] { quic?.sendDatagram(chunk) }
            } else {
                try transmit(data)
            }
        } catch { fail(error) }
    }

    /// True when the transport is a byte stream (TCP, optionally TLS/WebSocket), so wire
    /// chunks may be merged into fewer writes. False for a UDP socket: one write, one datagram.
    private var streamWrites: Bool { plan?.dial == .tcp }

    private func transmit(_ data: Data) throws {
        let chunks = try session?.encode(data) ?? []
        if node.isQUIC && datagram {
            for chunk in chunks { quic?.sendDatagram(chunk) }
            return
        }
        for chunk in streamWrites ? StreamCoalescer.coalesce(chunks) : chunks { transport?.send(chunk) }
    }

    private func finishWritingOnQueue() {
        guard !closed, !writeEnded, !datagram else { return }
        writeEnded = true; finishPending = true
        guard ready else { return }
        do { try finishTransportWriting() } catch { fail(error) }
    }

    private func finishTransportWriting() throws {
        finishPending = false
        if let closing = try session?.closingBytes() { transport?.send(closing) }
        // RFC6455 has no independent write EOF. VMess's encrypted termination
        // packet closes that direction while the WebSocket remains available for replies;
        // Trojan over WebSocket has no such signal and keeps the write side open.
        if plan?.framingCarriesEOF == true { transport?.finishWriting() }
    }

    private func receive(_ data: Data) {
        guard !closed else { return }
        guard let session else { return }
        do {
            for chunk in try session.decode(data) { onData?(chunk) }
            if session.consumeDirectReadRequest() { transport?.enableDirectRead() }
            if session.remoteEnded { closeOnQueue() }
        } catch { fail(error) }
    }

    private func transportClosed() {
        guard !closed else { return }
        do {
            try session?.transportEnded()
            closeOnQueue()
        } catch { fail(error) }
    }

    private func fail(_ error: Error) {
        guard !closed else { return }
        onError?(error)
        closeOnQueue()
    }

    private func closeOnQueue() {
        guard !closed else { return }
        closed = true; ready = false
        timeout?.cancel(); timeout = nil
        pending.removeAll(); pendingBytes = 0
        transport?.close(); transport = nil
        quic?.cancel(); quic = nil
        onClose?()
    }
}
#endif
