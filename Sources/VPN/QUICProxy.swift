#if canImport(Network)
import Foundation
import Network
import Security
import Dispatch

// QUIC sessions for Hysteria 2 and TUIC v5. Network.framework owns the QUIC connection;
// this file opens the streams and datagrams those protocols need.
enum QUICVarint {
    static func encode(_ value: UInt64) -> Data {
        if value < 64 { return Data([UInt8(value)]) }
        if value < 16_384 { return Data([0x40 | UInt8(value >> 8), UInt8(value & 0xff)]) }
        if value < 1_073_741_824 {
            return Data([0x80 | UInt8(value >> 24), UInt8((value >> 16) & 0xff), UInt8((value >> 8) & 0xff), UInt8(value & 0xff)])
        }
        var out = Data([0xc0 | UInt8(value >> 56)])
        for shift in stride(from: 48, through: 0, by: -8) { out.append(UInt8((value >> shift) & 0xff)) }
        return out
    }

    static func decode(_ bytes: [UInt8], _ index: inout Int) throws -> UInt64 {
        guard index < bytes.count else { throw ProxyError.malformed("Truncated QUIC varint") }
        let first = bytes[index]
        let length = 1 << Int(first >> 6)
        guard index + length <= bytes.count else { throw ProxyError.malformed("Truncated QUIC varint") }
        var value = UInt64(first & 0x3f)
        for offset in 1..<length { value = (value << 8) | UInt64(bytes[index + offset]) }
        index += length
        return value
    }
}

final class QUICGroup {
    let queue: DispatchQueue
    private let group: NWConnectionGroup
    private var ready = false
    private var waiters = [() -> Void]()
    var onDatagram: ((Data) -> Void)?
    var onFailure: ((Error) -> Void)?

    init(server: String, port: UInt16, serverName: String, alpn: [String], datagram: Bool, queue: DispatchQueue) throws {
        self.queue = queue
        let options = NWProtocolQUIC.Options(alpn: alpn)
        options.direction = .bidirectional
        options.idleTimeout = 30_000
        if datagram {
            options.isDatagram = true
            options.maxDatagramFrameSize = 1200
        }
        sec_protocol_options_set_tls_server_name(options.securityProtocolOptions, serverName)
        sec_protocol_options_set_verify_block(options.securityProtocolOptions, { _, trust, complete in
            let secTrust = sec_trust_copy_ref(trust).takeRetainedValue()
            let policy = SecPolicyCreateSSL(true, serverName as CFString)
            guard SecTrustSetPolicies(secTrust, policy) == errSecSuccess else { complete(false); return }
            complete(SecTrustEvaluateWithError(secTrust, nil))
        }, queue)
        let parameters = NWParameters(quic: options)
        parameters.preferNoProxies = true
        guard let nwPort = NWEndpoint.Port(rawValue: port) else { throw ProxyError.configuration("Invalid proxy port") }
        group = NWConnectionGroup(with: NWMultiplexGroup(to: .hostPort(host: NWEndpoint.Host(server), port: nwPort)), using: parameters)
    }

    func start() {
        group.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                self.ready = true
                let pending = self.waiters
                self.waiters.removeAll()
                pending.forEach { $0() }
            case .failed(let error):
                self.onFailure?(error)
            default: break
            }
        }
        group.setReceiveHandler { [weak self] _, content, _ in
            if let content { self?.onDatagram?(content) }
        }
        group.start(queue: queue)
    }

    func whenReady(_ body: @escaping () -> Void) {
        if ready { body() } else { waiters.append(body) }
    }

    func openStream(unidirectional: Bool) throws -> NWConnection {
        let options = NWProtocolQUIC.Options()
        options.direction = unidirectional ? .unidirectional : .bidirectional
        guard let connection = NWConnection(from: group, to: nil, using: options) else {
            throw ProxyError.dial("Could not open a QUIC stream")
        }
        return connection
    }

    func sendDatagram(_ data: Data) {
        group.send(content: data, completion: { _ in })
    }

    func exportSecret(label: Data, context: Data, length: Int) throws -> Data {
        guard let metadata = group.metadata(definition: NWProtocolQUIC.definition) as? NWProtocolQUIC.Metadata else {
            throw ProxyError.authentication
        }
        let secret: dispatch_data_t? = label.withUnsafeBytes { labelBytes in
            context.withUnsafeBytes { contextBytes in
                sec_protocol_metadata_create_secret_with_context(
                    metadata.securityProtocolMetadata,
                    label.count,
                    labelBytes.bindMemory(to: CChar.self).baseAddress!,
                    context.count,
                    contextBytes.bindMemory(to: UInt8.self).baseAddress!,
                    length
                )
            }
        }
        guard let secret else { throw ProxyError.authentication }
        var exported = Data()
        (secret as DispatchData).enumerateBytes { buffer, _, _ in
            exported.append(contentsOf: buffer)
        }
        guard exported.count == length else { throw ProxyError.authentication }
        return exported
    }

    func cancel() { group.cancel() }
}

final class QUICStreamTransport: ByteTransport {
    var onReady: (() -> Void)?
    var onData: ((Data) -> Void)?
    var onError: ((Error) -> Void)?
    var onClose: (() -> Void)?
    private let connection: NWConnection
    private let queue: DispatchQueue
    private var closed = false
    private var ready = false

    init(connection: NWConnection, queue: DispatchQueue) {
        self.connection = connection
        self.queue = queue
    }

    func start() {
        connection.stateUpdateHandler = { [weak self] state in
            guard let self, !self.closed else { return }
            switch state {
            case .ready:
                self.ready = true
                self.onReady?()
                self.receive()
            case .failed(let error):
                self.fail(error)
            case .cancelled:
                self.finish()
            default: break
            }
        }
        connection.start(queue: queue)
    }

    func send(_ data: Data) {
        guard !closed else { return }
        connection.send(content: data, completion: .contentProcessed { [weak self] error in
            if let error { self?.fail(error) }
        })
    }

    func finishWriting() {
        connection.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in })
    }

    func setReadEnabled(_ enabled: Bool) {}

    func close() {
        guard !closed else { return }
        closed = true
        connection.cancel()
    }

    private func receive() {
        guard !closed else { return }
        connection.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { [weak self] data, _, done, error in
            guard let self, !self.closed else { return }
            if let data, !data.isEmpty { self.onData?(data) }
            if let error { self.fail(error); return }
            if done { self.finish(); return }
            self.receive()
        }
    }

    private func fail(_ error: Error) {
        guard !closed else { return }
        onError?(error)
        close()
    }

    private func finish() {
        guard !closed else { return }
        close()
        onClose?()
    }
}

enum HTTP3Auth {
    static func request(password: String) -> Data {
        let padding = String(repeating: "a", count: 16)
        let fields = [
            (":method", "POST"), (":scheme", "https"), (":path", "/auth"), (":authority", "hysteria"),
            ("hysteria-auth", password), ("hysteria-cc-rx", "0"), ("hysteria-padding", padding),
        ]
        var block = Data([0x00, 0x00]) // QPACK prefix: required insert count 0, delta base 0
        for (name, value) in fields { block.append(qpackLiteral(name: name, value: value)) }
        var frame = Data([0x01])
        frame.append(QUICVarint.encode(UInt64(block.count)))
        frame.append(block)
        return frame
    }

    private static func qpackLiteral(name: String, value: String) -> Data {
        let nameBytes = Array(name.utf8)
        let valueBytes = Array(value.utf8)
        var out = Data()
        // Literal Field Line With Literal Name: 001xxxxx where xxxxx is name length with 3-bit prefix.
        out.append(contentsOf: prefixed(0x20, value: nameBytes.count, prefix: 3))
        out.append(contentsOf: nameBytes)
        out.append(contentsOf: prefixed(0x00, value: valueBytes.count, prefix: 7))
        out.append(contentsOf: valueBytes)
        return out
    }

    private static func prefixed(_ pattern: UInt8, value: Int, prefix: Int) -> [UInt8] {
        let max = (1 << prefix) - 1
        if value < max { return [pattern | UInt8(value)] }
        var out = [pattern | UInt8(max)]
        var rest = value - max
        while rest >= 128 {
            out.append(UInt8(rest & 0x7f) | 0x80)
            rest >>= 7
        }
        out.append(UInt8(rest))
        return out
    }

    static func status(from stream: Data) throws -> Int? {
        let bytes = [UInt8](stream)
        var index = 0
        guard bytes.count >= 2 else { return nil }
        // Skip stream type? Request streams have no type byte.
        let frameType = try? QUICVarint.decode(bytes, &index)
        guard frameType == 0x01 else { return nil }
        let length = Int(try QUICVarint.decode(bytes, &index))
        guard index + length <= bytes.count else { return nil }
        let block = Array(bytes[index..<(index + length)])
        return qpackStatus(block)
    }

    private static func qpackStatus(_ block: [UInt8]) -> Int? {
        // Search for ":status" literal or a 233 digit sequence. Prefer a structured parse.
        var index = 0
        if block.count >= 2 { index = 2 }
        while index < block.count {
            let byte = block[index]
            if byte & 0xe0 == 0x20 {
                index += 1
                guard let name = readPrefixed(block, &index, prefix: 3, pattern: byte),
                      let value = readValue(block, &index) else { return nil }
                if name == ":status" { return Int(value) }
            } else if byte & 0x80 != 0 {
                // Indexed static. QPACK static table index 25 is :status 200, not 233.
                index += 1
            } else {
                index += 1
            }
        }
        let text = String(decoding: block, as: UTF8.self)
        return text.contains("233") ? 233 : nil
    }

    private static func readValue(_ block: [UInt8], _ index: inout Int) -> String? {
        guard index < block.count else { return nil }
        let byte = block[index]
        index += 1
        let length = Int(byte & 0x7f)
        guard index + length <= block.count else { return nil }
        let value = String(decoding: block[index..<(index + length)], as: UTF8.self)
        index += length
        return value
    }

    private static func readPrefixed(_ block: [UInt8], _ index: inout Int, prefix: Int, pattern: UInt8) -> String? {
        let length = Int(pattern & UInt8((1 << prefix) - 1))
        guard index + length <= block.count else { return nil }
        let value = String(decoding: block[index..<(index + length)], as: UTF8.self)
        index += length
        return value
    }
}

final class HysteriaSession: ProxySession {
    let usesDatagramSocket = false
    private let host: String
    private let port: UInt16
    private let udp: Bool
    private var opened = false
    private var incoming = ByteQueue()
    private var responseDone = false
    private var ended = false
    private let sessionID: UInt32
    private var packetID: UInt16 = 0

    init(destinationHost: String, destinationPort: UInt16, udp: Bool) throws {
        host = destinationHost
        port = destinationPort
        self.udp = udp
        sessionID = UInt32.random(in: 1...UInt32.max)
    }

    func openingBytes() throws -> Data? {
        guard !opened else { throw ProxyError.malformed("Hysteria request already sent") }
        opened = true
        if udp { return nil }
        let address = Data("\(host):\(port)".utf8)
        var out = QUICVarint.encode(0x401)
        out.append(QUICVarint.encode(UInt64(address.count)))
        out.append(address)
        let padding = try ProtocolCrypto.random(8)
        out.append(QUICVarint.encode(UInt64(padding.count)))
        out.append(padding)
        return out
    }

    func encode(_ payload: Data) throws -> [Data] {
        if !udp { return [payload] }
        packetID &+= 1
        let address = Data("\(host):\(port)".utf8)
        var out = Data()
        out.append(WireBytes.be32(sessionID))
        out.append(WireBytes.be16(packetID))
        out.append(contentsOf: [0, 1])
        out.append(QUICVarint.encode(UInt64(address.count)))
        out.append(address)
        out.append(payload)
        return [out]
    }

    func decode(_ received: Data) throws -> [Data] {
        if udp { return [try decodeUDP(received)] }
        guard incoming.count + received.count <= 1024 * 1024 else { throw ProxyError.bufferLimit }
        incoming.append(received)
        if !responseDone {
            let bytes = [UInt8](incoming.prefix(incoming.count))
            guard bytes.count >= 1 else { return [] }
            var index = 1
            guard let messageLength = try? QUICVarint.decode(bytes, &index) else { return [] }
            guard bytes.count >= index + Int(messageLength) else { return [] }
            index += Int(messageLength)
            guard let paddingLength = try? QUICVarint.decode(bytes, &index) else { return [] }
            guard bytes.count >= index + Int(paddingLength) else { return [] }
            index += Int(paddingLength)
            guard bytes[0] == 0 else { throw ProxyError.dial("Hysteria TCP request failed") }
            _ = incoming.take(index)
            responseDone = true
        }
        guard !incoming.isEmpty else { return [] }
        return [incoming.take(incoming.count)]
    }

    private func decodeUDP(_ packet: Data) throws -> Data {
        let bytes = [UInt8](packet)
        guard bytes.count >= 8 else { throw ProxyError.malformed("Short Hysteria UDP message") }
        var index = 8
        let addressLength = Int(try QUICVarint.decode(bytes, &index))
        guard index + addressLength <= bytes.count else { throw ProxyError.malformed("Truncated Hysteria UDP address") }
        return Data(bytes[(index + addressLength)...])
    }

    func closingBytes() throws -> Data? { nil }
    func transportEnded() throws { ended = true }
    var remoteEnded: Bool { ended }
    func consumeDirectReadRequest() -> Bool { false }
}

final class TUICSession: ProxySession {
    let usesDatagramSocket = false
    private let destination: Data
    private let udp: Bool
    private var opened = false
    private var incoming = ByteQueue()
    private let assocID: UInt16
    private var packetID: UInt16 = 0

    init(destinationHost: String, destinationPort: UInt16, udp: Bool) throws {
        destination = try Self.address(destinationHost, destinationPort)
        self.udp = udp
        assocID = UInt16.random(in: 1...UInt16.max)
    }

    static func address(_ host: String, _ port: UInt16) throws -> Data {
        var v4 = in_addr(); var v6 = in6_addr()
        if inet_pton(AF_INET, host, &v4) == 1 {
            return Data([0x01]) + withUnsafeBytes(of: &v4) { Data($0) } + WireBytes.be16(port)
        }
        if inet_pton(AF_INET6, host, &v6) == 1 {
            return Data([0x02]) + withUnsafeBytes(of: &v6) { Data($0) } + WireBytes.be16(port)
        }
        let name = Data(host.utf8)
        guard !name.isEmpty, name.count <= 255 else { throw ProxyError.configuration("Invalid TUIC destination") }
        return Data([0x00, UInt8(name.count)]) + name + WireBytes.be16(port)
    }

    func openingBytes() throws -> Data? {
        guard !opened else { throw ProxyError.malformed("TUIC request already sent") }
        opened = true
        if udp { return nil }
        return Data([0x05, 0x01]) + destination
    }

    func encode(_ payload: Data) throws -> [Data] {
        if !udp { return [payload] }
        packetID &+= 1
        var out = Data([0x05, 0x02])
        out.append(WireBytes.be16(assocID))
        out.append(WireBytes.be16(packetID))
        out.append(contentsOf: [1, 0])
        out.append(WireBytes.be16(UInt16(payload.count)))
        out.append(destination)
        out.append(payload)
        return [out]
    }

    func decode(_ received: Data) throws -> [Data] {
        if !udp { return received.isEmpty ? [] : [received] }
        guard incoming.count + received.count <= 1024 * 1024 else { throw ProxyError.bufferLimit }
        incoming.append(received)
        var output = [Data]()
        while incoming.count >= 10 {
            let head = [UInt8](incoming.prefix(10))
            guard head[0] == 0x05, head[1] == 0x02 else { throw ProxyError.malformed("Unexpected TUIC UDP command") }
            let size = (Int(head[8]) << 8) | Int(head[9])
            // Address follows SIZE. Parse from the full buffer.
            let bytes = [UInt8](incoming.prefix(incoming.count))
            var index = 10
            guard let consumed = Self.addressLength(bytes, index) else { break }
            index += consumed
            guard bytes.count >= index + size else { break }
            _ = incoming.take(index)
            output.append(incoming.take(size))
        }
        return output
    }

    private static func addressLength(_ bytes: [UInt8], _ start: Int) -> Int? {
        guard start < bytes.count else { return nil }
        switch bytes[start] {
        case 0xff: return 1
        case 0x01: return start + 1 + 4 + 2 <= bytes.count ? 7 : nil
        case 0x02: return start + 1 + 16 + 2 <= bytes.count ? 19 : nil
        case 0x00:
            guard start + 1 < bytes.count else { return nil }
            let length = 2 + Int(bytes[start + 1]) + 2
            return start + length <= bytes.count ? length : nil
        default: return nil
        }
    }

    func closingBytes() throws -> Data? { nil }
    func transportEnded() throws {}
    var remoteEnded: Bool { false }
    func consumeDirectReadRequest() -> Bool { false }
}
#endif
