import Foundation

// SOCKS5 (RFC 1928 / RFC 1929) and HTTP CONNECT clients. These are ordinary proxy
// protocols; the session pipelines the greeting with the CONNECT request and strips
// the server replies before exposing payload bytes.
final class SOCKS5Session {
    private let destination: Data
    private let username: String?
    private let password: String?
    private let udp: Bool
    private var opened = false
    private var incoming = ByteQueue()
    private enum Stage { case method, auth, connect, ready }
    private var stage: Stage = .method

    init(destinationHost: String, destinationPort: UInt16, username: String?, password: String?, udp: Bool) throws {
        destination = try ProxyAddress.socks(destinationHost, destinationPort)
        self.username = username?.isEmpty == false ? username : nil
        self.password = password
        self.udp = udp
        if udp { throw ProxyError.unsupported("SOCKS5 UDP ASSOCIATE is not enabled in this client path") }
    }

    func requestHeader() throws -> Data {
        guard !opened else { throw ProxyError.malformed("SOCKS5 header already sent") }
        opened = true
        var out = Data([0x05, 0x01, username == nil ? 0x00 : 0x02])
        if let username {
            let user = Data(username.utf8)
            let pass = Data((password ?? "").utf8)
            guard user.count <= 255, pass.count <= 255 else {
                throw ProxyError.configuration("SOCKS5 username or password is too long")
            }
            out.append(0x01)
            out.append(UInt8(user.count)); out.append(user)
            out.append(UInt8(pass.count)); out.append(pass)
        }
        // CONNECT
        out.append(contentsOf: [0x05, 0x01, 0x00])
        out.append(destination)
        return out
    }

    func decodeResponse(_ received: Data) throws -> [Data] {
        guard incoming.count + received.count <= 1024 * 1024 else { throw ProxyError.bufferLimit }
        incoming.append(received)
        if stage == .method {
            guard incoming.count >= 2 else { return [] }
            let reply = [UInt8](incoming.take(2))
            guard reply[0] == 0x05 else { throw ProxyError.malformed("SOCKS5 method reply version") }
            if username == nil {
                guard reply[1] == 0x00 else { throw ProxyError.authentication }
                stage = .connect
            } else {
                guard reply[1] == 0x02 else { throw ProxyError.authentication }
                stage = .auth
            }
        }
        if stage == .auth {
            guard incoming.count >= 2 else { return [] }
            let reply = [UInt8](incoming.take(2))
            guard reply[1] == 0x00 else { throw ProxyError.authentication }
            stage = .connect
        }
        if stage == .connect {
            guard incoming.count >= 4 else { return [] }
            let head = [UInt8](incoming.prefix(4))
            guard head[0] == 0x05, head[2] == 0x00 else { throw ProxyError.malformed("SOCKS5 connect reply") }
            guard head[1] == 0x00 else { throw ProxyError.dial("SOCKS5 connect failed with code \(head[1])") }
            let address: Int
            switch head[3] {
            case 0x01: address = 4
            case 0x04: address = 16
            case 0x03:
                guard incoming.count >= 5 else { return [] }
                address = 1 + Int([UInt8](incoming.prefix(5))[4])
            default: throw ProxyError.malformed("SOCKS5 bind address type")
            }
            let total = 4 + address + 2
            guard incoming.count >= total else { return [] }
            _ = incoming.take(total)
            stage = .ready
        }
        guard stage == .ready, !incoming.isEmpty else { return [] }
        return [incoming.take(incoming.count)]
    }
}

extension SOCKS5Session: ProxySession {
    var usesDatagramSocket: Bool { false }
    func openingBytes() throws -> Data? { try requestHeader() }
    func encode(_ payload: Data) throws -> [Data] { [payload] }
    func decode(_ received: Data) throws -> [Data] { try decodeResponse(received) }
    func closingBytes() throws -> Data? { nil }
    func transportEnded() throws {}
    var remoteEnded: Bool { false }
}

final class HTTPConnectSession {
    private let host: String
    private let port: UInt16
    private let username: String?
    private let password: String?
    private var opened = false
    private var incoming = ByteQueue()
    private var ready = false

    init(destinationHost: String, destinationPort: UInt16, username: String?, password: String?) throws {
        guard !destinationHost.isEmpty else { throw ProxyError.configuration("Missing HTTP CONNECT destination") }
        host = destinationHost
        port = destinationPort
        self.username = username?.isEmpty == false ? username : nil
        self.password = password
    }

    func requestHeader() throws -> Data {
        guard !opened else { throw ProxyError.malformed("HTTP CONNECT already sent") }
        opened = true
        let authority = host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
        var lines = "CONNECT \(authority) HTTP/1.1\r\nHost: \(authority)\r\n"
        if let username {
            let token = Data("\(username):\(password ?? "")".utf8).base64EncodedString()
            lines += "Proxy-Authorization: Basic \(token)\r\n"
        }
        lines += "\r\n"
        return Data(lines.utf8)
    }

    func decodeResponse(_ received: Data) throws -> [Data] {
        if ready {
            return received.isEmpty ? [] : [received]
        }
        guard incoming.count + received.count <= 65_536 else { throw ProxyError.bufferLimit }
        incoming.append(received)
        let separator = Data([13, 10, 13, 10])
        let buffered = incoming.prefix(incoming.count)
        guard let range = buffered.range(of: separator) else { return [] }
        let header = String(decoding: buffered[..<range.lowerBound], as: UTF8.self)
        let status = header.split(separator: "\r\n", maxSplits: 1, omittingEmptySubsequences: false).first ?? ""
        guard status.contains(" 200") else {
            throw ProxyError.dial("HTTP CONNECT failed: \(status)")
        }
        let consumed = buffered.distance(from: buffered.startIndex, to: range.upperBound)
        _ = incoming.take(consumed)
        ready = true
        guard !incoming.isEmpty else { return [] }
        return [incoming.take(incoming.count)]
    }
}

extension HTTPConnectSession: ProxySession {
    var usesDatagramSocket: Bool { false }
    func openingBytes() throws -> Data? { try requestHeader() }
    func encode(_ payload: Data) throws -> [Data] { [payload] }
    func decode(_ received: Data) throws -> [Data] { try decodeResponse(received) }
    func closingBytes() throws -> Data? { nil }
    func transportEnded() throws {}
    var remoteEnded: Bool { false }
}
