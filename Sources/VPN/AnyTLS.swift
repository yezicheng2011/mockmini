import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

// Original AnyTLS client from the public protocol description:
// https://github.com/anytls/anytls-go/blob/main/docs/protocol.md
// After TLS, the client sends SHA-256(password), a padding length and padding, then
// session frames: cmd, stream id, length, data. One stream is used per proxy flow.
final class AnyTLSSession {
    private let passwordHash: Data
    private let destination: Data
    private let udp: Bool
    private var opened = false
    private var incoming = ByteQueue()
    private var ended = false
    private let streamID: UInt32 = 1

    init(password: String, destinationHost: String, destinationPort: UInt16, udp: Bool) throws {
        guard !password.isEmpty else { throw ProxyError.configuration("AnyTLS requires a password") }
        passwordHash = ProtocolCrypto.sha256(Data(password.utf8))
        destination = try ProxyAddress.socks(destinationHost, destinationPort)
        self.udp = udp
        if udp { throw ProxyError.unsupported("AnyTLS UDP is not enabled in this client path") }
    }

    private func frame(_ cmd: UInt8, _ data: Data) throws -> Data {
        guard data.count <= 65_535 else { throw ProxyError.bufferLimit }
        var out = Data([cmd])
        out.append(WireBytes.be32(streamID))
        out.append(WireBytes.be16(UInt16(data.count)))
        out.append(data)
        return out
    }

    func requestHeader() throws -> Data {
        guard !opened else { throw ProxyError.malformed("AnyTLS header already sent") }
        opened = true
        let padding = try ProtocolCrypto.random(30)
        var out = passwordHash
        out.append(WireBytes.be16(UInt16(padding.count)))
        out.append(padding)
        let settings = Data("v=2\nclient=mockmini/0.2\npadding-md5=0".utf8)
        // Settings uses stream id 0.
        var settingsFrame = Data([4])
        settingsFrame.append(WireBytes.be32(0))
        settingsFrame.append(WireBytes.be16(UInt16(settings.count)))
        settingsFrame.append(settings)
        out.append(settingsFrame)
        out.append(try frame(1, Data()))          // SYN
        var target = destination
        if udp { target = Data([0x03]) + target } // UDP associate marker used by some servers; TCP sends SOCKS address
        // AnyTLS carries the destination as the first PSH payload, SOCKS address form.
        out.append(try frame(2, destination))
        _ = target
        return out
    }

    func encodePayload(_ payload: Data) throws -> [Data] {
        guard opened else { throw ProxyError.malformed("AnyTLS session is not open") }
        if udp {
            var packet = WireBytes.be16(UInt16(payload.count))
            packet.append(payload)
            return [try frame(2, packet)]
        }
        var frames = [Data]()
        var offset = 0
        while offset < payload.count {
            let end = min(offset + 16_384, payload.count)
            frames.append(try frame(2, payload.subdata(in: (payload.startIndex + offset)..<(payload.startIndex + end))))
            offset = end
        }
        return frames
    }

    func decodeResponse(_ received: Data) throws -> [Data] {
        guard incoming.count + received.count <= 1024 * 1024 else { throw ProxyError.bufferLimit }
        incoming.append(received)
        var output = [Data]()
        var udpBuffer = Data()
        while incoming.count >= 7 {
            let header = [UInt8](incoming.prefix(7))
            let length = (Int(header[5]) << 8) | Int(header[6])
            guard incoming.count >= 7 + length else { break }
            _ = incoming.take(7)
            let data = incoming.take(length)
            switch header[0] {
            case 0, 4, 6, 7, 9, 10:
                break
            case 2:
                if udp { udpBuffer.append(data) } else if !data.isEmpty { output.append(data) }
            case 3:
                ended = true
            case 5:
                throw ProxyError.dial(String(decoding: data, as: UTF8.self))
            case 8:
                break
            default:
                throw ProxyError.malformed("Unknown AnyTLS command \(header[0])")
            }
        }
        if udp {
            var cursor = udpBuffer
            while cursor.count >= 2 {
                let length = WireBytes.uint16(cursor)
                guard cursor.count >= 2 + length else { break }
                cursor = Data(cursor.dropFirst(2))
                output.append(Data(cursor.prefix(length)))
                cursor = Data(cursor.dropFirst(length))
            }
        }
        return output
    }
}

extension AnyTLSSession: ProxySession {
    var usesDatagramSocket: Bool { false }
    func openingBytes() throws -> Data? { try requestHeader() }
    func encode(_ payload: Data) throws -> [Data] { try encodePayload(payload) }
    func decode(_ received: Data) throws -> [Data] { try decodeResponse(received) }
    func closingBytes() throws -> Data? { opened ? try frame(3, Data()) : nil }
    func transportEnded() throws {}
    var remoteEnded: Bool { ended }
}
