import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

// Original Shadowsocks 2022 (SIP022) client for the required AES-GCM methods.
// https://shadowsocks.org/doc/sip022.html
// PSK is base64 and is never expanded with EVP_BytesToKey. Session subkeys use
// BLAKE3 derive_key with context "shadowsocks 2022 session subkey".
enum Shadowsocks2022Method: String {
    case aes128 = "2022-blake3-aes-128-gcm"
    case aes256 = "2022-blake3-aes-256-gcm"

    init?(name: String?) {
        switch (name ?? "").lowercased().trimmingCharacters(in: .whitespaces) {
        case "2022-blake3-aes-128-gcm": self = .aes128
        case "2022-blake3-aes-256-gcm": self = .aes256
        default: return nil
        }
    }

    var keySize: Int { self == .aes128 ? 16 : 32 }
}

enum Shadowsocks2022Key {
    static func decode(_ password: String, size: Int) throws -> Data {
        let trimmed = password.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let data = Data(base64Encoded: trimmed), data.count == size else {
            throw ProxyError.configuration("Shadowsocks 2022 password must be base64 of exactly \(size) bytes")
        }
        return data
    }

    static func subkey(psk: Data, salt: Data) -> Data {
        BLAKE3.deriveKey(context: "shadowsocks 2022 session subkey", material: psk + salt)
    }
}

final class Shadowsocks2022Session {
    private let method: Shadowsocks2022Method
    private let psk: Data
    private let destination: Data
    private let udp: Bool
    private var requestSalt = Data()
    private var outboundKey: Data?
    private var outboundNonce = ShadowsocksNonce()
    private var inboundKey: Data?
    private var inboundNonce = ShadowsocksNonce()
    private var incoming = ByteQueue()
    private var headerDone = false
    private var payloadLength: Int?
    private var opened = false
    private var sessionID = Data()
    private var packetID: UInt64 = 0
    private var seenServerPackets = Set<UInt64>()

    init(password: String, method: Shadowsocks2022Method, destinationHost: String,
         destinationPort: UInt16, udp: Bool) throws {
        self.method = method
        psk = try Shadowsocks2022Key.decode(password, size: method.keySize)
        destination = try ProxyAddress.socks(destinationHost, destinationPort)
        self.udp = udp
        if udp { sessionID = try ProtocolCrypto.random(8) }
    }

    private func seal(_ plain: Data, key: Data, nonce: inout ShadowsocksNonce) throws -> Data {
        try ProtocolCrypto.seal(plain, key: key, nonce: nonce.next())
    }

    private func open(_ encrypted: Data, key: Data, nonce: inout ShadowsocksNonce) throws -> Data {
        try ProtocolCrypto.open(encrypted, key: key, nonce: nonce.next())
    }

    func requestHeader() throws -> Data {
        guard !udp, !opened else { throw ProxyError.malformed("Shadowsocks 2022 header already sent") }
        opened = true
        requestSalt = try ProtocolCrypto.random(method.keySize)
        try SaltReplayCache.shared.insert(key: psk, salt: requestSalt)
        let key = Shadowsocks2022Key.subkey(psk: psk, salt: requestSalt)
        outboundKey = key
        let paddingLength = Int.random(in: 1...64)
        let padding = try ProtocolCrypto.random(paddingLength)
        var variable = destination
        variable.append(WireBytes.be16(UInt16(paddingLength)))
        variable.append(padding)
        var fixed = Data([0])
        fixed.append(WireBytes.be64(UInt64(Date().timeIntervalSince1970)))
        fixed.append(WireBytes.be16(UInt16(variable.count)))
        var out = requestSalt
        out.append(try seal(fixed, key: key, nonce: &outboundNonce))
        out.append(try seal(variable, key: key, nonce: &outboundNonce))
        return out
    }

    func encodeStream(_ plain: Data) throws -> [Data] {
        guard !udp, opened, let key = outboundKey else {
            throw ProxyError.malformed("Missing Shadowsocks 2022 stream header")
        }
        var frames = [Data]()
        var position = 0
        let bytes = plain
        while position < bytes.count {
            let end = min(position + 0xffff, bytes.count)
            let chunk = bytes.subdata(in: (bytes.startIndex + position)..<(bytes.startIndex + end))
            var frame = try seal(WireBytes.be16(UInt16(chunk.count)), key: key, nonce: &outboundNonce)
            frame.append(try seal(chunk, key: key, nonce: &outboundNonce))
            frames.append(frame)
            position = end
        }
        return frames
    }

    func decodeStream(_ received: Data) throws -> [Data] {
        guard !udp, incoming.count + received.count <= 1024 * 1024 else { throw ProxyError.bufferLimit }
        incoming.append(received)
        var output = [Data]()
        if inboundKey == nil {
            guard incoming.count >= method.keySize else { return output }
            let salt = incoming.take(method.keySize)
            inboundKey = Shadowsocks2022Key.subkey(psk: psk, salt: salt)
        }
        guard let key = inboundKey else { return output }
        if !headerDone {
            let headerCipher = 1 + 8 + method.keySize + 2 + 16
            guard incoming.count >= headerCipher else { return output }
            let header = try open(incoming.take(headerCipher), key: key, nonce: &inboundNonce)
            let bytes = [UInt8](header)
            guard bytes[0] == 1 else { throw ProxyError.malformed("Shadowsocks 2022 response type") }
            let saltStart = 9
            let echoed = Data(bytes[saltStart..<(saltStart + method.keySize)])
            guard echoed == requestSalt else { throw ProxyError.authentication }
            let length = (Int(bytes[saltStart + method.keySize]) << 8) | Int(bytes[saltStart + method.keySize + 1])
            payloadLength = length
            headerDone = true
        }
        if let length = payloadLength {
            guard incoming.count >= length + 16 else { return output }
            let plain = try open(incoming.take(length + 16), key: key, nonce: &inboundNonce)
            payloadLength = nil
            if !plain.isEmpty { output.append(plain) }
        }
        while true {
            if payloadLength == nil {
                guard incoming.count >= 18 else { break }
                let decoded = try open(incoming.take(18), key: key, nonce: &inboundNonce)
                let length = WireBytes.uint16(decoded)
                payloadLength = length
            }
            let size = payloadLength!
            guard incoming.count >= size + 16 else { break }
            let plain = try open(incoming.take(size + 16), key: key, nonce: &inboundNonce)
            payloadLength = nil
            if !plain.isEmpty { output.append(plain) }
        }
        return output
    }

    func encodeDatagram(_ plain: Data) throws -> Data {
        guard udp else { throw ProxyError.malformed("Shadowsocks 2022 TCP session") }
        packetID += 1
        var separate = sessionID
        separate.append(WireBytes.be64(packetID))
        let encryptedHeader = try AESBlock.encrypt(separate, key: psk)
        let subkey = Shadowsocks2022Key.subkey(psk: psk, salt: sessionID)
        var body = Data([0])
        body.append(WireBytes.be64(UInt64(Date().timeIntervalSince1970)))
        body.append(WireBytes.be16(0))
        body.append(destination)
        body.append(plain)
        let nonce = separate.suffix(12)
        return encryptedHeader + (try ProtocolCrypto.seal(body, key: subkey, nonce: Data(nonce)))
    }

    func decodeDatagram(_ packet: Data) throws -> Data {
        guard udp, packet.count >= 16 + 16 else { throw ProxyError.malformed("Invalid Shadowsocks 2022 UDP packet") }
        let separate = try AESBlock.decrypt(Data(packet.prefix(16)), key: psk)
        let packetID = separate.suffix(8).reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
        guard seenServerPackets.insert(packetID).inserted else { throw ProxyError.authentication }
        let serverSession = Data(separate.prefix(8))
        let subkey = Shadowsocks2022Key.subkey(psk: psk, salt: serverSession)
        let body = try ProtocolCrypto.open(Data(packet.dropFirst(16)), key: subkey, nonce: Data(separate.suffix(12)))
        let bytes = [UInt8](body)
        guard bytes.count >= 1 + 8 + 8 + 2, bytes[0] == 1 else {
            throw ProxyError.malformed("Shadowsocks 2022 UDP response header")
        }
        guard Data(bytes[9..<17]) == sessionID else { throw ProxyError.authentication }
        let padding = (Int(bytes[17]) << 8) | Int(bytes[18])
        let addressStart = 19 + padding
        guard body.count >= addressStart else { throw ProxyError.malformed("Truncated Shadowsocks 2022 UDP padding") }
        return try ProxyAddress.stripSOCKS(Data(body.dropFirst(addressStart)))
    }

    func finishReceiving() throws {
        guard incoming.isEmpty, payloadLength == nil else {
            throw ProxyError.malformed("The Shadowsocks 2022 stream ended inside a chunk")
        }
    }
}

extension Shadowsocks2022Session: ProxySession {
    var usesDatagramSocket: Bool { true }
    func openingBytes() throws -> Data? { udp ? nil : try requestHeader() }
    func encode(_ payload: Data) throws -> [Data] { udp ? [try encodeDatagram(payload)] : try encodeStream(payload) }
    func decode(_ received: Data) throws -> [Data] { udp ? [try decodeDatagram(received)] : try decodeStream(received) }
    func closingBytes() throws -> Data? { nil }
    func transportEnded() throws { if !udp { try finishReceiving() } }
    var remoteEnded: Bool { false }
}
