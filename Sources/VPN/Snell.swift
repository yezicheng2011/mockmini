import Foundation

// Original Snell v3 client. Each direction starts with a 16-byte salt. The AES-128-GCM
// key is the first 16 bytes of Argon2id(psk, salt, t=3, m=8 KiB, p=1). Records are a
// sealed big-endian length followed by a sealed payload, nonce starting at zero and
// incremented after every seal or open. A zero-length record is a half-close.
// Request: version 1 | command 1 | client-id length | host length | host | port.
final class SnellSession {
    private let psk: Data
    private let host: Data
    private let port: UInt16
    private let udp: Bool
    private var outboundSalt: Data?
    private var outboundKey: Data?
    private var outboundNonce = ShadowsocksNonce()
    private var inboundKey: Data?
    private var inboundNonce = ShadowsocksNonce()
    private var incoming = ByteQueue()
    private var payloadLength: Int?
    private var opened = false
    private var ended = false

    init(password: String, destinationHost: String, destinationPort: UInt16, udp: Bool) throws {
        guard !password.isEmpty else { throw ProxyError.configuration("Snell requires a PSK") }
        psk = Data(password.utf8)
        let name = Data(destinationHost.utf8)
        guard !name.isEmpty, name.count <= 255 else {
            throw ProxyError.configuration("Snell destination host must be 1...255 bytes")
        }
        host = name
        port = destinationPort
        self.udp = udp
        if udp { throw ProxyError.unsupported("Snell UDP is not enabled yet") }
    }

    private func seal(_ plain: Data, key: Data, nonce: inout ShadowsocksNonce) throws -> Data {
        try ShadowsocksCipher.aes128gcm.seal(plain, key: key, nonce: nonce.next())
    }
    private func open(_ encrypted: Data, key: Data, nonce: inout ShadowsocksNonce) throws -> Data {
        try ShadowsocksCipher.aes128gcm.open(encrypted, key: key, nonce: nonce.next())
    }

    private func encodeRecord(_ plain: Data) throws -> Data {
        guard let key = outboundKey else { throw ProxyError.malformed("Snell stream is not open") }
        var frame = try seal(WireBytes.be16(UInt16(plain.count)), key: key, nonce: &outboundNonce)
        if !plain.isEmpty { frame.append(try seal(plain, key: key, nonce: &outboundNonce)) }
        return frame
    }

    func requestHeader() throws -> Data {
        guard !opened else { throw ProxyError.malformed("Snell header already sent") }
        opened = true
        let salt = try ProtocolCrypto.random(16)
        outboundSalt = salt
        outboundKey = try Argon2id.snellKey(psk: psk, salt: salt)
        var request = Data([0x01, 0x01, 0x00, UInt8(host.count)])
        request.append(host)
        request.append(WireBytes.be16(port))
        return salt + (try encodeRecord(request))
    }

    func encodeStream(_ plain: Data) throws -> [Data] {
        guard opened else { throw ProxyError.malformed("Snell stream is not open") }
        var frames = [Data]()
        var offset = 0
        while offset < plain.count {
            let end = min(offset + 0x3fff, plain.count)
            frames.append(try encodeRecord(plain.subdata(in: (plain.startIndex + offset)..<(plain.startIndex + end))))
            offset = end
        }
        return frames
    }

    func decodeStream(_ received: Data) throws -> [Data] {
        guard incoming.count + received.count <= 1024 * 1024 else { throw ProxyError.bufferLimit }
        incoming.append(received)
        var output = [Data]()
        if inboundKey == nil {
            guard incoming.count >= 16 else { return output }
            let salt = incoming.take(16)
            inboundKey = try Argon2id.snellKey(psk: psk, salt: salt)
        }
        guard let key = inboundKey else { return output }
        while true {
            if payloadLength == nil {
                guard incoming.count >= 18 else { break }
                let decoded = try open(incoming.take(18), key: key, nonce: &inboundNonce)
                let length = WireBytes.uint16(decoded)
                if length == 0 { ended = true; break }
                guard length <= 0x3fff else { throw ProxyError.malformed("Invalid Snell chunk length") }
                payloadLength = length
            }
            let size = payloadLength!
            guard incoming.count >= size + 16 else { break }
            output.append(try open(incoming.take(size + 16), key: key, nonce: &inboundNonce))
            payloadLength = nil
        }
        return output
    }
}

extension SnellSession: ProxySession {
    var usesDatagramSocket: Bool { false }
    func openingBytes() throws -> Data? { try requestHeader() }
    func encode(_ payload: Data) throws -> [Data] { try encodeStream(payload) }
    func decode(_ received: Data) throws -> [Data] { try decodeStream(received) }
    func closingBytes() throws -> Data? {
        guard opened else { return nil }
        return try encodeRecord(Data())
    }
    func transportEnded() throws {}
    var remoteEnded: Bool { ended }
}
