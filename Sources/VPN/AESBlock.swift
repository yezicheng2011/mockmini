import Foundation

// AES-128/256 ECB single-block encrypt and decrypt from FIPS 197. Shadowsocks 2022 UDP
// encrypts the 16-byte separate header with the PSK as an AES block cipher. AES-128
// encryption reuses the existing AES128 type; this file adds AES-256 and both decrypts.
enum AESBlock {
    static func encrypt(_ block: Data, key: Data) throws -> Data {
        guard block.count == 16 else { throw ProxyError.authentication }
        if key.count == 16 { return Data(try AES128(key: key).encrypt([UInt8](block))) }
        guard key.count == 32 else { throw ProxyError.configuration("AES block key must be 16 or 32 bytes") }
        return Data(AES256.encrypt([UInt8](block), key: [UInt8](key)))
    }

    static func decrypt(_ block: Data, key: Data) throws -> Data {
        guard block.count == 16, key.count == 16 || key.count == 32 else { throw ProxyError.authentication }
        if key.count == 16 { return Data(AES128Decrypt.decrypt([UInt8](block), key: [UInt8](key))) }
        return Data(AES256.decrypt([UInt8](block), key: [UInt8](key)))
    }
}

private enum AESTables {
    static let sbox: [UInt8] = {
        var box = [UInt8](repeating: 0, count: 256)
        var p: UInt8 = 1, q: UInt8 = 1
        repeat {
            p = p ^ (p << 1) ^ ((p & 0x80) != 0 ? 0x1b : 0)
            q ^= q << 1; q ^= q << 2; q ^= q << 4
            if (q & 0x80) != 0 { q ^= 0x09 }
            let r = { (x: UInt8, n: UInt8) in (x << n) | (x >> (8 - n)) }
            box[Int(p)] = q ^ r(q, 1) ^ r(q, 2) ^ r(q, 3) ^ r(q, 4) ^ 0x63
        } while p != 1
        box[0] = 0x63
        return box
    }()
    static let invSbox: [UInt8] = {
        var box = [UInt8](repeating: 0, count: 256)
        for i in 0..<256 { box[Int(sbox[i])] = UInt8(i) }
        return box
    }()
    static func xtime(_ x: UInt8) -> UInt8 { (x << 1) ^ ((x & 0x80) != 0 ? 0x1b : 0) }
    static func mul(_ a: UInt8, _ b: UInt8) -> UInt8 {
        var a = a, b = b, r: UInt8 = 0
        for _ in 0..<8 {
            if b & 1 != 0 { r ^= a }
            a = xtime(a); b >>= 1
        }
        return r
    }
}

private enum AES128Decrypt {
    static func decrypt(_ block: [UInt8], key: [UInt8]) -> [UInt8] {
        let roundKeys = expand128(key)
        return decryptRounds(block, roundKeys: roundKeys, rounds: 10)
    }
    static func expand128(_ key: [UInt8]) -> [UInt8] {
        var w = key
        var rcon: UInt8 = 1
        while w.count < 176 {
            var t = Array(w[(w.count - 4)...])
            if w.count % 16 == 0 {
                t = [AESTables.sbox[Int(t[1])] ^ rcon, AESTables.sbox[Int(t[2])],
                     AESTables.sbox[Int(t[3])], AESTables.sbox[Int(t[0])]]
                rcon = AESTables.xtime(rcon)
            }
            for i in 0..<4 { w.append(w[w.count - 16] ^ t[i]) }
        }
        return w
    }
}

private enum AES256 {
    static func encrypt(_ block: [UInt8], key: [UInt8]) -> [UInt8] {
        encryptRounds(block, roundKeys: expand(key), rounds: 14)
    }
    static func decrypt(_ block: [UInt8], key: [UInt8]) -> [UInt8] {
        decryptRounds(block, roundKeys: expand(key), rounds: 14)
    }
    static func expand(_ key: [UInt8]) -> [UInt8] {
        var w = key
        var rcon: UInt8 = 1
        while w.count < 240 {
            var t = Array(w[(w.count - 4)...])
            if w.count % 32 == 0 {
                t = [AESTables.sbox[Int(t[1])] ^ rcon, AESTables.sbox[Int(t[2])],
                     AESTables.sbox[Int(t[3])], AESTables.sbox[Int(t[0])]]
                rcon = AESTables.xtime(rcon)
            } else if w.count % 32 == 16 {
                t = t.map { AESTables.sbox[Int($0)] }
            }
            for i in 0..<4 { w.append(w[w.count - 32] ^ t[i]) }
        }
        return w
    }
}

private func encryptRounds(_ block: [UInt8], roundKeys: [UInt8], rounds: Int) -> [UInt8] {
    var s = block
    for i in 0..<16 { s[i] ^= roundKeys[i] }
    for round in 1...rounds {
        var t = [UInt8](repeating: 0, count: 16)
        for c in 0..<4 {
            for r in 0..<4 { t[4 * c + r] = AESTables.sbox[Int(s[4 * ((c + r) & 3) + r])] }
        }
        if round < rounds {
            for c in 0..<4 {
                let a0 = t[4 * c], a1 = t[4 * c + 1], a2 = t[4 * c + 2], a3 = t[4 * c + 3]
                let all = a0 ^ a1 ^ a2 ^ a3
                t[4 * c] = a0 ^ all ^ AESTables.xtime(a0 ^ a1)
                t[4 * c + 1] = a1 ^ all ^ AESTables.xtime(a1 ^ a2)
                t[4 * c + 2] = a2 ^ all ^ AESTables.xtime(a2 ^ a3)
                t[4 * c + 3] = a3 ^ all ^ AESTables.xtime(a3 ^ a0)
            }
        }
        let base = 16 * round
        for i in 0..<16 { t[i] ^= roundKeys[base + i] }
        s = t
    }
    return s
}

private func decryptRounds(_ block: [UInt8], roundKeys: [UInt8], rounds: Int) -> [UInt8] {
    var s = block
    let last = 16 * rounds
    for i in 0..<16 { s[i] ^= roundKeys[last + i] }
    for round in stride(from: rounds - 1, through: 0, by: -1) {
        var t = [UInt8](repeating: 0, count: 16)
        for c in 0..<4 {
            for r in 0..<4 { t[4 * c + r] = s[4 * ((c - r) & 3) + r] }
        }
        for i in 0..<16 { t[i] = AESTables.invSbox[Int(t[i])] }
        let base = 16 * round
        for i in 0..<16 { t[i] ^= roundKeys[base + i] }
        if round > 0 {
            for c in 0..<4 {
                let a0 = t[4 * c], a1 = t[4 * c + 1], a2 = t[4 * c + 2], a3 = t[4 * c + 3]
                t[4 * c] = AESTables.mul(a0, 0x0e) ^ AESTables.mul(a1, 0x0b) ^ AESTables.mul(a2, 0x0d) ^ AESTables.mul(a3, 0x09)
                t[4 * c + 1] = AESTables.mul(a0, 0x09) ^ AESTables.mul(a1, 0x0e) ^ AESTables.mul(a2, 0x0b) ^ AESTables.mul(a3, 0x0d)
                t[4 * c + 2] = AESTables.mul(a0, 0x0d) ^ AESTables.mul(a1, 0x09) ^ AESTables.mul(a2, 0x0e) ^ AESTables.mul(a3, 0x0b)
                t[4 * c + 3] = AESTables.mul(a0, 0x0b) ^ AESTables.mul(a1, 0x0d) ^ AESTables.mul(a2, 0x09) ^ AESTables.mul(a3, 0x0e)
            }
        }
        s = t
    }
    return s
}
