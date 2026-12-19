import Foundation

// Original Argon2id from RFC 9106. Snell derives its AES-128-GCM key as the first 16 bytes of
// Argon2id(psk, salt, t=3, m=8 KiB, p=1, tag=32). BLAKE2b is the RFC 7693 hash Argon2 uses.
enum Argon2id {
    static func snellKey(psk: Data, salt: Data) throws -> Data {
        guard salt.count == 16, !psk.isEmpty else {
            throw ProxyError.configuration("Snell requires a PSK and a 16-byte salt")
        }
        return Data(try idKey(password: psk, salt: salt, time: 3, memoryKiB: 8,
                              parallelism: 1, length: 32).prefix(16))
    }

    static func idKey(password: Data, salt: Data, time: UInt32, memoryKiB: UInt32,
                      parallelism: UInt32, length: Int) throws -> Data {
        guard time >= 1, parallelism >= 1, memoryKiB >= 8 * parallelism,
              length >= 4, salt.count >= 8 else {
            throw ProxyError.configuration("Invalid Argon2 parameters")
        }
        let lanes = Int(parallelism)
        let memoryBlocks = Int(memoryKiB - (memoryKiB % (4 * parallelism)))
        let laneLength = memoryBlocks / lanes
        let segmentLength = laneLength / 4
        let h0 = initialHash(password: password, salt: salt, time: time, memoryKiB: memoryKiB,
                             parallelism: parallelism, length: UInt32(length))
        var memory = [[UInt64]](repeating: [UInt64](repeating: 0, count: 128), count: memoryBlocks)
        for lane in 0..<lanes {
            memory[lane * laneLength] = firstBlock(h0, extra: 0, lane: UInt32(lane))
            memory[lane * laneLength + 1] = firstBlock(h0, extra: 1, lane: UInt32(lane))
        }
        for pass in 0..<Int(time) {
            for slice in 0..<4 {
                for lane in 0..<lanes {
                    fillSegment(&memory, pass: pass, lane: lane, slice: slice, lanes: lanes,
                                laneLength: laneLength, segmentLength: segmentLength,
                                memoryBlocks: memoryBlocks)
                }
            }
        }
        var folded = memory[memoryBlocks - lanes]
        if lanes > 1 {
            for lane in 1..<lanes {
                let other = memory[memoryBlocks - lanes + lane]
                for i in 0..<128 { folded[i] ^= other[i] }
            }
        }
        return Data(Blake2b.hashLong(blockBytes(folded), length: length))
    }

    private static func initialHash(password: Data, salt: Data, time: UInt32, memoryKiB: UInt32,
                                    parallelism: UInt32, length: UInt32) -> [UInt8] {
        var input = Data()
        func le(_ value: UInt32) {
            input.append(contentsOf: [
                UInt8(value & 0xff), UInt8((value >> 8) & 0xff),
                UInt8((value >> 16) & 0xff), UInt8((value >> 24) & 0xff),
            ])
        }
        le(parallelism); le(length); le(memoryKiB); le(time)
        le(0x13); le(2)
        le(UInt32(password.count)); input.append(password)
        le(UInt32(salt.count)); input.append(salt)
        le(0); le(0)
        return Blake2b.hash([UInt8](input), length: 64)
    }

    private static func firstBlock(_ h0: [UInt8], extra: UInt32, lane: UInt32) -> [UInt64] {
        var seed = h0
        seed.append(contentsOf: le32(extra))
        seed.append(contentsOf: le32(lane))
        return words(Blake2b.hashLong(seed, length: 1024))
    }

    private static func fillSegment(_ memory: inout [[UInt64]], pass: Int, lane: Int, slice: Int,
                                    lanes: Int, laneLength: Int, segmentLength: Int, memoryBlocks: Int) {
        let independent = pass == 0 && slice < 2
        var start = 0
        if pass == 0 && slice == 0 { start = 2 }
        var address = [UInt64](repeating: 0, count: 128)
        var input = [UInt64](repeating: 0, count: 128)
        if independent {
            input[0] = UInt64(pass)
            input[1] = UInt64(lane)
            input[2] = UInt64(slice)
            input[3] = UInt64(memoryBlocks)
            input[4] = 3
            input[5] = 2
        }
        for index in start..<segmentLength {
            let current = lane * laneLength + slice * segmentLength + index
            let previous = (current % laneLength == 0) ? current + laneLength - 1 : current - 1
            let random: UInt64
            if independent {
                if index % 128 == 0 {
                    input[6] += 1
                    address = compress(zero, input)
                    address = compress(zero, address)
                }
                random = address[index % 128]
            } else {
                random = memory[previous][0]
            }
            let refLane: Int
            if pass == 0 && slice == 0 { refLane = lane }
            else { refLane = Int((random >> 32) % UInt64(lanes)) }
            let area: Int
            if pass == 0 {
                if slice == 0 { area = index - 1 }
                else if refLane == lane { area = slice * segmentLength + index - 1 }
                else { area = slice * segmentLength + (index == 0 ? -1 : 0) }
            } else if refLane == lane {
                area = laneLength - segmentLength + index - 1
            } else {
                area = laneLength - segmentLength + (index == 0 ? -1 : 0)
            }
            let relative = relativeIndex(random & 0xffff_ffff, area: UInt64(max(area, 1)))
            let origin = (pass == 0 || slice == 3) ? 0 : (slice + 1) * segmentLength
            let refIndex = (origin + Int(relative)) % laneLength
            var next = compress(memory[previous], memory[refLane * laneLength + refIndex])
            if pass > 0 {
                for i in 0..<128 { next[i] ^= memory[current][i] }
            }
            memory[current] = next
        }
    }

    private static func relativeIndex(_ random: UInt64, area: UInt64) -> UInt64 {
        let mapped = (random &* random) >> 32
        return area &- 1 &- ((area &* mapped) >> 32)
    }

    private static func compress(_ lhs: [UInt64], _ rhs: [UInt64]) -> [UInt64] {
        var block = [UInt64](repeating: 0, count: 128)
        for i in 0..<128 { block[i] = lhs[i] ^ rhs[i] }
        var mixed = block
        for row in 0..<8 {
            var indices = [Int]()
            for i in 0..<16 { indices.append(16 * row + i) }
            permute(&mixed, indices: indices)
        }
        for column in 0..<8 {
            var indices = [Int]()
            for cell in 0..<8 {
                indices.append(2 * column + 16 * cell)
                indices.append(2 * column + 16 * cell + 1)
            }
            permute(&mixed, indices: indices)
        }
        for i in 0..<128 { block[i] ^= mixed[i] }
        return block
    }

    /// One BlaMka round over 16 words of a row or a column.
    private static func permute(_ v: inout [UInt64], indices: [Int]) {
        func i(_ n: Int) -> Int { indices[n] }
        blamka(&v, i(0), i(4), i(8), i(12))
        blamka(&v, i(1), i(5), i(9), i(13))
        blamka(&v, i(2), i(6), i(10), i(14))
        blamka(&v, i(3), i(7), i(11), i(15))
        blamka(&v, i(0), i(5), i(10), i(15))
        blamka(&v, i(1), i(6), i(11), i(12))
        blamka(&v, i(2), i(7), i(8), i(13))
        blamka(&v, i(3), i(4), i(9), i(14))
    }

    private static func blamka(_ v: inout [UInt64], _ a: Int, _ b: Int, _ c: Int, _ d: Int) {
        v[a] = v[a] &+ v[b] &+ 2 &* (v[a] & 0xffff_ffff) &* (v[b] & 0xffff_ffff)
        v[d] = rotr(v[d] ^ v[a], 32)
        v[c] = v[c] &+ v[d] &+ 2 &* (v[c] & 0xffff_ffff) &* (v[d] & 0xffff_ffff)
        v[b] = rotr(v[b] ^ v[c], 24)
        v[a] = v[a] &+ v[b] &+ 2 &* (v[a] & 0xffff_ffff) &* (v[b] & 0xffff_ffff)
        v[d] = rotr(v[d] ^ v[a], 16)
        v[c] = v[c] &+ v[d] &+ 2 &* (v[c] & 0xffff_ffff) &* (v[d] & 0xffff_ffff)
        v[b] = rotr(v[b] ^ v[c], 63)
    }

    private static let zero = [UInt64](repeating: 0, count: 128)
    private static func rotr(_ x: UInt64, _ n: UInt64) -> UInt64 { (x >> n) | (x << (64 - n)) }
    private static func le32(_ value: UInt32) -> [UInt8] {
        [UInt8(value & 0xff), UInt8((value >> 8) & 0xff), UInt8((value >> 16) & 0xff), UInt8((value >> 24) & 0xff)]
    }
    private static func words(_ bytes: [UInt8]) -> [UInt64] {
        (0..<128).map { i in
            var w: UInt64 = 0
            for b in 0..<8 { w |= UInt64(bytes[8 * i + b]) << (8 * b) }
            return w
        }
    }
    private static func blockBytes(_ words: [UInt64]) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 1024)
        for i in 0..<128 {
            for b in 0..<8 { out[8 * i + b] = UInt8((words[i] >> (8 * b)) & 0xff) }
        }
        return out
    }
}

enum Blake2b {
    static func hash(_ data: [UInt8], length: Int) -> [UInt8] {
        precondition((1...64).contains(length))
        var h = iv
        h[0] ^= 0x0101_0000 ^ UInt64(length)
        var offset = 0
        var counter: UInt64 = 0
        while data.count - offset > 128 {
            counter += 128
            compress(&h, block: Array(data[offset..<(offset + 128)]), counter: counter, last: false)
            offset += 128
        }
        var last = [UInt8](repeating: 0, count: 128)
        let remain = data.count - offset
        for i in 0..<remain { last[i] = data[offset + i] }
        counter += UInt64(remain)
        compress(&h, block: last, counter: counter, last: true)
        return (0..<length).map { UInt8((h[$0 / 8] >> (8 * ($0 % 8))) & 0xff) }
    }

    static func hashLong(_ data: [UInt8], length: Int) -> [UInt8] {
        let prefix: [UInt8] = [
            UInt8(length & 0xff), UInt8((length >> 8) & 0xff),
            UInt8((length >> 16) & 0xff), UInt8((length >> 24) & 0xff),
        ]
        if length <= 64 { return hash(prefix + data, length: length) }
        var out = [UInt8]()
        var digest = hash(prefix + data, length: 64)
        out.append(contentsOf: digest.prefix(32))
        var remaining = length - 32
        while remaining > 64 {
            digest = hash(digest, length: 64)
            out.append(contentsOf: digest.prefix(32))
            remaining -= 32
        }
        out.append(contentsOf: hash(digest, length: remaining))
        return out
    }

    private static let iv: [UInt64] = [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
    ]
    private static let sigma: [[Int]] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    ]

    private static func compress(_ h: inout [UInt64], block: [UInt8], counter: UInt64, last: Bool) {
        var m = [UInt64](repeating: 0, count: 16)
        for i in 0..<16 {
            var w: UInt64 = 0
            for b in 0..<8 { w |= UInt64(block[8 * i + b]) << (8 * b) }
            m[i] = w
        }
        var v = h + iv
        v[12] ^= counter
        if last { v[14] ^= ~0 }
        for round in 0..<12 {
            let s = sigma[round]
            g(&v, 0, 4, 8, 12, m[s[0]], m[s[1]])
            g(&v, 1, 5, 9, 13, m[s[2]], m[s[3]])
            g(&v, 2, 6, 10, 14, m[s[4]], m[s[5]])
            g(&v, 3, 7, 11, 15, m[s[6]], m[s[7]])
            g(&v, 0, 5, 10, 15, m[s[8]], m[s[9]])
            g(&v, 1, 6, 11, 12, m[s[10]], m[s[11]])
            g(&v, 2, 7, 8, 13, m[s[12]], m[s[13]])
            g(&v, 3, 4, 9, 14, m[s[14]], m[s[15]])
        }
        for i in 0..<8 { h[i] ^= v[i] ^ v[i + 8] }
    }

    private static func g(_ v: inout [UInt64], _ a: Int, _ b: Int, _ c: Int, _ d: Int, _ x: UInt64, _ y: UInt64) {
        v[a] = v[a] &+ v[b] &+ x
        v[d] = ((v[d] ^ v[a]) >> 32) | ((v[d] ^ v[a]) << 32)
        v[c] = v[c] &+ v[d]
        v[b] = ((v[b] ^ v[c]) >> 24) | ((v[b] ^ v[c]) << 40)
        v[a] = v[a] &+ v[b] &+ y
        v[d] = ((v[d] ^ v[a]) >> 16) | ((v[d] ^ v[a]) << 48)
        v[c] = v[c] &+ v[d]
        v[b] = ((v[b] ^ v[c]) >> 63) | ((v[b] ^ v[c]) << 1)
    }
}
