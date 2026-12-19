import Foundation

// Original BLAKE3 from the public specification (hash, keyed hash, derive_key).
// Shadowsocks 2022 derives session subkeys with blake3::derive_key.
// https://github.com/BLAKE3-team/BLAKE3-specs/blob/master/blake3.pdf
enum BLAKE3 {
    static let digestLength = 32
    private static let blockLen = 64
    private static let chunkLen = 1024
    private static let chunkStart: UInt32 = 1 << 0
    private static let chunkEnd: UInt32 = 1 << 1
    private static let parent: UInt32 = 1 << 2
    private static let root: UInt32 = 1 << 3
    private static let keyedHash: UInt32 = 1 << 4
    private static let deriveKeyContext: UInt32 = 1 << 5
    private static let deriveKeyMaterial: UInt32 = 1 << 6
    private static let iv: [UInt32] = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
        0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
    ]
    private static let msgPermutation = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]

    static func hash(_ data: Data) -> Data { hash(data, key: iv, flags: 0) }

    static func deriveKey(context: String, material: Data) -> Data {
        let contextKey = hash(Data(context.utf8), key: iv, flags: deriveKeyContext)
        return hash(material, key: words(contextKey), flags: deriveKeyMaterial)
    }

    private static func hash(_ data: Data, key: [UInt32], flags: UInt32) -> Data {
        var hasher = Hasher(key: key, flags: flags)
        hasher.update(data)
        return hasher.finalize()
    }

    private static func words(_ data: Data) -> [UInt32] {
        let bytes = [UInt8](data)
        var out = [UInt32]()
        for i in 0..<8 {
            let w = UInt32(bytes[4 * i])
                | (UInt32(bytes[4 * i + 1]) << 8)
                | (UInt32(bytes[4 * i + 2]) << 16)
                | (UInt32(bytes[4 * i + 3]) << 24)
            out.append(w)
        }
        return out
    }

    private struct Hasher {
        var key: [UInt32]
        var flags: UInt32
        var chunk = ChunkState()
        var cvStack = [[UInt32]]()

        init(key: [UInt32], flags: UInt32) {
            self.key = key
            self.flags = flags
            chunk = ChunkState(key: key, chunkCounter: 0, flags: flags)
        }

        mutating func update(_ data: Data) {
            let input = [UInt8](data)
            var offset = 0
            while offset < input.count {
                if chunk.length == BLAKE3.chunkLen {
                    let cv = chunk.chainingValue()
                    addChunkCV(cv, totalChunks: chunk.chunkCounter + 1)
                    chunk = ChunkState(key: key, chunkCounter: chunk.chunkCounter + 1, flags: flags)
                }
                let take = min(input.count - offset, BLAKE3.chunkLen - chunk.length)
                chunk.update(Array(input[offset..<(offset + take)]))
                offset += take
            }
        }

        mutating func addChunkCV(_ cv: [UInt32], totalChunks: UInt64) {
            var cv = cv
            var total = totalChunks
            while total & 1 == 0 {
                cv = BLAKE3.parentCV(left: cvStack.removeLast(), right: cv, key: key, flags: flags)
                total >>= 1
            }
            cvStack.append(cv)
        }

        func finalize() -> Data {
            var output = chunk.output()
            var remaining = cvStack.count
            while remaining > 0 {
                remaining -= 1
                output = BLAKE3.parentOutput(left: cvStack[remaining], right: output.chainingValue(),
                                             key: key, flags: flags)
            }
            return output.rootBytes()
        }
    }

    private struct ChunkState {
        var cv: [UInt32]
        var chunkCounter: UInt64
        var block = [UInt8](repeating: 0, count: BLAKE3.blockLen)
        var blockLen = 0
        var blocksCompressed = 0
        var flags: UInt32
        var length: Int { blocksCompressed * BLAKE3.blockLen + blockLen }

        init(key: [UInt32] = BLAKE3.iv, chunkCounter: UInt64 = 0, flags: UInt32 = 0) {
            cv = key
            self.chunkCounter = chunkCounter
            self.flags = flags
        }

        mutating func update(_ input: [UInt8]) {
            var offset = 0
            while offset < input.count {
                if blockLen == BLAKE3.blockLen {
                    cv = Array(compress(cv, block: block, counter: chunkCounter,
                                        blockLen: UInt32(BLAKE3.blockLen),
                                        flags: flags | startFlag()).prefix(8))
                    blocksCompressed += 1
                    block = [UInt8](repeating: 0, count: BLAKE3.blockLen)
                    blockLen = 0
                }
                let take = min(input.count - offset, BLAKE3.blockLen - blockLen)
                for i in 0..<take { block[blockLen + i] = input[offset + i] }
                blockLen += take
                offset += take
            }
        }

        func output() -> Output {
            Output(inputCV: cv, block: block, blockLen: UInt32(blockLen),
                   counter: chunkCounter, flags: flags | startFlag() | BLAKE3.chunkEnd)
        }

        func chainingValue() -> [UInt32] { output().chainingValue() }
        private func startFlag() -> UInt32 { blocksCompressed == 0 ? BLAKE3.chunkStart : 0 }
    }

    private struct Output {
        var inputCV: [UInt32]
        var block: [UInt8]
        var blockLen: UInt32
        var counter: UInt64
        var flags: UInt32

        func chainingValue() -> [UInt32] {
            Array(compress(inputCV, block: block, counter: counter, blockLen: blockLen, flags: flags).prefix(8))
        }

        func rootBytes() -> Data {
            let words = compress(inputCV, block: block, counter: 0, blockLen: blockLen, flags: flags | BLAKE3.root)
            var out = Data(capacity: 32)
            for word in words.prefix(8) {
                out.append(UInt8(word & 0xff))
                out.append(UInt8((word >> 8) & 0xff))
                out.append(UInt8((word >> 16) & 0xff))
                out.append(UInt8((word >> 24) & 0xff))
            }
            return out
        }
    }

    private static func parentOutput(left: [UInt32], right: [UInt32], key: [UInt32], flags: UInt32) -> Output {
        var block = [UInt8](repeating: 0, count: 64)
        for i in 0..<8 {
            store(left[i], into: &block, at: 4 * i)
            store(right[i], into: &block, at: 32 + 4 * i)
        }
        return Output(inputCV: key, block: block, blockLen: 64, counter: 0, flags: parent | flags)
    }

    private static func parentCV(left: [UInt32], right: [UInt32], key: [UInt32], flags: UInt32) -> [UInt32] {
        parentOutput(left: left, right: right, key: key, flags: flags).chainingValue()
    }

    private static func store(_ word: UInt32, into block: inout [UInt8], at offset: Int) {
        block[offset] = UInt8(word & 0xff)
        block[offset + 1] = UInt8((word >> 8) & 0xff)
        block[offset + 2] = UInt8((word >> 16) & 0xff)
        block[offset + 3] = UInt8((word >> 24) & 0xff)
    }

    private static func compress(_ cv: [UInt32], block: [UInt8], counter: UInt64,
                                 blockLen: UInt32, flags: UInt32) -> [UInt32] {
        var m = [UInt32](repeating: 0, count: 16)
        for i in 0..<16 {
            let o = 4 * i
            m[i] = UInt32(block[o]) | UInt32(block[o + 1]) << 8 | UInt32(block[o + 2]) << 16 | UInt32(block[o + 3]) << 24
        }
        var state: [UInt32] = cv + iv.prefix(4) + [
            UInt32(counter & 0xffff_ffff), UInt32(counter >> 32), blockLen, flags,
        ]
        for round in 0..<7 {
            g(&state, 0, 4, 8, 12, m[0], m[1])
            g(&state, 1, 5, 9, 13, m[2], m[3])
            g(&state, 2, 6, 10, 14, m[4], m[5])
            g(&state, 3, 7, 11, 15, m[6], m[7])
            g(&state, 0, 5, 10, 15, m[8], m[9])
            g(&state, 1, 6, 11, 12, m[10], m[11])
            g(&state, 2, 7, 8, 13, m[12], m[13])
            g(&state, 3, 4, 9, 14, m[14], m[15])
            if round < 6 {
                var next = [UInt32](repeating: 0, count: 16)
                for i in 0..<16 { next[i] = m[msgPermutation[i]] }
                m = next
            }
        }
        for i in 0..<8 {
            state[i] ^= state[i + 8]
            state[i + 8] ^= cv[i]
        }
        return state
    }

    private static func g(_ state: inout [UInt32], _ a: Int, _ b: Int, _ c: Int, _ d: Int, _ x: UInt32, _ y: UInt32) {
        state[a] = state[a] &+ state[b] &+ x
        state[d] = rotate(state[d] ^ state[a], 16)
        state[c] = state[c] &+ state[d]
        state[b] = rotate(state[b] ^ state[c], 12)
        state[a] = state[a] &+ state[b] &+ y
        state[d] = rotate(state[d] ^ state[a], 8)
        state[c] = state[c] &+ state[d]
        state[b] = rotate(state[b] ^ state[c], 7)
    }

    private static func rotate(_ x: UInt32, _ n: UInt32) -> UInt32 { (x >> n) | (x << (32 - n)) }
}
