import Foundation

/// Byte counters for the local proxy. Upload is client-to-node, download is node-to-client.
final class TrafficMeter: @unchecked Sendable {
    private let lock = NSLock()
    private var upload: UInt64 = 0
    private var download: UInt64 = 0

    func addUpload(_ count: Int) {
        guard count > 0 else { return }
        lock.lock(); upload += UInt64(count); lock.unlock()
    }

    func addDownload(_ count: Int) {
        guard count > 0 else { return }
        lock.lock(); download += UInt64(count); lock.unlock()
    }

    func snapshot() -> (upload: UInt64, download: UInt64) {
        lock.lock(); defer { lock.unlock() }
        return (upload, download)
    }

    func reset() {
        lock.lock(); upload = 0; download = 0; lock.unlock()
    }
}

enum TrafficFormat {
    static func bytes(_ value: UInt64) -> String {
        let units = ["B", "KB", "MB", "GB", "TB"]
        var amount = Double(value)
        var unit = 0
        while amount >= 1024, unit < units.count - 1 {
            amount /= 1024
            unit += 1
        }
        if unit == 0 { return "\(value) B" }
        return String(format: "%.1f %@", amount, units[unit])
    }

    static func rate(_ bytesPerSecond: UInt64) -> String {
        bytes(bytesPerSecond) + "/s"
    }
}
