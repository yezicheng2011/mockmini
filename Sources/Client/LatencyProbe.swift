import Foundation
import Network

/// TCP handshake latency to a node. A nil result means the port did not accept a connection before the timeout.
enum LatencyProbe {
    static func measure(host: String, port: UInt16, timeout: TimeInterval = 3,
                        completion: @escaping (Int?) -> Void) {
        let queue = DispatchQueue(label: "mockmini.latency")
        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            completion(nil)
            return
        }
        let connection = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: .tcp)
        let started = DispatchTime.now()
        let finished = FinishFlag()
        func finish(_ value: Int?) {
            guard finished.take() else { return }
            connection.cancel()
            completion(value)
        }
        connection.stateUpdateHandler = { state in
            switch state {
            case .ready:
                let elapsed = DispatchTime.now().uptimeNanoseconds - started.uptimeNanoseconds
                finish(Int(elapsed / 1_000_000))
            case .failed, .cancelled:
                finish(nil)
            default:
                break
            }
        }
        connection.start(queue: queue)
        queue.asyncAfter(deadline: .now() + timeout) { finish(nil) }
    }
}

private final class FinishFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var open = true
    func take() -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard open else { return false }
        open = false
        return true
    }
}
