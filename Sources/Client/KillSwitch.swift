import Foundation

/// pf anchor that drops outbound traffic except loopback, DHCP, and the active proxy server.
/// Applying it asks for administrator rights. Rules stay in place after an unexpected disconnect
/// so traffic cannot fall back to a direct path. An intentional disconnect removes the anchor.
enum KillSwitch {
    static let anchor = "com.mockmini.killswitch"

    static func rules(serverAddresses: [String], port: UInt16) -> String {
        var lines = [
            "block drop out all",
            "pass out quick on lo0 all",
            "pass out quick proto udp from any port 68 to any port 67",
        ]
        for address in serverAddresses {
            let host = address.contains(":") ? address : address
            lines.append("pass out quick proto tcp from any to \(host) port \(port)")
            lines.append("pass out quick proto udp from any to \(host) port \(port)")
        }
        return lines.joined(separator: "\n") + "\n"
    }

    static func resolve(_ host: String) throws -> [String] {
        if let literal = ProxyEndpointResolver.literalAddress(host) { return [literal] }
        return try ProxyEndpointResolver.addresses(host: host, port: 443)
    }

    static func enable(server: String, port: UInt16) throws {
        let addresses = try resolve(server)
        guard !addresses.isEmpty else {
            throw ProxyError.configuration("断线保护无法解析节点地址")
        }
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("mockmini-killswitch.conf")
        try rules(serverAddresses: addresses, port: port).write(to: file, atomically: true, encoding: .utf8)
        let command = """
        /sbin/pfctl -a \(anchor) -f \(shellQuote(file.path)) && /sbin/pfctl -e
        """
        let result = runAdmin(command)
        guard result.status == 0 else {
            throw ProxyError.configuration(result.output.isEmpty ? "断线保护需要管理员权限" : result.output)
        }
    }

    static func disable() {
        _ = runAdmin("/sbin/pfctl -a \(anchor) -F all")
    }

    private static func shellQuote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    private static func runAdmin(_ command: String) -> (status: Int32, output: String) {
        let script = "do shell script \(appleScriptQuote(command)) with administrator privileges"
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        process.arguments = ["-e", script]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        do { try process.run() } catch {
            return (1, error.localizedDescription)
        }
        process.waitUntilExit()
        let output = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        return (process.terminationStatus, output.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    private static func appleScriptQuote(_ value: String) -> String {
        "\"" + value.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
    }
}
