import Foundation

enum SystemProxy {
    static func services() -> [String] {
        let output = run(["-listallnetworkservices"])
        return output.split(whereSeparator: \.isNewline).map(String.init).filter { line in
            !line.isEmpty && !line.hasPrefix("An asterisk") && !line.hasPrefix("*")
        }
    }

    static func enable(port: UInt16) throws {
        let names = services()
        guard !names.isEmpty else { throw ProxyError.configuration("没有找到可设置的网络服务") }
        for name in names {
            _ = run(["-setwebproxy", name, "127.0.0.1", String(port)])
            _ = run(["-setsecurewebproxy", name, "127.0.0.1", String(port)])
            _ = run(["-setsocksfirewallproxy", name, "127.0.0.1", String(port)])
            _ = run(["-setwebproxystate", name, "on"])
            _ = run(["-setsecurewebproxystate", name, "on"])
            _ = run(["-setsocksfirewallproxystate", name, "on"])
        }
    }

    static func disable() {
        for name in services() {
            _ = run(["-setwebproxystate", name, "off"])
            _ = run(["-setsecurewebproxystate", name, "off"])
            _ = run(["-setsocksfirewallproxystate", name, "off"])
        }
    }

    @discardableResult
    private static func run(_ arguments: [String]) -> String {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/sbin/networksetup")
        process.arguments = arguments
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        try? process.run()
        process.waitUntilExit()
        return String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
    }
}
