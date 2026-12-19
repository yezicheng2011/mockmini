import Foundation

/// Parses the share links and subscription text a client imports.
/// Supported schemes: ss, vmess, vless, trojan, hysteria2, hy2, tuic, socks, socks5,
/// http, https, anytls, snell. A subscription may be plain lines or standard base64
/// of those lines. Clash-style `proxies:` lists are read for the same fields.
enum ShareLink {
    static func parse(_ text: String) throws -> [ProxyNode] {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw ProxyError.configuration("Subscription is empty") }
        if trimmed.contains("proxies:") || trimmed.contains("proxy-groups:") {
            let nodes = clashProxies(trimmed)
            if !nodes.isEmpty { return nodes }
        }
        let body: String
        if trimmed.contains("://") {
            body = trimmed
        } else if let decoded = decodeBase64(trimmed.replacingOccurrences(of: "\n", with: "")),
                  let plain = String(data: decoded, encoding: .utf8), plain.contains("://") {
            body = plain
        } else {
            throw ProxyError.configuration("No share links found")
        }
        var nodes = [ProxyNode]()
        var failures = [String]()
        for raw in body.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            do { nodes.append(try parseLine(line)) }
            catch { failures.append(line.prefix(24) + ": \(error.localizedDescription)") }
        }
        if nodes.isEmpty {
            throw ProxyError.configuration(failures.first ?? "No supported share links")
        }
        return nodes
    }

    static func parseLine(_ line: String) throws -> ProxyNode {
        guard let schemeEnd = line.range(of: "://") else {
            throw ProxyError.configuration("Share link is missing a scheme")
        }
        let scheme = line[..<schemeEnd.lowerBound].lowercased()
        let rest = String(line[schemeEnd.upperBound...])
        switch scheme {
        case "ss": return try shadowsocks(rest)
        case "vmess": return try vmess(rest)
        case "vless": return try urlNode(rest, type: "vless", defaultPort: 443, tlsDefault: false)
        case "trojan": return try urlNode(rest, type: "trojan", defaultPort: 443, tlsDefault: true)
        case "hysteria2", "hy2": return try urlNode(rest, type: "hysteria2", defaultPort: 443, tlsDefault: true)
        case "tuic": return try urlNode(rest, type: "tuic", defaultPort: 443, tlsDefault: true)
        case "socks", "socks5": return try urlNode(rest, type: "socks5", defaultPort: 1080, tlsDefault: false)
        case "http": return try urlNode(rest, type: "http", defaultPort: 8080, tlsDefault: false)
        case "https": return try urlNode(rest, type: "https", defaultPort: 443, tlsDefault: true)
        case "anytls": return try urlNode(rest, type: "anytls", defaultPort: 443, tlsDefault: true)
        case "snell": return try urlNode(rest, type: "snell", defaultPort: 443, tlsDefault: false)
        default: throw ProxyError.unsupported("Unsupported share-link scheme \(scheme)")
        }
    }

    private static func shadowsocks(_ rest: String) throws -> ProxyNode {
        let (withoutFragment, name) = splitFragment(rest)
        let decoded: String
        if withoutFragment.contains("@") {
            decoded = withoutFragment
        } else if let data = decodeBase64(withoutFragment), let text = String(data: data, encoding: .utf8) {
            decoded = text
        } else {
            throw ProxyError.configuration("Shadowsocks link is not valid base64")
        }
        guard let at = decoded.lastIndex(of: "@") else {
            throw ProxyError.configuration("Shadowsocks link is missing a server")
        }
        var userinfo = String(decoded[..<at])
        if !userinfo.contains(":"), let data = decodeBase64(userinfo), let text = String(data: data, encoding: .utf8) {
            userinfo = text
        }
        guard let colon = userinfo.firstIndex(of: ":") else {
            throw ProxyError.configuration("Shadowsocks link is missing a cipher")
        }
        let cipher = percentDecode(String(userinfo[..<colon]))
        let password = percentDecode(String(userinfo[userinfo.index(after: colon)...]))
        let (host, port) = try hostPort(String(decoded[decoded.index(after: at)...]), defaultPort: 8388)
        let node = ProxyNode(id: UUID().uuidString, name: name.isEmpty ? host : name, type: "ss",
                             server: host, port: port, cipher: cipher, password: password, udp: true)
        try node.validate()
        return node
    }

    private static func vmess(_ rest: String) throws -> ProxyNode {
        let payload = rest.split(separator: "#", maxSplits: 1).first.map(String.init) ?? rest
        guard let data = decodeBase64(payload),
              let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw ProxyError.configuration("VMess link is not valid base64 JSON")
        }
        let host = string(object["add"]) ?? ""
        let port = UInt16(string(object["port"]) ?? "") ?? 0
        let network = string(object["net"]) ?? "tcp"
        let tlsFlag = string(object["tls"]) ?? ""
        var node = ProxyNode(
            id: UUID().uuidString,
            name: string(object["ps"]) ?? host,
            type: "vmess",
            server: host,
            port: port,
            cipher: string(object["scy"]) ?? "auto",
            uuid: string(object["id"]),
            alterId: Int(string(object["aid"]) ?? "0") ?? 0,
            tls: tlsFlag == "tls" || tlsFlag == "reality",
            serverName: string(object["sni"]) ?? string(object["host"]),
            network: network == "h2" ? "tcp" : network,
            wsPath: string(object["path"]),
            wsHost: string(object["host"]),
            udp: true,
            serviceName: string(object["path"])
        )
        if network == "grpc" { node.serviceName = string(object["path"]) }
        try node.validate()
        return node
    }

    private static func urlNode(_ rest: String, type: String, defaultPort: UInt16, tlsDefault: Bool) throws -> ProxyNode {
        let (withoutFragment, fragment) = splitFragment(rest)
        let querySplit = withoutFragment.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
        let authority = String(querySplit[0])
        let query = querySplit.count > 1 ? parseQuery(String(querySplit[1])) : [:]
        let userinfo: String
        let hostPortText: String
        if let at = authority.lastIndex(of: "@") {
            userinfo = percentDecode(String(authority[..<at]))
            hostPortText = String(authority[authority.index(after: at)...])
        } else {
            userinfo = ""
            hostPortText = authority
        }
        let (host, port) = try hostPort(hostPortText, defaultPort: defaultPort)
        var username: String?
        var password: String?
        var uuid: String?
        if type == "vless" || type == "tuic" {
            if let colon = userinfo.firstIndex(of: ":"), type == "tuic" {
                uuid = String(userinfo[..<colon])
                password = String(userinfo[userinfo.index(after: colon)...])
            } else if type == "vless" {
                uuid = userinfo
            } else {
                uuid = userinfo
            }
        } else if type == "socks5" || type == "http" || type == "https" {
            if let colon = userinfo.firstIndex(of: ":") {
                username = String(userinfo[..<colon])
                password = String(userinfo[userinfo.index(after: colon)...])
            } else if !userinfo.isEmpty {
                username = userinfo
            }
        } else {
            password = userinfo
        }
        let security = (query["security"] ?? "").lowercased()
        let network = (query["type"] ?? query["network"] ?? "tcp").lowercased()
        var tls = tlsDefault
        if security == "tls" || security == "reality" || query["tls"] == "1" { tls = true }
        if security == "none" || query["tls"] == "0" { tls = false }
        if type == "trojan" && security.isEmpty { tls = true }
        var node = ProxyNode(
            id: UUID().uuidString,
            name: fragment.isEmpty ? host : fragment,
            type: type,
            server: host,
            port: port,
            cipher: query["encryption"] ?? query["cipher"],
            password: password ?? query["password"] ?? query["auth"],
            uuid: uuid ?? query["uuid"],
            tls: tls,
            serverName: query["sni"] ?? query["peer"] ?? query["servername"],
            network: network == "gun" ? "grpc" : network,
            wsPath: query["path"] ?? query["servicename"],
            wsHost: query["host"],
            udp: true,
            flow: query["flow"],
            realityPublicKey: query["pbk"],
            realityShortId: query["sid"],
            clientFingerprint: query["fp"],
            username: username,
            serviceName: query["servicename"] ?? query["service"]
        )
        if type == "vless", node.cipher == nil { node.cipher = "none" }
        try node.validate()
        return node
    }

    private static func clashProxies(_ text: String) -> [ProxyNode] {
        var nodes = [ProxyNode]()
        var current = [String: String]()
        func flush() {
            guard let type = current["type"], let server = current["server"],
                  let port = UInt16(current["port"] ?? "") else { current.removeAll(); return }
            var network = current["network"] ?? "tcp"
            if network == "gun" { network = "grpc" }
            let tls = ["true", "tls", "reality"].contains((current["tls"] ?? "").lowercased())
                || current["reality-opts"] != nil
            let node = ProxyNode(
                id: UUID().uuidString,
                name: current["name"] ?? server,
                type: type == "ss" ? "ss" : type,
                server: server,
                port: port,
                cipher: current["cipher"] ?? current["encryption"],
                password: current["password"] ?? current["psk"] ?? current["auth"],
                uuid: current["uuid"],
                alterId: Int(current["alterId"] ?? current["alterid"] ?? "0"),
                tls: tls || type == "trojan" || type == "hysteria2" || type == "tuic" || type == "anytls",
                serverName: current["servername"] ?? current["sni"] ?? current["peer"],
                network: network,
                wsPath: current["path"] ?? current["ws-path"],
                wsHost: current["host"] ?? current["ws-host"],
                udp: true,
                flow: current["flow"],
                realityPublicKey: current["public-key"],
                realityShortId: current["short-id"],
                username: current["username"],
                serviceName: current["grpc-service-name"] ?? current["serviceName"]
            )
            if (try? node.validate()) != nil { nodes.append(node) }
            current.removeAll()
        }
        var inProxies = false
        for raw in text.split(whereSeparator: \.isNewline) {
            let line = String(raw)
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("proxies:") { inProxies = true; continue }
            if inProxies, !line.hasPrefix(" "), !line.hasPrefix("\t"), !trimmed.hasPrefix("-"), trimmed.hasSuffix(":") {
                flush(); break
            }
            guard inProxies else { continue }
            if trimmed.hasPrefix("- ") {
                flush()
                let item = String(trimmed.dropFirst(2))
                if let colon = item.firstIndex(of: ":") {
                    current[String(item[..<colon]).trimmingCharacters(in: .whitespaces)] =
                        unquote(String(item[item.index(after: colon)...]))
                }
                continue
            }
            if let colon = trimmed.firstIndex(of: ":") {
                let key = String(trimmed[..<colon]).trimmingCharacters(in: .whitespaces)
                let value = unquote(String(trimmed[trimmed.index(after: colon)...]))
                if ["name", "type", "server", "port", "cipher", "password", "uuid", "alterId", "tls",
                    "servername", "sni", "network", "udp", "flow", "username", "psk", "auth",
                    "public-key", "short-id", "skip-cert-verify"].contains(key) || current[key] == nil {
                    if key != "skip-cert-verify" { current[key] = value }
                }
            }
        }
        flush()
        return nodes
    }

    private static func splitFragment(_ rest: String) -> (String, String) {
        guard let hash = rest.firstIndex(of: "#") else { return (rest, "") }
        return (String(rest[..<hash]), percentDecode(String(rest[rest.index(after: hash)...])))
    }

    private static func hostPort(_ text: String, defaultPort: UInt16) throws -> (String, UInt16) {
        let value = text.split(separator: "/").first.map(String.init) ?? text
        if value.hasPrefix("["), let end = value.firstIndex(of: "]") {
            let host = String(value[value.index(after: value.startIndex)..<end])
            let portText = value[value.index(after: end)...].drop(while: { $0 == ":" })
            return (host, UInt16(portText) ?? defaultPort)
        }
        if let colon = value.lastIndex(of: ":"), !value[..<colon].contains(":") {
            let host = String(value[..<colon])
            guard let port = UInt16(value[value.index(after: colon)...]) else {
                throw ProxyError.configuration("Share link port is invalid")
            }
            return (host, port)
        }
        guard !value.isEmpty else { throw ProxyError.configuration("Share link is missing a host") }
        return (value, defaultPort)
    }

    private static func parseQuery(_ query: String) -> [String: String] {
        var result = [String: String]()
        for pair in query.split(separator: "&") {
            let parts = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            let key = percentDecode(String(parts[0])).lowercased()
            let value = parts.count > 1 ? percentDecode(String(parts[1])) : ""
            result[key] = value
        }
        return result
    }

    private static func percentDecode(_ text: String) -> String {
        text.removingPercentEncoding ?? text
    }

    private static func decodeBase64(_ text: String) -> Data? {
        var value = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        let remainder = value.count % 4
        if remainder != 0 { value += String(repeating: "=", count: 4 - remainder) }
        return Data(base64Encoded: value)
    }

    private static func string(_ value: Any?) -> String? {
        if let text = value as? String { return text }
        if let number = value as? NSNumber { return number.stringValue }
        return nil
    }

    private static func unquote(_ text: String) -> String {
        var value = text.trimmingCharacters(in: .whitespaces)
        if value.hasPrefix("\""), value.hasSuffix("\""), value.count >= 2 {
            value = String(value.dropFirst().dropLast())
        }
        if value.hasPrefix("'"), value.hasSuffix("'"), value.count >= 2 {
            value = String(value.dropFirst().dropLast())
        }
        return value
    }
}
