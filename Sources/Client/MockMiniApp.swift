import SwiftUI

@main
struct MockMiniApp: App {
    var body: some Scene {
        WindowGroup("MockMini") {
            ContentView()
                .frame(minWidth: 760, minHeight: 520)
        }
    }
}

struct ContentView: View {
    @StateObject private var model = ClientModel()

    var body: some View {
        NavigationSplitView {
            List(selection: $model.selectedID) {
                ForEach(model.nodes) { node in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(node.name).font(.headline)
                            Text("\(node.type)  \(node.server):\(node.port)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Text(model.latencyLabel(for: node.id))
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                    .tag(node.id)
                }
            }
            .navigationTitle("节点")
        } detail: {
            VStack(alignment: .leading, spacing: 16) {
                Text("MockMini").font(.largeTitle.bold())
                Text(model.status).foregroundStyle(.secondary)
                HStack {
                    Button(model.blocked ? "恢复网络" : (model.running ? "断开" : "连接")) { model.toggle() }
                        .keyboardShortcut(.defaultAction)
                        .disabled(model.selected == nil && !model.running && !model.blocked)
                    Button("导入分享链接") { model.showImport = true }
                    Button(model.testingLatency ? "测算中" : "延迟测算") { model.measureLatency() }
                        .disabled(model.nodes.isEmpty || model.testingLatency)
                    Button("删除节点") { model.deleteSelected() }
                        .disabled(model.selected == nil || model.running || model.blocked)
                }
                Toggle("连接时设置系统代理", isOn: $model.useSystemProxy)
                    .disabled(model.running || model.blocked)
                Toggle("意外断联时切断网络", isOn: $model.killSwitchEnabled)
                    .disabled(model.running || model.blocked)
                Text("本地混合代理：127.0.0.1:\(String(LocalProxy.port))，支持 SOCKS5 和 HTTP CONNECT。")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                GroupBox("本次连接流量") {
                    HStack(spacing: 24) {
                        labeled("上传", "\(TrafficFormat.bytes(model.upload))  \(TrafficFormat.rate(model.uploadRate))")
                        labeled("下载", "\(TrafficFormat.bytes(model.download))  \(TrafficFormat.rate(model.downloadRate))")
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                if let node = model.selected {
                    GroupBox("当前节点") {
                        VStack(alignment: .leading, spacing: 6) {
                            labeled("名称", node.name)
                            labeled("协议", node.type)
                            labeled("服务器", "\(node.server):\(node.port)")
                            labeled("传输", node.network ?? "tcp")
                            labeled("TLS", node.usesTLS ? "开" : "关")
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                } else {
                    Text("先导入 ss / vmess / vless / trojan / hysteria2 / tuic / socks / http / anytls / snell 链接，或 Clash 订阅。")
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }
            .padding(24)
        }
        .sheet(isPresented: $model.showImport) {
            ImportSheet(model: model)
        }
    }

    private func labeled(_ title: String, _ value: String) -> some View {
        HStack {
            Text(title).foregroundStyle(.secondary).frame(width: 64, alignment: .leading)
            Text(value)
        }
    }
}

struct ImportSheet: View {
    @ObservedObject var model: ClientModel
    @State private var text = ""
    @State private var error = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("导入节点").font(.title2.bold())
            Text("粘贴分享链接、Base64 订阅或 Clash 的 proxies 列表。")
                .foregroundStyle(.secondary)
            TextEditor(text: $text)
                .font(.body.monospaced())
                .frame(minHeight: 220)
                .border(Color.secondary.opacity(0.3))
            if !error.isEmpty { Text(error).foregroundStyle(.red) }
            HStack {
                Spacer()
                Button("取消") { model.showImport = false }
                Button("导入") {
                    do {
                        try model.importText(text)
                        model.showImport = false
                    } catch {
                        self.error = error.localizedDescription
                    }
                }
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 560, height: 380)
    }
}

final class ClientModel: ObservableObject {
    @Published var nodes: [ProxyNode] = []
    @Published var selectedID: String?
    @Published var running = false
    @Published var status = "未连接"
    @Published var showImport = false
    @Published var useSystemProxy = true
    @Published var killSwitchEnabled = true
    @Published var blocked = false
    @Published var testingLatency = false
    @Published var latencies: [String: Int?] = [:]
    @Published var upload: UInt64 = 0
    @Published var download: UInt64 = 0
    @Published var uploadRate: UInt64 = 0
    @Published var downloadRate: UInt64 = 0

    private let proxy = LocalProxy()
    private let storeURL: URL
    private var trafficTimer: Timer?
    private var healthTimer: Timer?
    private var lastTraffic = (upload: UInt64(0), download: UInt64(0))
    private var healthFailures = 0
    private var killSwitchArmed = false
    private var systemProxyApplied = false

    var selected: ProxyNode? { nodes.first(where: { $0.id == selectedID }) }

    init() {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        let folder = base.appendingPathComponent("MockMini", isDirectory: true)
        try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        storeURL = folder.appendingPathComponent("nodes.json")
        if let data = try? Data(contentsOf: storeURL),
           let saved = try? JSONDecoder().decode([ProxyNode].self, from: data) {
            nodes = saved
            selectedID = saved.first?.id
        }
        proxy.onStatus = { [weak self] text in
            DispatchQueue.main.async {
                guard let self, !self.blocked else { return }
                if text.hasPrefix("本地代理失败") { self.status = text }
            }
        }
        proxy.onFailure = { [weak self] message in
            DispatchQueue.main.async { self?.trip(message) }
        }
    }

    func latencyLabel(for id: String) -> String {
        guard let value = latencies[id] else { return "—" }
        guard let ms = value else { return "超时" }
        return "\(ms) ms"
    }

    func measureLatency() {
        guard !nodes.isEmpty, !testingLatency else { return }
        testingLatency = true
        let targets = nodes
        let group = DispatchGroup()
        for node in targets {
            group.enter()
            LatencyProbe.measure(host: node.server, port: node.port) { [weak self] ms in
                DispatchQueue.main.async {
                    self?.latencies[node.id] = ms
                    group.leave()
                }
            }
        }
        group.notify(queue: .main) { [weak self] in
            self?.testingLatency = false
            self?.status = "延迟测算完成"
        }
    }

    func importText(_ text: String) throws {
        let imported = try ShareLink.parse(text)
        nodes.append(contentsOf: imported)
        if selectedID == nil { selectedID = imported.first?.id }
        save()
        status = "已导入 \(imported.count) 个节点"
    }

    func deleteSelected() {
        guard let selectedID else { return }
        nodes.removeAll { $0.id == selectedID }
        self.selectedID = nodes.first?.id
        save()
    }

    func toggle() {
        if running || blocked {
            restoreNetwork()
            return
        }
        guard let node = selected else { return }
        do {
            try proxy.start(node: node)
            if useSystemProxy {
                try SystemProxy.enable(port: LocalProxy.port)
                systemProxyApplied = true
            }
            if killSwitchEnabled {
                do {
                    try KillSwitch.enable(server: node.server, port: node.port)
                    killSwitchArmed = true
                } catch {
                    status = "已连接，但断线保护未启用：\(error.localizedDescription)"
                }
            }
            running = true
            blocked = false
            healthFailures = 0
            startMonitors()
            if !status.hasPrefix("已连接，但断线保护") {
                status = "已连接 \(node.name)，代理 127.0.0.1:\(String(LocalProxy.port))"
            }
        } catch {
            proxy.stop()
            if systemProxyApplied { SystemProxy.disable(); systemProxyApplied = false }
            status = error.localizedDescription
        }
    }

    private func trip(_ reason: String) {
        guard running, !blocked else { return }
        blocked = true
        running = false
        healthTimer?.invalidate()
        healthTimer = nil
        proxy.block()
        status = "连接意外中断，已切断网络。\(reason)"
    }

    private func restoreNetwork() {
        healthTimer?.invalidate()
        healthTimer = nil
        trafficTimer?.invalidate()
        trafficTimer = nil
        proxy.stop()
        if killSwitchArmed {
            KillSwitch.disable()
            killSwitchArmed = false
        }
        if systemProxyApplied {
            SystemProxy.disable()
            systemProxyApplied = false
        }
        running = false
        blocked = false
        uploadRate = 0
        downloadRate = 0
        status = "未连接"
    }

    private func startMonitors() {
        lastTraffic = proxy.traffic.snapshot()
        trafficTimer?.invalidate()
        trafficTimer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
            self?.refreshTraffic()
        }
        healthTimer?.invalidate()
        guard let node = selected, !node.isQUIC else { return }
        healthTimer = Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { [weak self] _ in
            self?.checkHealth(node)
        }
    }

    private func refreshTraffic() {
        let now = proxy.traffic.snapshot()
        uploadRate = now.upload >= lastTraffic.upload ? now.upload - lastTraffic.upload : 0
        downloadRate = now.download >= lastTraffic.download ? now.download - lastTraffic.download : 0
        lastTraffic = now
        upload = now.upload
        download = now.download
    }

    private func checkHealth(_ node: ProxyNode) {
        guard running, !blocked else { return }
        LatencyProbe.measure(host: node.server, port: node.port, timeout: 3) { [weak self] ms in
            DispatchQueue.main.async {
                guard let self, self.running, !self.blocked else { return }
                if ms == nil {
                    self.healthFailures += 1
                    if self.healthFailures >= 2 {
                        self.trip("节点 \(node.server):\(node.port) 连续无法连通")
                    }
                } else {
                    self.healthFailures = 0
                    self.latencies[node.id] = ms
                }
            }
        }
    }

    private func save() {
        if let data = try? JSONEncoder().encode(nodes) {
            try? data.write(to: storeURL, options: .atomic)
        }
    }
}
