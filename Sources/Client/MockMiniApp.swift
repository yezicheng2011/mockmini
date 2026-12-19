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
                    VStack(alignment: .leading, spacing: 2) {
                        Text(node.name).font(.headline)
                        Text("\(node.type)  \(node.server):\(node.port)")
                            .font(.caption)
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
                    Button(model.running ? "断开" : "连接") { model.toggle() }
                        .keyboardShortcut(.defaultAction)
                        .disabled(model.selected == nil)
                    Button("导入分享链接") { model.showImport = true }
                    Button("删除节点") { model.deleteSelected() }
                        .disabled(model.selected == nil || model.running)
                }
                Toggle("连接时设置系统代理", isOn: $model.useSystemProxy)
                    .disabled(model.running)
                Text("本地混合代理：127.0.0.1:\(String(LocalProxy.port))，支持 SOCKS5 和 HTTP CONNECT。")
                    .font(.callout)
                    .foregroundStyle(.secondary)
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

    private let proxy = LocalProxy()
    private let storeURL: URL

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
            DispatchQueue.main.async { self?.status = text }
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
        if running {
            proxy.stop()
            if useSystemProxy { SystemProxy.disable() }
            running = false
            status = "未连接"
            return
        }
        guard let node = selected else { return }
        do {
            try proxy.start(node: node)
            if useSystemProxy { try SystemProxy.enable(port: LocalProxy.port) }
            running = true
            status = "已连接 \(node.name)，代理 127.0.0.1:\(LocalProxy.port)"
        } catch {
            proxy.stop()
            status = error.localizedDescription
        }
    }

    private func save() {
        if let data = try? JSONEncoder().encode(nodes) {
            try? data.write(to: storeURL, options: .atomic)
        }
    }
}
