import AppKit
import Combine
import Darwin
import ImageIO
import SwiftUI
import UniformTypeIdentifiers

// All protocol traffic stays in private, inherited process pipes. Passwords never appear
// in process arguments, preferences, files, HTTP requests or application logs.
@MainActor
final class EngineBridge {
    private var process: Process?
    private var input: FileHandle?
    private var output: FileHandle?
    private var buffer = Data()
    private var pending: [String: CheckedContinuation<[String: Any], Error>] = [:]
    private let writer = DispatchQueue(label: "org.keepassmac.engine.input")

    func start() throws {
        if process != nil { return }
        let task = Process()
        let stdinPipe = Pipe()
        let stdoutPipe = Pipe()
        let bundled = Bundle.main.resourceURL?.appendingPathComponent("engine/keepassmac-engine")
        if let bundled, FileManager.default.isExecutableFile(atPath: bundled.path) {
            task.executableURL = bundled
        } else if let python = ProcessInfo.processInfo.environment["KEEPASSMAC_PYTHON"],
                  let source = ProcessInfo.processInfo.environment["KEEPASSMAC_SOURCE"] {
            task.executableURL = URL(fileURLWithPath: python)
            task.arguments = ["-m", "keepassmac.bridge"]
            var environment = ProcessInfo.processInfo.environment
            environment["PYTHONPATH"] = source
            environment["PYTHONDONTWRITEBYTECODE"] = "1"
            task.environment = environment
        } else {
            throw KeePassMacError("The database engine is missing. Rebuild KeePassMac using scripts/build_macos.py.")
        }
        task.standardInput = stdinPipe
        task.standardOutput = stdoutPipe
        task.standardError = FileHandle.nullDevice
        task.terminationHandler = { [weak self] _ in
            DispatchQueue.main.async { self?.failed("The database engine stopped. Unlock the vault to reconnect.") }
        }
        stdoutPipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            DispatchQueue.main.async {
                guard let self else { return }
                if data.isEmpty { self.failed("The database engine disconnected.") }
                else { self.receive(data) }
            }
        }
        do { try task.run() }
        catch {
            stdoutPipe.fileHandleForReading.readabilityHandler = nil
            throw KeePassMacError("KeePassMac could not start its local database engine.")
        }
        process = task
        input = stdinPipe.fileHandleForWriting
        output = stdoutPipe.fileHandleForReading
    }

    func request(_ payload: [String: Any], timeout: TimeInterval? = nil) async throws -> [String: Any] {
        try start()
        let id = UUID().uuidString
        var message = payload
        message["id"] = id
        var encoded = try JSONSerialization.data(withJSONObject: message)
        encoded.append(0x0a)
        guard let input else { throw KeePassMacError("The vault is locked.") }
        return try await withCheckedThrowingContinuation { continuation in
            pending[id] = continuation
            if let timeout {
                DispatchQueue.main.asyncAfter(deadline: .now() + timeout) { [weak self] in
                    guard let self, let request = self.pending.removeValue(forKey: id) else { return }
                    self.stop()
                    request.resume(throwing: KeePassMacError(
                        "Unlocking timed out. Make sure the database and any key file are available offline, then try again."
                    ))
                }
            }
            writer.async { [weak self] in
                do { try input.write(contentsOf: encoded) }
                catch {
                    DispatchQueue.main.async { self?.failed("The database engine could not receive the request.") }
                }
            }
        }
    }

    private func receive(_ data: Data) {
        buffer.append(data)
        // Large attachment replies span many reads. Scan each partial chunk only once.
        guard data.contains(0x0a) else { return }
        while let end = buffer.firstIndex(of: 0x0a) {
            let line = buffer[..<end]
            buffer.removeSubrange(...end)
            guard let value = try? JSONSerialization.jsonObject(with: line) as? [String: Any],
                  let id = value["id"] as? String,
                  let continuation = pending.removeValue(forKey: id) else { continue }
            if let error = value["error"] as? String { continuation.resume(throwing: KeePassMacError(error)) }
            else { continuation.resume(returning: value["result"] as? [String: Any] ?? [:]) }
        }
    }

    private func failed(_ message: String) {
        let waiting = pending
        pending.removeAll()
        for continuation in waiting.values { continuation.resume(throwing: KeePassMacError(message)) }
    }

    func stop() {
        output?.readabilityHandler = nil
        process?.terminationHandler = nil
        try? input?.close()
        if let process, process.isRunning { process.terminate() }
        process = nil
        input = nil
        output = nil
        buffer = Data()
        failed("The vault was locked.")
    }
}

struct KeePassMacError: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

struct EntryRow: Identifiable, Decodable {
    var id: String
    var title: String
    var username: String
    var url: String
    var group: String
    var icon: VaultIconReference?
}

struct VaultGroup: Identifiable, Decodable {
    var id: String
    var name: String
    var depth: Int
    var icon: VaultIconReference?
}

struct VaultIconReference: Decodable {
    var builtin: Int?
    var custom: String?
}

enum EntryIconChange {
    case builtin(Int)
    case custom(String)
    case image(Data, CGImage)

    var payload: [String: Any] {
        switch self {
        case .builtin(let id): ["builtin": id]
        case .custom(let id): ["custom": id]
        case .image(let data, _): ["png": data.base64EncodedString()]
        }
    }
}

struct VaultIcon: View {
    let image: CGImage?
    let reference: VaultIconReference?
    let fallback: String
    let size: CGFloat

    var body: some View {
        Group {
            if let image {
                Image(decorative: image, scale: 1)
                    .resizable()
                    .scaledToFit()
            } else {
                Image(systemName: symbol)
                    .font(.system(size: size * 0.85))
            }
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }

    private var symbol: String {
        guard let id = reference?.builtin, Self.symbols.indices.contains(id) else { return fallback }
        return Self.symbols[id]
    }

    // Index order follows the KeePass KDBX standard IconID table.
    static let symbols = [
        "key", "network", "exclamationmark.triangle", "server.rack", "clipboard",
        "bubble.left.and.bubble.right", "shippingbox", "square.and.pencil", "powerplug",
        "person", "person.crop.rectangle", "camera", "wifi", "key.horizontal", "bolt",
        "scanner", "bookmark", "opticaldisc", "display", "envelope", "gearshape",
        "checklist", "doc.text", "desktopcomputer", "link", "tray", "externaldrive",
        "externaldrive.connected.to.line.below", "play.rectangle", "terminal.fill", "terminal",
        "printer", "chart.pie", "play.circle", "wrench", "globe", "doc.zipper", "percent",
        "folder.badge.person.crop", "clock", "magnifyingglass", "scribble.variable",
        "memorychip", "trash", "note.text", "xmark.circle", "questionmark.circle",
        "shippingbox", "folder", "folder.fill", "archivebox", "lock.open", "lock",
        "checkmark.circle", "signature", "photo", "person.crop.rectangle.stack",
        "tablecells", "key.fill", "hammer", "house", "star", "desktopcomputer",
        "server.rack", "apple.logo", "w.circle", "banknote", "seal", "iphone",
    ]

    nonisolated static func thumbnail(from encoded: String) -> CGImage? {
        guard let data = Data(base64Encoded: encoded),
              let source = CGImageSourceCreateWithData(data as CFData, nil) else { return nil }
        return thumbnail(from: source)
    }

    nonisolated static func importImage(from url: URL) -> EntryIconChange? {
        guard let source = CGImageSourceCreateWithURL(url as CFURL, nil),
              let image = thumbnail(from: source) else { return nil }
        let data = NSMutableData()
        guard let destination = CGImageDestinationCreateWithData(data, UTType.png.identifier as CFString, 1, nil) else {
            return nil
        }
        CGImageDestinationAddImage(destination, image, nil)
        guard CGImageDestinationFinalize(destination) else { return nil }
        return .image(data as Data, image)
    }

    private nonisolated static func thumbnail(from source: CGImageSource) -> CGImage? {
        let options = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceThumbnailMaxPixelSize: 64,
        ] as CFDictionary
        return CGImageSourceCreateThumbnailAtIndex(source, 0, options)
    }
}

struct EntryDetail: Identifiable, Decodable {
    var id: String
    var title: String
    var username: String
    var password: String
    var url: String
    var notes: String
    var group: String
    var icon: VaultIconReference?
    var custom: [String: String]
    var history: Int
    var attachments: [EntryAttachment]
}

struct EntryAttachment: Identifiable, Decodable {
    let id: Int
    let name: String
}

struct EntryVersion: Identifiable, Decodable {
    let id: Int
    let modified: Double?
    var label: String {
        let date = modified.map { Date(timeIntervalSince1970: $0).formatted(date: .abbreviated, time: .standard) }
        return "#\(id + 1)  ·  \(date ?? "Unknown date")"
    }
}

func decode<T: Decodable>(_ type: T.Type, _ value: Any) throws -> T {
    try JSONDecoder().decode(type, from: JSONSerialization.data(withJSONObject: value))
}

@MainActor
final class VaultTab: ObservableObject, Identifiable {
    @AppStorage("backupRetentionCount") private var backupRetentionCount = 1
    let id = UUID()
    let url: URL
    @Published var unlocked = false
    @Published var busy = false
    @Published var readOnly = true
    @Published var error: String?
    @Published var entries: [EntryRow] = []
    @Published var groups: [VaultGroup] = []
    @Published private var customIcons: [String: CGImage] = [:]
    @Published var detail: EntryDetail?
    @Published var query = "" { didSet { searchChanged() } }
    @Published var group = "" { didSet { searchChanged() } }
    @Published var selected: String? { didSet { selectionChanged() } }
    @Published var status = "Locked"
    @Published var columnVisibility: NavigationSplitViewVisibility = .all
    private var bridge: EngineBridge?
    private var session: String?
    @Published private(set) var generation = UUID()
    private var searchTask: Task<Void, Never>?
    private var detailTask: Task<Void, Never>?
    private var iconTask: Task<Void, Never>?
    private var listRevision = UUID()
    private var detailRevision = UUID()
    var name: String { url.deletingPathExtension().lastPathComponent }

    init(url: URL) { self.url = url }

    func unlock(password: String, keyfile: String, readOnly: Bool, create: Bool = false) async -> Bool {
        guard !busy else { return false }
        busy = true
        error = nil
        status = create ? "Creating your encrypted vault…" : "Deriving your key…"
        let engine = EngineBridge()
        bridge = engine
        let token = generation
        do {
            let response = try await engine.request([
                "command": create ? "create" : "open", "path": url.path,
                "password": password, "keyfile": keyfile, "read_only": readOnly,
            ], timeout: create ? nil : 60)
            guard token == generation else { return false }
            session = response["session"] as? String
            self.readOnly = response["read_only"] as? Bool ?? true
            groups = try decode([VaultGroup].self, response["groups"] ?? [])
            let iconData = response["custom_icons"] as? [String: String] ?? [:]
            if !iconData.isEmpty {
                iconTask = Task.detached(priority: .utility) { [weak self] in
                    var decoded: [String: CGImage] = [:]
                    for (id, encoded) in iconData {
                        guard !Task.isCancelled else { return }
                        decoded[id] = VaultIcon.thumbnail(from: encoded)
                    }
                    let icons = decoded
                    await MainActor.run { [weak self] in
                        guard let self, token == self.generation else { return }
                        self.customIcons.merge(icons) { current, _ in current }
                    }
                }
            }
            unlocked = true
            busy = false
            status = self.readOnly ? "Read-only · changes disabled" : "Encrypted backups before every save"
            await refresh()
            return true
        } catch {
            guard token == generation else { return false }
            engine.stop()
            bridge = nil
            busy = false
            status = "Could not unlock"
            self.error = error.localizedDescription
            return false
        }
    }

    func call(_ command: String, _ values: [String: Any] = [:]) async throws -> [String: Any] {
        guard let bridge, let session, unlocked else { throw KeePassMacError("Unlock this vault first.") }
        return try await bridge.request(values.merging(["command": command, "session": session]) { _, new in new })
    }

    func refresh() async {
        guard unlocked else { return }
        let token = generation
        let revision = UUID()
        listRevision = revision
        do {
            let response = try await call("list", ["query": query, "group": group])
            guard token == generation, revision == listRevision, !Task.isCancelled else { return }
            entries = try decode([EntryRow].self, response["entries"] ?? [])
            if let selected, entries.contains(where: { $0.id == selected }) { return }
            let next = entries.first?.id
            if selected != next { selected = next }
        } catch {
            if token == generation, revision == listRevision, !Task.isCancelled {
                self.error = error.localizedDescription
            }
        }
    }

    private func searchChanged() {
        searchTask?.cancel()
        guard unlocked else { return }
        searchTask = Task { [weak self] in
            do { try await Task.sleep(for: .milliseconds(150)) } catch { return }
            guard let self, !Task.isCancelled else { return }
            await self.refresh()
        }
    }

    private func selectionChanged() {
        detailTask?.cancel()
        detail = nil
        guard let selected, unlocked else { return }
        let token = generation
        let revision = UUID()
        detailRevision = revision
        detailTask = Task { [weak self] in
            guard let self else { return }
            do {
                let response = try await self.call("detail", ["entry": selected])
                guard token == self.generation, revision == self.detailRevision,
                      self.selected == selected, !Task.isCancelled else { return }
                self.detail = try decode(EntryDetail.self, response)
            } catch {
                if token == self.generation, revision == self.detailRevision, !Task.isCancelled {
                    self.error = error.localizedDescription
                }
            }
        }
    }

    func save(id: String?, fields: [String: String], icon: EntryIconChange?) async -> Bool {
        guard !busy, unlocked, !readOnly else { return false }
        busy = true
        error = nil
        status = "Saving encrypted vault…"
        let token = generation
        defer { if token == generation { busy = false } }
        do {
            var values: [String: Any] = ["fields": fields, "group": group, "backup_count": backupRetentionCount]
            if let id { values["entry"] = id }
            if let icon { values["icon"] = icon.payload }
            let result = try await call("save", values)
            guard token == generation else { return false }
            if case .image(_, let image) = icon,
               let reference = result["icon"] as? [String: Any],
               let customID = reference["custom"] as? String {
                customIcons[customID] = image
            }
            query = ""
            selected = result["entry"] as? String
            await refresh()
            guard token == generation else { return false }
            status = "Saved · previous encrypted version backed up"
            return true
        } catch {
            if token == generation {
                self.error = error.localizedDescription
                status = "Not saved · your previous vault is retained"
            }
            return false
        }
    }

    func restore(entry: String, version: Int) async throws {
        guard unlocked, !readOnly, !busy, selected == entry else {
            throw KeePassMacError("Reopen this entry in an editable vault.")
        }
        let token = generation
        busy = true
        status = "Restoring entry…"
        defer { if token == generation { busy = false } }
        do {
            _ = try await call("restore", ["entry": entry, "version": version, "backup_count": backupRetentionCount])
        } catch {
            if token == generation { status = "Entry not restored" }
            throw error
        }
        guard token == generation else { return }
        query = ""
        selected = entry
        await refresh()
        if token == generation { status = "Entry restored · previous version kept in history" }
    }

    func trash() async {
        guard !busy, !readOnly, let selected else { return }
        busy = true
        let token = generation
        defer { if token == generation { busy = false } }
        do {
            _ = try await call("trash", ["entry": selected, "backup_count": backupRetentionCount])
            guard token == generation else { return }
            self.selected = nil
            await refresh()
            status = "Moved to the database recycle bin"
        } catch { if token == generation { self.error = error.localizedDescription } }
    }

    func lock() {
        generation = UUID()
        searchTask?.cancel()
        detailTask?.cancel()
        iconTask?.cancel()
        iconTask = nil
        bridge?.stop()
        bridge = nil
        session = nil
        unlocked = false
        busy = false
        entries = []
        detail = nil
        groups = []
        customIcons = [:]
        selected = nil
        query = ""
        group = ""
        error = nil
        status = "Locked"
    }

    func customIcon(for reference: VaultIconReference?) -> CGImage? {
        guard let id = reference?.custom else { return nil }
        return customIcons[id]
    }

    var customIconIDs: [String] { customIcons.keys.sorted() }
}

struct NewVaultRequest: Identifiable {
    let id = UUID()
    let tab: VaultTab
}

@MainActor
final class Store: ObservableObject {
    private static let openVaultsKey = "openVaults"
    @AppStorage("lockAfterInactivity") private var lockAfterInactivity = false
    @Published private(set) var tabs: [VaultTab] = []
    @Published var active: UUID? { didSet { saveOpenVaults() } }
    @Published var newVaultRequest: NewVaultRequest?
    @Published var message: String?
    private var clipboardCount: Int?
    private var clipboardTask: Task<Void, Never>?
    private var idleTimer: Timer?
    private var monitors: [Any] = []
    private var observers: [NSObjectProtocol] = []
    private var lastActivity = ProcessInfo.processInfo.systemUptime
    private var previewLoaded = false
    private let remembersOpenVaults = !ProcessInfo.processInfo.arguments.contains("--preview")

    init() {
        restoreOpenVaults()
        idleTimer = Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.lockIfIdle() }
        }
        if let monitor = NSEvent.addLocalMonitorForEvents(matching: [.keyDown, .leftMouseDown, .rightMouseDown, .scrollWheel], handler: { [weak self] event in
            Task { @MainActor in self?.lastActivity = ProcessInfo.processInfo.systemUptime }
            return event
        }) { monitors.append(monitor) }
        let center = NSWorkspace.shared.notificationCenter
        observers.append(center.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in self?.lockAll() }
        })
        observers.append(center.addObserver(forName: NSWorkspace.sessionDidResignActiveNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in self?.lockAll() }
        })
        observers.append(NotificationCenter.default.addObserver(forName: NSApplication.willTerminateNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in self?.lockAll() }
        })
    }

    private func lockIfIdle() {
        guard lockAfterInactivity,
              ProcessInfo.processInfo.systemUptime - lastActivity >= 300,
              tabs.contains(where: { $0.unlocked }) else { return }
        lockAll()
    }

    var current: VaultTab? { tabs.first { $0.id == active } }

    private func restoreOpenVaults() {
        guard remembersOpenVaults,
              let saved = UserDefaults.standard.dictionary(forKey: Self.openVaultsKey),
              let paths = saved["paths"] as? [String] else { return }
        tabs = paths.map { VaultTab(url: URL(fileURLWithPath: $0)) }
        let selected = saved["selected"] as? String
        active = tabs.first(where: { $0.url.path == selected })?.id ?? tabs.first?.id
    }

    private func saveOpenVaults() {
        guard remembersOpenVaults else { return }
        var saved: [String: Any] = ["paths": tabs.map { $0.url.path }]
        if let current { saved["selected"] = current.url.path }
        UserDefaults.standard.set(saved, forKey: Self.openVaultsKey)
    }

    func loadPreviewIfRequested() async {
        NSApp.activate(ignoringOtherApps: true)
        let args = ProcessInfo.processInfo.arguments
        guard !previewLoaded, let index = args.firstIndex(of: "--preview"), args.count > index + 1 else { return }
        previewLoaded = true
        let folder = URL(fileURLWithPath: args[index + 1])
        for name in ["Personal", "Work"] {
            let tab = VaultTab(url: folder.appendingPathComponent(name + ".kdbx"))
            tabs.append(tab)
            _ = await tab.unlock(password: "keepassmac-preview-only", keyfile: "", readOnly: true)
        }
        active = tabs.first?.id
        if args.contains("--ui-check") {
            guard tabs.count == 2, tabs.allSatisfy({ $0.unlocked && !$0.entries.isEmpty }) else {
                fputs("UI_CHECK_FAILED: sample databases did not both unlock\n", stderr)
                lockAll()
                exit(2)
            }
            let first = tabs[0]
            let second = tabs[1]
            let secondIDs = second.entries.map(\.id)
            first.lock()
            guard !first.unlocked, first.entries.isEmpty, first.detail == nil,
                  second.unlocked, second.entries.map(\.id) == secondIDs else {
                fputs("UI_CHECK_FAILED: independent lock state\n", stderr)
                lockAll()
                exit(2)
            }
            guard await first.unlock(password: "keepassmac-preview-only", keyfile: "", readOnly: true) else {
                fputs("UI_CHECK_FAILED: reopen sample vault\n", stderr)
                lockAll()
                exit(2)
            }
            second.query = "Company"
            await second.refresh()
            guard second.entries.count == 1, first.entries.count > 1 else {
                fputs("UI_CHECK_FAILED: independent searches\n", stderr)
                lockAll()
                exit(2)
            }
            second.query = ""
            await second.refresh()
            print("NATIVE_UI_CHECK_PASSED: two vaults; independent locking and search; reopen")
        }
        try? await Task.sleep(for: .milliseconds(900))
        if args.contains("--ui-check") {
            guard let window = NSApp.windows.first(where: { $0.isVisible && $0.canBecomeMain }),
                  window.frame.width <= RootView.initialWindowSize.width + 1 else {
                fputs("UI_CHECK_FAILED: vault view expanded beyond the initial window width\n", stderr)
                lockAll()
                exit(2)
            }
            print("NATIVE_UI_CHECK_PASSED: unlocked window width \(Int(window.frame.width))")
        }
        if args.contains("--quit-after-check") { lockAll(); NSApp.terminate(nil) }
    }

    func openPanel() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [UTType(filenameExtension: "kdbx") ?? .data]
        panel.allowsMultipleSelection = true
        panel.canChooseDirectories = false
        panel.message = "Choose one or more KeePass databases. Each opens in its own tab."
        if panel.runModal() == .OK { add(panel.urls) }
    }

    func add(_ urls: [URL]) {
        var first: VaultTab?
        for url in urls {
            let normalized = url.resolvingSymlinksInPath()
            if let existing = tabs.first(where: { $0.url == normalized }) {
                if first == nil { first = existing }
                continue
            }
            let tab = VaultTab(url: normalized)
            tabs.append(tab)
            if first == nil { first = tab }
        }
        if let first {
            active = first.id
        }
    }

    func createPanel() {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [UTType(filenameExtension: "kdbx") ?? .data]
        panel.nameFieldStringValue = "Personal.kdbx"
        panel.canCreateDirectories = true
        if panel.runModal() == .OK, let url = panel.url {
            guard !FileManager.default.fileExists(atPath: url.path) else {
                message = "Choose a new filename. KeePassMac never replaces an existing database when creating a vault."
                return
            }
            let tab = VaultTab(url: url.resolvingSymlinksInPath())
            newVaultRequest = NewVaultRequest(tab: tab)
        }
    }

    func didCreateVault(_ tab: VaultTab) {
        tabs.append(tab)
        active = tab.id
    }

    func close(_ tab: VaultTab) {
        tab.lock()
        clearClipboard()
        let index = tabs.firstIndex(where: { $0.id == tab.id }) ?? 0
        tabs.removeAll { $0.id == tab.id }
        if active == tab.id {
            active = tabs.isEmpty ? nil : tabs[min(index, tabs.count - 1)].id
        } else {
            saveOpenVaults()
        }
    }

    func lockCurrent() {
        current?.lock()
        clearClipboard()
    }

    func lockAll() {
        for tab in tabs { tab.lock() }
        newVaultRequest?.tab.lock()
        newVaultRequest = nil
        clearClipboard()
    }

    func copy(_ value: String) -> Bool {
        clipboardTask?.cancel()
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        // Concealed/transient markers let cooperating clipboard tools avoid keeping secrets.
        pasteboard.setString("", forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        pasteboard.setString("", forType: NSPasteboard.PasteboardType("org.nspasteboard.TransientType"))
        guard pasteboard.setString(value, forType: .string) else {
            clipboardCount = nil
            return false
        }
        clipboardCount = pasteboard.changeCount
        clipboardTask = Task { [weak self] in
            do { try await Task.sleep(for: .seconds(30)) } catch { return }
            self?.clearClipboard()
        }
        current?.status = "Copied · clipboard clears in 30 seconds"
        return true
    }

    func clearClipboard() {
        clipboardTask?.cancel()
        if let clipboardCount, NSPasteboard.general.changeCount == clipboardCount {
            NSPasteboard.general.clearContents()
        }
        clipboardCount = nil
    }
}

struct GlassCapsule: ViewModifier {
    var selected = false
    @ViewBuilder func body(content: Content) -> some View {
        if #available(macOS 26, *) {
            content.glassEffect(.regular.tint(selected ? .blue.opacity(0.18) : .clear).interactive(), in: .capsule)
        } else {
            content.background(.regularMaterial, in: Capsule())
        }
    }
}

struct RootView: View {
    static let initialWindowSize = CGSize(width: 780, height: 560)
    @EnvironmentObject var store: Store

    var body: some View {
        VStack(spacing: 0) {
            if !store.tabs.isEmpty { TabStrip() }
            if let tab = store.current {
                VaultContent(tab: tab).id(tab.id)
            } else { WelcomeView() }
        }
        .frame(minWidth: 720, minHeight: 480)
        .background(InitialWindowSize(size: Self.initialWindowSize))
        .tint(.blue)
        .toolbar(removing: usesTitlebarLabel ? .title : nil)
        .toolbar {
            if #available(macOS 26, *) {
                ToolbarSpacer(.flexible, placement: .primaryAction)
            }
            ToolbarItemGroup(placement: .primaryAction) {
                Button(action: store.openPanel) { Label("Open databases", systemImage: "folder") }
                    .help("Open one or more databases (⌘O)")
                Button(action: store.lockCurrent) { Label("Lock this vault", systemImage: "lock") }
                    .disabled(store.current == nil)
            }
        }
        .sheet(item: $store.newVaultRequest) { request in
            VaultCredentialsForm(tab: request.tab, creating: true)
        }
        .alert("KeePassMac", isPresented: Binding(get: { store.message != nil }, set: { if !$0 { store.message = nil } })) {
            Button("OK") { store.message = nil }
        } message: { Text(store.message ?? "") }
        .onOpenURL { store.add([$0]) }
        .task { await store.loadPreviewIfRequested() }
    }

    private var usesTitlebarLabel: Bool {
        if #available(macOS 26, *) { return true }
        return false
    }
}

private struct SidebarToggle: View {
    @ObservedObject var tab: VaultTab

    var body: some View {
        if tab.unlocked {
            let isHidden = tab.columnVisibility == .doubleColumn || tab.columnVisibility == .detailOnly
            let action = isHidden ? "Show Sidebar" : "Hide Sidebar"
            Button {
                tab.columnVisibility = isHidden ? .all : .doubleColumn
            } label: {
                Label(action, systemImage: "sidebar.left")
                    .labelStyle(.iconOnly)
                    .font(.callout)
                    .frame(width: 28, height: 28)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .modifier(GlassCapsule())
            .fixedSize()
            .accessibilityLabel(action)
            .help(action)
        }
    }
}

private struct InitialWindowSize: NSViewRepresentable {
    let size: CGSize

    func makeNSView(context: Context) -> SizingView { SizingView(size: size) }

    func updateNSView(_ view: SizingView, context: Context) {}

    final class SizingView: NSView {
        private let size: CGSize
        private var didSizeWindow = false

        init(size: CGSize) {
            self.size = size
            super.init(frame: .zero)
        }

        required init?(coder: NSCoder) { nil }

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            guard let window, !didSizeWindow else { return }
            didSizeWindow = true
            // Apply the initial size after SwiftUI finishes restoring the window frame.
            DispatchQueue.main.async { [weak window, size] in
                guard let window else { return }
                window.setContentSize(size)
                if #available(macOS 26, *) {
                    Self.addTitleLabel(to: window)
                }
            }
        }

        private static func addTitleLabel(to window: NSWindow) {
            let label = NSTextField(labelWithString: "KeePassMac")
            label.font = .systemFont(ofSize: 14, weight: .semibold)
            label.sizeToFit()
            let leadingInset: CGFloat = 14
            let titlebarHeight = window.standardWindowButton(.zoomButton)?.superview?.bounds.height ?? 52
            let container = NSView(frame: NSRect(
                x: 0, y: 0, width: label.frame.width + leadingInset, height: titlebarHeight
            ))
            label.translatesAutoresizingMaskIntoConstraints = false
            container.addSubview(label)
            NSLayoutConstraint.activate([
                label.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: leadingInset),
                label.centerYAnchor.constraint(equalTo: container.centerYAnchor),
            ])
            let accessory = NSTitlebarAccessoryViewController()
            accessory.layoutAttribute = .left
            accessory.view = container
            window.addTitlebarAccessoryViewController(accessory)
        }
    }
}

struct TabStrip: View {
    @EnvironmentObject var store: Store
    var body: some View {
        HStack(spacing: 9) {
            if let tab = store.current {
                SidebarToggle(tab: tab)
            }
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 7) {
                    ForEach(store.tabs) { tab in
                        VaultTabPill(tab: tab, selected: store.active == tab.id)
                    }
                }
                .padding(.vertical, 7)
            }
        }
        .padding(.horizontal, 12)
        .background(.bar)
    }
}

struct VaultTabPill: View {
    @EnvironmentObject var store: Store
    @ObservedObject var tab: VaultTab
    var selected: Bool
    var body: some View {
        HStack(spacing: 5) {
            Button { store.active = tab.id } label: {
                HStack(spacing: 6) {
                    Image(systemName: tab.unlocked ? "externaldrive" : "lock.fill")
                        .foregroundStyle(selected ? Color.blue : Color.secondary)
                    Text(tab.name).fontWeight(selected ? .semibold : .regular).lineLimit(1)
                    if tab.busy { ProgressView().controlSize(.mini) }
                }
                .font(.callout)
                .padding(.leading, 10)
                .frame(minHeight: 28)
                .contentShape(Rectangle())
            }.buttonStyle(.plain)
            Button { store.close(tab) } label: {
                Image(systemName: "xmark").font(.system(size: 9, weight: .semibold))
                    .frame(width: 22, height: 26)
                    .contentShape(Rectangle())
            }
                .buttonStyle(.plain).foregroundStyle(.secondary)
                .disabled(tab.busy)
                .padding(.trailing, 3)
                .accessibilityLabel("Close \(tab.name)")
        }
        .modifier(GlassCapsule(selected: selected))
        .help(tab.url.path)
    }
}

private struct AppIcon: View {
    var size: CGFloat = 42

    var body: some View {
        Image(nsImage: NSApp.applicationIconImage)
            .renderingMode(.original)
            .resizable()
            .interpolation(.high)
            .scaledToFit()
            .frame(width: size, height: size)
            .accessibilityHidden(true)
    }
}

struct WelcomeView: View {
    @EnvironmentObject var store: Store

    var body: some View {
        ContentUnavailableView {
            Label {
                Text("No Databases Open")
            } icon: {
                AppIcon(size: 80)
            }
        } description: {
            Text("Choose one or more KeePass (.kdbx) files to open.")
        } actions: {
            HStack(spacing: 12) {
                Button("Open Databases…", action: store.openPanel)
                    .buttonStyle(.borderedProminent)
                Button("New Database…", action: store.createPanel)
                    .buttonStyle(.bordered)
            }
            .controlSize(.large)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

struct VaultContent: View {
    @EnvironmentObject var store: Store
    @ObservedObject var tab: VaultTab
    @State private var editor: EditRequest?
    @State private var confirmTrash = false
    @State private var windowWidth = RootView.initialWindowSize.width
    @State private var unlockForEditing = false
    @FocusState private var searchFocused: Bool

    private var compactLayout: Bool { windowWidth < 900 }
    private var detailWidth: CGFloat { max(235, floor(windowWidth / 2)) }

    var body: some View {
        VStack(spacing: 0) {
            Group {
                if tab.unlocked { unlockedView }
                else {
                    VaultCredentialsForm(tab: tab, unlockForEditing: unlockForEditing)
                        .id(tab.generation)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            statusBar
        }
        .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { windowWidth = $0 }
        .sheet(item: $editor) { request in EditSheet(tab: tab, request: request) }
        .onChange(of: tab.unlocked) { _, value in
            if value { unlockForEditing = false }
            else { editor = nil }
        }
        .alert("KeePassMac", isPresented: Binding(get: { editor == nil && tab.error != nil && tab.unlocked }, set: { if !$0 { tab.error = nil } })) {
            Button("OK") { tab.error = nil }
        } message: { Text(tab.error ?? "") }
        .confirmationDialog("Move this entry to the database recycle bin?", isPresented: $confirmTrash, titleVisibility: .visible) {
            Button("Move to Recycle Bin", role: .destructive) { Task { await tab.trash() } }
        } message: { Text("Use another KeePass client to restore this entry from the database recycle bin.") }
    }

    private var statusBar: some View {
        HStack(spacing: 8) {
            if tab.busy { ProgressView().controlSize(.mini) }
            else { Image(systemName: tab.unlocked ? "checkmark.shield" : "lock") }
            Text(tab.status).lineLimit(1)
            Spacer()
            if OneDriveAvailability.contains(tab.url) {
                OneDriveStatus(url: tab.url)
            }
        }
        .font(.caption)
        .foregroundStyle(.secondary)
        .padding(.horizontal, 12)
        .padding(.vertical, 5)
        .background(.bar)
    }

    var unlockedView: some View {
        NavigationSplitView(columnVisibility: $tab.columnVisibility) {
            List(selection: $tab.group) {
                Section {
                    Label("All entries", systemImage: "square.grid.2x2").tag("")
                }
                Section("Collections") {
                    ForEach(tab.groups) { group in
                        Label {
                            Text(group.name)
                        } icon: {
                            VaultIcon(
                                image: tab.customIcon(for: group.icon),
                                reference: group.icon, fallback: "folder", size: 15
                            )
                        }
                            .padding(.leading, CGFloat(group.depth) * 9).tag(group.id)
                            .help(group.name)
                    }
                }
            }
            .listStyle(.sidebar)
            .environment(\.defaultMinListRowHeight, 24)
            .navigationSplitViewColumnWidth(min: 124, ideal: 150, max: compactLayout ? 166 : 280)
            .toolbar(removing: .sidebarToggle)
        } content: {
            entryList
                .focusedSceneValue(\.vaultSearch, $searchFocused)
                .navigationSplitViewColumnWidth(min: 190, ideal: compactLayout ? 250 : 278, max: .infinity)
                .toolbar {
                    ToolbarItem {
                        if !tab.readOnly {
                            Button { editor = EditRequest() } label: {
                                Label("New Entry", systemImage: "square.and.pencil")
                            }
                            .help("New Entry")
                            .disabled(tab.busy)
                        }
                    }
                }
        } detail: {
            Group {
                if let detail = tab.detail {
                    EntryDetailView(detail: detail, tab: tab, edit: beginEditing, trash: { confirmTrash = true })
                        .id(detail.id)
                } else {
                    ContentUnavailableView("No Entry Selected", systemImage: "key.horizontal")
                }
            }
            .navigationSplitViewColumnWidth(detailWidth)
        }
        .navigationSplitViewStyle(.balanced)
        .disabled(tab.busy)
    }

    private var entryList: some View {
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                TextField("Search entries", text: $tab.query)
                    .textFieldStyle(.roundedBorder)
                    .focused($searchFocused)
                Text(tab.entries.count == 1 ? "1 entry" : "\(tab.entries.count) entries")
                    .font(.caption2)
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: true, vertical: false)
            }
            .padding(6)
            .background(.bar)

            List(selection: $tab.selected) {
                ForEach(tab.entries) { entry in
                    HStack(spacing: 6) {
                        VaultIcon(
                            image: tab.customIcon(for: entry.icon),
                            reference: entry.icon, fallback: "key", size: 14
                        )
                            .foregroundStyle(.blue)
                            .frame(width: 22, height: 22)
                            .background(.blue.opacity(0.09), in: RoundedRectangle(cornerRadius: 5))
                        VStack(alignment: .leading, spacing: 1) {
                            Text(entry.title).font(.callout.weight(.medium)).lineLimit(1)
                            Text(entry.username.isEmpty ? entry.group : entry.username)
                                .font(.caption).foregroundStyle(.secondary).lineLimit(1)
                        }
                    }
                    .listRowInsets(EdgeInsets(top: 2, leading: 6, bottom: 2, trailing: 6))
                    .tag(entry.id)
                    .help(entry.title)
                }
            }
            .environment(\.defaultMinListRowHeight, 28)
            .overlay {
                if tab.entries.isEmpty {
                    ContentUnavailableView.search(text: tab.query)
                }
            }
        }
    }

    private func beginEditing() {
        if tab.readOnly {
            unlockForEditing = true
            tab.lock()
        } else if let detail = tab.detail {
            editor = EditRequest(detail: detail)
        }
    }
}

private enum OneDriveAvailability: Equatable, Sendable {
    case checking, alwaysAvailable, local, localUnpinned, onDemand, pinnedOnDemand, missing, unavailable

    private enum PinState { case pinned, unpinned, unknown }

    static func contains(_ url: URL) -> Bool {
        let cloudStorage = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/CloudStorage", isDirectory: true)
            .pathComponents
        let path = url.pathComponents
        guard path.count > cloudStorage.count + 1, path.starts(with: cloudStorage) else {
            return false
        }
        let provider = path[cloudStorage.count].lowercased()
        return provider == "onedrive" || provider.hasPrefix("onedrive-")
    }

    nonisolated static func check(_ url: URL, oneDrive: URL?) -> Self {
        let availability = localAvailability(of: url)
        guard availability == .local || availability == .onDemand, let oneDrive else { return availability }

        switch (availability, pinState(for: url, using: oneDrive)) {
        case (.local, .pinned): return .alwaysAvailable
        case (.local, .unpinned): return .localUnpinned
        case (.onDemand, .pinned): return .pinnedOnDemand
        default: return availability
        }
    }

    private nonisolated static func localAvailability(of url: URL) -> Self {
        let policyType = IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES
        let scope = IOPOL_SCOPE_THREAD
        let previous = getiopolicy_np(policyType, scope)
        guard previous >= 0,
              setiopolicy_np(policyType, scope, IOPOL_MATERIALIZE_DATALESS_FILES_OFF) == 0 else {
            return .unavailable
        }
        defer { _ = setiopolicy_np(policyType, scope, previous) }

        var info = stat()
        // Read metadata only, with downloads disabled for this background thread.
        guard stat(url.path, &info) == 0 else {
            return errno == ENOENT || errno == ENOTDIR ? .missing : .unavailable
        }
        guard info.st_mode & S_IFMT == S_IFREG else { return .unavailable }
        return info.st_flags & UInt32(SF_DATALESS) == 0 ? .local : .onDemand
    }

    // Microsoft's query command reports pin state separately from the local file flags.
    private nonisolated static func pinState(for url: URL, using oneDrive: URL) -> PinState {
        let task = Process()
        let output = Pipe()
        let finished = DispatchSemaphore(value: 0)
        task.executableURL = oneDrive
        task.arguments = ["/getpin", url.path]
        task.standardInput = FileHandle.nullDevice
        task.standardOutput = output
        task.standardError = output
        task.terminationHandler = { _ in finished.signal() }
        do {
            try task.run()
        } catch {
            return .unknown
        }
        try? output.fileHandleForWriting.close()
        guard finished.wait(timeout: .now() + .seconds(2)) == .success else {
            if task.isRunning { task.terminate() }
            return .unknown
        }

        // OneDrive can log the state to stderr and return a nonzero exit status on success.
        guard let data = try? output.fileHandleForReading.read(upToCount: 4096),
              let line = String(decoding: data, as: UTF8.self).split(whereSeparator: \.isNewline)
                .last(where: { $0.contains("pin state=") }) else { return .unknown }
        let state = line.components(separatedBy: "pin state=").last?.trimmingCharacters(in: .whitespaces).lowercased()
        switch state {
        case "pinned": return .pinned
        case "unpinned", "unspecified", "clearpin": return .unpinned
        default: return .unknown
        }
    }

    var label: String {
        switch self {
        case .checking: "Checking"
        case .alwaysAvailable: "Always Available on This Device"
        case .local: "Available locally"
        case .localUnpinned: "Available locally · Not pinned"
        case .onDemand: "On demand"
        case .pinnedOnDemand: "Pinned · On demand"
        case .missing: "File not found"
        case .unavailable: "Availability unknown"
        }
    }

    var symbol: String {
        switch self {
        case .alwaysAvailable: "checkmark.circle.fill"
        case .local, .localUnpinned: "checkmark.icloud"
        case .onDemand, .pinnedOnDemand: "icloud.and.arrow.down"
        case .missing, .unavailable: "exclamationmark.icloud"
        case .checking: "icloud"
        }
    }

    var color: Color {
        switch self {
        case .alwaysAvailable: .green
        case .localUnpinned: .yellow
        case .onDemand, .pinnedOnDemand, .missing, .unavailable: .orange
        case .checking, .local: .secondary
        }
    }

    var detail: String {
        switch self {
        case .checking: "Checking whether the database is on this Mac."
        case .alwaysAvailable: "OneDrive has pinned this database, and it’s downloaded for offline use."
        case .local: "The database is on this Mac. Its pin status couldn’t be confirmed."
        case .localUnpinned: "The database is downloaded. OneDrive may free up its local copy unless you pin it."
        case .onDemand: "OneDrive may need to download this file. If a download is in progress, wait for it to finish before unlocking."
        case .pinnedOnDemand: "OneDrive has pinned this database. The file may still need to be loaded into its local folder."
        case .missing: "The database could not be found at its saved location. If it moved, open it from its new location."
        case .unavailable: "KeePassMac could not check the file. Check its availability or sync progress in Finder or OneDrive."
        }
    }
}

private struct OneDriveStatus: View {
    let url: URL
    @State private var availability = OneDriveAvailability.checking
    @State private var showingDetails = false

    var body: some View {
        Button {
            showingDetails.toggle()
        } label: {
            Label {
                Text("OneDrive · \(availability.label)")
                    .lineLimit(1)
            } icon: {
                Image(systemName: availability.symbol)
                    .foregroundStyle(availability.color)
            }
            .padding(.vertical, 3)
        }
        .buttonStyle(.borderless)
        .help("OneDrive file availability")
        .popover(isPresented: $showingDetails, arrowEdge: .bottom) {
            VStack(alignment: .leading, spacing: 9) {
                Text("OneDrive").font(.headline)
                Text(availability.detail).foregroundStyle(.secondary)
                if availability == .localUnpinned || availability == .onDemand {
                    Text("For offline access, choose Always Keep on This Device in Finder.")
                        .foregroundStyle(.secondary)
                }
                Button("Show in Finder") {
                    showingDetails = false
                    if availability == .missing {
                        NSWorkspace.shared.open(url.deletingLastPathComponent())
                    } else {
                        NSWorkspace.shared.activateFileViewerSelecting([url])
                    }
                }
            }
            .padding(14)
            .frame(width: 270, alignment: .leading)
        }
        .task(id: url) {
            availability = .checking
            let oneDrive = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.microsoft.OneDrive")
                .flatMap { Bundle(url: $0)?.executableURL }
            while !Task.isCancelled {
                let file = url
                let result = await Task.detached(priority: .utility) {
                    OneDriveAvailability.check(file, oneDrive: oneDrive)
                }.value
                guard !Task.isCancelled else { return }
                if availability != result { availability = result }
                do { try await Task.sleep(for: .seconds(12)) } catch { return }
            }
        }
    }
}

struct EntryDetailView: View {
    @EnvironmentObject var store: Store
    var detail: EntryDetail
    @ObservedObject var tab: VaultTab
    var edit: () -> Void
    var trash: () -> Void
    @State private var showingHistory = false
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(detail.title)
                        .font(.title2.weight(.semibold))
                        .accessibilityAddTraits(.isHeader)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                    Label(detail.group, systemImage: "folder")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .labelStyle(.titleAndIcon)
                }
                EntryFields(detail: detail)
                AttachmentList(tab: tab, detail: detail)
                if detail.history > 0 {
                    Button { showingHistory = true } label: {
                        HStack {
                            Label("Entry History", systemImage: "clock.arrow.circlepath")
                            Spacer()
                            Text("\(detail.history)").monospacedDigit().foregroundStyle(.secondary)
                            Image(systemName: "chevron.right").font(.caption).foregroundStyle(.secondary)
                        }
                        .padding(.horizontal, 11).padding(.vertical, 9)
                        .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 10))
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
                HStack {
                    Button(tab.readOnly ? "Unlock for Editing…" : "Edit Entry…", action: edit)
                        .buttonStyle(.borderedProminent)
                    if !tab.readOnly {
                        Spacer()
                        Button(role: .destructive, action: trash) { Image(systemName: "trash") }
                            .help("Move to recycle bin")
                    }
                }
                .disabled(tab.busy)
            }.padding(14).frame(maxWidth: 780, alignment: .leading).frame(maxWidth: .infinity)
        }
        .sheet(isPresented: $showingHistory) {
            EntryHistorySheet(tab: tab, entry: detail.id)
        }
        .onChange(of: tab.selected) { _, _ in store.clearClipboard() }
    }
}

private struct EntryFields: View {
    let detail: EntryDetail

    var body: some View {
        VStack(spacing: 0) {
            CredentialRow(title: "Username", value: detail.username, secret: false)
            Divider().padding(.horizontal, 12)
            CredentialRow(
                title: "Password", value: detail.password, secret: true,
                emptyText: "No password saved"
            )
            Divider().padding(.horizontal, 12)
            CredentialRow(title: "Website", value: detail.url, secret: false)
        }.background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 11))
        if !detail.notes.isEmpty {
            VStack(alignment: .leading, spacing: 10) {
                Text("Notes").font(.headline)
                Text(detail.notes).textSelection(.enabled).lineSpacing(4).frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        if !detail.custom.isEmpty {
            VStack(spacing: 0) {
                ForEach(detail.custom.keys.sorted(), id: \.self) { key in
                    CredentialRow(title: key, value: detail.custom[key] ?? "", secret: true)
                }
            }.background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 11))
        }
    }
}

private struct AttachmentList: View {
    @ObservedObject var tab: VaultTab
    let detail: EntryDetail
    var version: Int?
    @State private var selected: EntryAttachment?

    var body: some View {
        if !detail.attachments.isEmpty {
            VStack(alignment: .leading, spacing: 6) {
                Text("Attachments").font(.headline)
                VStack(spacing: 0) {
                    ForEach(detail.attachments) { file in
                        if file.id != 0 { Divider().padding(.leading, 35) }
                        Button { selected = file } label: {
                            HStack(spacing: 8) {
                                Image(systemName: "paperclip").foregroundStyle(.blue)
                                Text(file.name).lineLimit(1).truncationMode(.middle)
                                Spacer()
                                Image(systemName: "chevron.right").font(.caption).foregroundStyle(.secondary)
                            }
                            .padding(.horizontal, 11).padding(.vertical, 9)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .help("View or save \(file.name)")
                    }
                }
                .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 10))
            }
            .sheet(item: $selected) { file in
                AttachmentSheet(tab: tab, entry: detail.id, version: version, file: file)
            }
        }
    }
}

// Render locally, without handing a decrypted file to another application.
private enum AttachmentPreview {
    case image(CGImage, Int)
    case text(String)
    case unavailable(String)

    static func render(_ data: Data, page: Int) -> Self {
        if data.isEmpty { return .unavailable("This file is empty.") }
        if data.starts(with: "%PDF-".utf8), let provider = CGDataProvider(data: data as CFData),
           let pdf = CGPDFDocument(provider), let sheet = pdf.page(at: page) {
            let box = sheet.getBoxRect(.cropBox)
            let scale = 1800 / max(box.width, box.height)
            let size = CGSize(width: box.width * scale, height: box.height * scale)
            let rotated = sheet.rotationAngle % 180 != 0
            let rect = CGRect(x: 0, y: 0, width: rotated ? size.height : size.width,
                              height: rotated ? size.width : size.height)
            if rect.width.isFinite, rect.height.isFinite, rect.width >= 1, rect.height >= 1,
               let context = CGContext(data: nil, width: Int(rect.width), height: Int(rect.height),
                    bitsPerComponent: 8, bytesPerRow: 0, space: CGColorSpaceCreateDeviceRGB(),
                    bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue) {
                context.setFillColor(gray: 1, alpha: 1)
                context.fill(rect)
                context.concatenate(sheet.getDrawingTransform(.cropBox, rect: rect, rotate: 0,
                                                               preserveAspectRatio: true))
                context.drawPDFPage(sheet)
                if let image = context.makeImage() { return .image(image, pdf.numberOfPages) }
            }
        } else if let source = CGImageSourceCreateWithData(data as CFData, nil),
                  let type = CGImageSourceGetType(source), UTType(type as String)?.conforms(to: .image) == true {
            let options: [CFString: Any] = [kCGImageSourceCreateThumbnailFromImageAlways: true,
                kCGImageSourceCreateThumbnailWithTransform: true, kCGImageSourceThumbnailMaxPixelSize: 2400]
            if let image = CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary) {
                return .image(image, 1)
            }
        } else if data.count <= 1024 * 1024, !data.contains(0), let text = String(data: data, encoding: .utf8) {
            return .text(text)
        }
        return .unavailable("Preview unavailable. Save a copy to view this file.")
    }
}

private struct AttachmentSheet: View {
    @Environment(\.dismiss) private var dismiss
    @ObservedObject var tab: VaultTab
    let entry: String
    let version: Int?
    let file: EntryAttachment
    @State private var preview: AttachmentPreview?
    @State private var page = 1
    @State private var zoomed = false
    @State private var data: Data?
    @State private var exporting = false
    @State private var panel: NSSavePanel?
    @State private var error: String?

    private var request: [String: Any] {
        var values: [String: Any] = ["entry": entry, "index": file.id]
        if let version { values["version"] = version }
        return values
    }

    var body: some View {
        VStack(spacing: 12) {
            HStack {
                Image(systemName: "paperclip").foregroundStyle(.blue)
                Text(verbatim: file.name).font(.headline).lineLimit(1).truncationMode(.middle)
                Spacer()
                if case .image = preview {
                    Button { zoomed.toggle() } label: {
                        Image(systemName: zoomed ? "minus.magnifyingglass" : "plus.magnifyingglass")
                    }
                    .help(zoomed ? "Fit to window" : "Zoom in")
                }
                if let data {
                    Text(ByteCountFormatter.string(fromByteCount: Int64(data.count), countStyle: .file))
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            Group {
                switch preview {
                case .image(let image, let count):
                    VStack {
                        ScrollView([.horizontal, .vertical]) {
                            let scale: CGFloat = zoomed ? 3 : 1
                            let height: CGFloat = count > 1 ? 228 : 262
                            let fit = min(456 / CGFloat(image.width), height / CGFloat(image.height))
                            Image(decorative: image, scale: 2).resizable()
                                .frame(width: CGFloat(image.width) * fit * scale,
                                       height: CGFloat(image.height) * fit * scale)
                                .frame(minWidth: 456, minHeight: height)
                        }
                        if count > 1 {
                            HStack {
                                Button("Previous") { page -= 1 }.disabled(page <= 1)
                                Text("\(page) of \(count)").monospacedDigit()
                                Button("Next") { page += 1 }.disabled(page >= count)
                            }.controlSize(.small)
                        }
                    }
                case .text(let text):
                    ScrollView {
                        Text(verbatim: text).font(.system(.body, design: .monospaced))
                            .textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading).padding(12)
                    }
                case .unavailable(let message):
                    Text(message).foregroundStyle(.secondary).multilineTextAlignment(.center).padding()
                case nil: ProgressView().controlSize(.small)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 10))
            if let error { Text(error).font(.callout).foregroundStyle(.red) }
            HStack {
                Button("Save As…") { Task { await export() } }
                    .disabled(exporting || preview == nil)
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction).disabled(exporting)
            }
        }
        .padding(20).frame(width: 510, height: 396)
        .interactiveDismissDisabled(exporting)
        .task(id: page) { await load() }
        .onChange(of: tab.unlocked) { _, unlocked in
            if !unlocked { panel?.cancel(nil); data = nil; preview = nil; dismiss() }
        }
        .onDisappear { panel?.cancel(nil); data = nil; preview = nil }
    }

    private func load() async {
        let token = tab.generation
        let number = page
        do {
            let bytes: Data
            if let data { bytes = data }
            else {
                let result = try await tab.call("attachment", request)
                guard tab.generation == token, !Task.isCancelled else { return }
                if result["tooLarge"] as? Bool == true {
                    preview = .unavailable("Files over 12 MB can be saved without a preview.")
                    return
                }
                guard let encoded = result["data"] as? String,
                      let decoded = await Task.detached(operation: { Data(base64Encoded: encoded) }).value
                else { throw KeePassMacError("Could not read the attachment.") }
                bytes = decoded
            }
            let rendered = await Task.detached { AttachmentPreview.render(bytes, page: number) }.value
            guard tab.generation == token, !Task.isCancelled else { return }
            data = bytes
            preview = rendered
        } catch {
            if tab.generation == token, !Task.isCancelled { preview = .unavailable(error.localizedDescription) }
        }
    }

    private func export() async {
        guard tab.unlocked, !exporting else { return }
        let token = tab.generation
        let save = NSSavePanel()
        let name = (file.name as NSString).lastPathComponent
            .components(separatedBy: CharacterSet.controlCharacters.union(CharacterSet(charactersIn: ":")))
            .joined(separator: "-")
        save.nameFieldStringValue = name.isEmpty || name.hasPrefix(".") ? "Attachment" : name
        save.message = "This copy will be outside the encrypted database. Choose a new filename."
        save.prompt = "Save Copy"
        panel = save
        exporting = true
        error = nil
        defer { exporting = false; panel = nil }
        guard await save.begin() == .OK, let destination = save.url, tab.generation == token else { return }
        var values = request
        values["destination"] = destination.path
        do {
            _ = try await tab.call("export_attachment", values)
            guard tab.generation == token else { return }
            tab.status = "Attachment saved"
            dismiss()
        } catch { self.error = error.localizedDescription }
    }
}

private struct EntryHistorySheet: View {
    @Environment(\.dismiss) private var dismiss
    @ObservedObject var tab: VaultTab
    let entry: String
    @State private var versions: [EntryVersion] = []
    @State private var selection = -1
    @State private var snapshot: EntryDetail?
    @State private var error: String?
    @State private var confirming = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Entry History", systemImage: "clock.arrow.circlepath").font(.headline)
                Spacer()
                if !versions.isEmpty {
                    Picker("Version", selection: $selection) {
                        ForEach(versions) { version in
                            Text(version.label).tag(version.id)
                        }
                    }.labelsHidden().fixedSize()
                }
            }
            Divider()
            Group {
                if let snapshot {
                    ScrollView {
                        VStack(alignment: .leading, spacing: 12) {
                            HStack {
                                VaultIcon(image: tab.customIcon(for: snapshot.icon), reference: snapshot.icon,
                                          fallback: "key", size: 18).foregroundStyle(.blue)
                                Text(snapshot.title).font(.title3.bold()).textSelection(.enabled)
                            }
                            EntryFields(detail: snapshot)
                            AttachmentList(tab: tab, detail: snapshot, version: selection)
                        }.padding(.trailing, 6).padding(.vertical, 2)
                    }.id(selection).scrollIndicators(.visible)
                } else if error == nil { ProgressView().controlSize(.small) }
                else { Spacer() }
            }.frame(maxWidth: .infinity, maxHeight: .infinity)
            if let error { Text(error).foregroundStyle(.red).font(.callout).fixedSize(horizontal: false, vertical: true) }
            Divider()
            HStack {
                if tab.readOnly {
                    Label("Read-only", systemImage: "eye").foregroundStyle(.secondary)
                } else {
                    Button("Restore Version…") { confirming = true }.disabled(snapshot == nil)
                }
                if tab.busy { ProgressView().controlSize(.small) }
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(20).frame(width: 498, height: 406)
        .disabled(tab.busy)
        .interactiveDismissDisabled(tab.busy)
        .task {
            do {
                let result = try await tab.call("history", ["entry": entry])
                let items = try decode([EntryVersion].self, result["versions"] ?? [])
                guard !Task.isCancelled else { return }
                guard let first = items.first else { throw KeePassMacError("No previous versions.") }
                selection = first.id
                versions = items
            } catch { self.error = error.localizedDescription }
        }
        .onChange(of: tab.unlocked) { _, unlocked in
            if !unlocked { snapshot = nil; versions = []; dismiss() }
        }
        .task(id: selection) {
            guard selection >= 0 else { return }
            let requested = selection
            error = nil
            snapshot = nil
            do {
                let response = try await tab.call("detail", ["entry": entry, "version": requested])
                guard !Task.isCancelled, selection == requested, tab.unlocked else { return }
                snapshot = try decode(EntryDetail.self, response)
            } catch { if !Task.isCancelled { self.error = error.localizedDescription } }
        }
        .alert("Restore this version?", isPresented: $confirming) {
            Button("Cancel", role: .cancel) {}
            Button("Restore") {
                let index = selection
                Task {
                    do {
                        try await tab.restore(entry: entry, version: index)
                        dismiss()
                    } catch { self.error = error.localizedDescription }
                }
            }
        } message: {
            Text("This replaces the current fields, icon and attachments. The current entry will be kept in history.")
        }
    }
}

struct CredentialRow: View {
    @EnvironmentObject var store: Store
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    var title: String
    var value: String
    var secret: Bool
    var emptyText = "—"
    @State private var revealed = false
    @State private var copyFeedback: UUID?

    private var confirmation: String { "\(title) copied" }

    private var fieldLabel: some View {
        VStack(alignment: .leading, spacing: 3) {
            if copyFeedback != nil {
                Label(confirmation, systemImage: "checkmark")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Color.accentColor)
            } else {
                Text(title).font(.caption).foregroundStyle(.secondary)
            }
            if secret && !value.isEmpty && !revealed {
                Text("••••••••••••••••").font(.system(.body, design: .monospaced))
            } else {
                Text(value.isEmpty ? emptyText : value)
                    .font(secret ? .system(.body, design: .monospaced) : .body)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    var body: some View {
        HStack(alignment: .center, spacing: 8) {
            if !value.isEmpty {
                Button(action: copy) {
                    fieldLabel
                        .padding(.leading, 12)
                        .padding(.vertical, 9)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Copy \(title.lowercased())")
                .help("Copy \(title.lowercased()) for 30 seconds")
            } else {
                fieldLabel
                    .textSelection(.enabled)
                    .padding(.leading, 12)
                    .padding(.vertical, 9)
            }
            if secret && !value.isEmpty {
                Button { revealed.toggle() } label: { Image(systemName: revealed ? "eye.slash" : "eye") }
                    .buttonStyle(.borderless)
                    .accessibilityLabel(revealed ? "Hide \(title.lowercased())" : "Show \(title.lowercased())")
                    .help(revealed ? "Hide \(title.lowercased())" : "Show \(title.lowercased())")
            }
            if !secret || !value.isEmpty {
                Button(action: copy) { Image(systemName: "doc.on.doc") }
                    .buttonStyle(.borderless)
                    .accessibilityLabel("Copy \(title.lowercased())")
                    .help("Copy \(title.lowercased()) for 30 seconds")
                    .disabled(value.isEmpty)
            }
        }
        .padding(.trailing, 12)
        .background {
            RoundedRectangle(cornerRadius: 8)
                .fill(Color.accentColor.opacity(copyFeedback == nil ? 0 : 0.17))
                .padding(.horizontal, 3)
                .padding(.vertical, 2)
        }
        .animation(reduceMotion ? nil : .easeOut(duration: 0.18), value: copyFeedback != nil)
        .task(id: copyFeedback) {
            guard let feedback = copyFeedback else { return }
            do { try await Task.sleep(for: .milliseconds(1600)) } catch { return }
            if copyFeedback == feedback { copyFeedback = nil }
        }
        .onChange(of: value) { _, _ in
            revealed = false
            copyFeedback = nil
        }
    }

    private func copy() {
        guard !value.isEmpty, store.copy(value) else { return }
        copyFeedback = UUID()
        AccessibilityNotification.Announcement(confirmation).post()
    }
}

struct VaultCredentialsForm: View {
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var store: Store
    @AppStorage("openReadOnlyByDefault") private var openReadOnlyByDefault = false
    @ObservedObject var tab: VaultTab
    var creating = false
    var unlockForEditing = false
    @State private var password = ""
    @State private var confirm = ""
    @State private var keyfile = ""
    @State private var readOnly = false
    @State private var validation: String?
    @State private var passwordVisible = false
    @FocusState private var passwordFocused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 6) {
                AppIcon()
                    .padding(.leading, -4)

                VStack(alignment: .leading, spacing: 3) {
                    Text(creating ? "New Database" : "Unlock Database")
                        .font(.headline)
                    Text(tab.url.lastPathComponent)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .help(tab.url.path)
                }
            }
            .padding(.bottom, 2)

            VStack(alignment: .leading, spacing: 9) {
                passwordField

                if creating {
                    SecureField("Verify password", text: $confirm)
                        .textFieldStyle(.roundedBorder)
                        .onSubmit(unlock)
                    Text("Use at least 12 characters.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    keyFileRow
                }
            }
            .disabled(tab.busy)

            if let error = validation ?? tab.error {
                Text(error)
                    .font(.callout)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
            }

            HStack(spacing: 8) {
                if !creating {
                    Toggle("Open read-only", isOn: $readOnly)
                        .disabled(tab.busy)
                }
                Spacer()
                if creating && tab.busy { ProgressView().controlSize(.small) }
                if creating || tab.busy {
                    Button("Cancel") {
                        tab.lock()
                        if creating { dismiss() }
                    }
                    .keyboardShortcut(.cancelAction)
                }
                if creating || !tab.busy {
                    Button(creating ? "Create" : "Unlock", action: unlock)
                        .buttonStyle(.borderedProminent)
                        .keyboardShortcut(.defaultAction)
                        .disabled(tab.busy)
                }
            }
        }
        .frame(width: 292)
        .controlSize(.regular)
        .padding(24)
        .interactiveDismissDisabled(creating && tab.busy)
        .defaultFocus($passwordFocused, true)
        .onAppear { readOnly = !unlockForEditing && openReadOnlyByDefault }
        .onDisappear { password = ""; confirm = ""; keyfile = ""; passwordVisible = false }
    }

    private var passwordField: some View {
        HStack(spacing: 8) {
            Group {
                if passwordVisible {
                    TextField("Password", text: $password)
                        .autocorrectionDisabled()
                } else {
                    SecureField("Password", text: $password)
                }
            }
            .focused($passwordFocused)
            .textFieldStyle(.roundedBorder)
            .onSubmit(unlock)

            Button {
                passwordVisible.toggle()
                passwordFocused = true
            } label: {
                Image(systemName: passwordVisible ? "eye.slash" : "eye")
                    .frame(width: 24, height: 22)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.borderless)
            .accessibilityLabel(passwordVisible ? "Hide password" : "Show password")
            .help(passwordVisible ? "Hide password" : "Show password")
        }
    }

    private var keyFileRow: some View {
        HStack(spacing: 8) {
            Text(keyfile.isEmpty ? "Key file (optional)" : URL(fileURLWithPath: keyfile).lastPathComponent)
                .font(.callout)
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.middle)
            Spacer(minLength: 4)
            if !keyfile.isEmpty {
                Button { keyfile = "" } label: { Image(systemName: "xmark.circle") }
                    .buttonStyle(.borderless)
                    .accessibilityLabel("Remove key file")
                    .help("Remove key file")
            }
            Button(keyfile.isEmpty ? "Choose…" : "Change…", action: chooseKeyFile)
                .accessibilityLabel(keyfile.isEmpty ? "Choose key file" : "Change key file")
        }
    }

    private func chooseKeyFile() {
        let panel = NSOpenPanel()
        if panel.runModal() == .OK, let url = panel.url {
            keyfile = url.path
        }
    }

    func unlock() {
        guard !tab.busy else { return }
        validation = nil
        if creating && password.count < 12 { validation = "Use at least 12 characters."; return }
        if creating && password != confirm { validation = "The passwords do not match."; return }
        passwordVisible = false
        let generation = tab.generation
        Task { [password, keyfile, readOnly] in
            guard generation == tab.generation else { return }
            if await tab.unlock(password: password, keyfile: keyfile, readOnly: readOnly, create: creating) {
                if creating {
                    store.didCreateVault(tab)
                    dismiss()
                }
            } else {
                passwordFocused = true
            }
        }
    }
}

struct EditRequest: Identifiable {
    let id = UUID()
    var detail: EntryDetail? = nil
}

private struct EntryIconPicker: View {
    @ObservedObject var tab: VaultTab
    let original: VaultIconReference?
    @Binding var change: EntryIconChange?
    @Binding var importing: Bool
    @Binding var importFailed: Bool
    @State private var showingChoices = false
    private let columns = Array(repeating: GridItem(.fixed(30), spacing: 3), count: 9)

    private var reference: VaultIconReference? {
        switch change {
        case .builtin(let id): VaultIconReference(builtin: id)
        case .custom(let id): VaultIconReference(custom: id)
        case .image: nil
        case nil: original
        }
    }

    var body: some View {
        Button {
            showingChoices.toggle()
        } label: {
            HStack(spacing: 5) {
                if importing {
                    ProgressView().controlSize(.mini)
                } else {
                    VaultIcon(image: preview, reference: reference, fallback: "key", size: 15)
                    Image(systemName: "chevron.down")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.secondary)
                }
            }
            .frame(width: 29)
        }
        .buttonStyle(.bordered)
        .disabled(importing)
        .accessibilityLabel("Choose entry icon")
        .help("Choose entry icon")
        .popover(isPresented: $showingChoices, arrowEdge: .bottom) { choices }
    }

    private var preview: CGImage? {
        if case .image(_, let image) = change { return image }
        return tab.customIcon(for: reference)
    }

    private var choices: some View {
        VStack(alignment: .leading, spacing: 9) {
            ScrollView {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Standard").font(.headline)
                    LazyVGrid(columns: columns, spacing: 3) {
                        ForEach(VaultIcon.symbols.indices, id: \.self) { id in
                            let selected = reference?.custom == nil && preview == nil && (reference?.builtin ?? 0) == id
                            choice(
                                VaultIcon.symbols[id].replacingOccurrences(of: ".", with: " ").capitalized,
                                reference: VaultIconReference(builtin: id), selected: selected
                            ) { change = .builtin(id) }
                        }
                    }
                    if !tab.customIconIDs.isEmpty {
                        Text("From This Database").font(.headline)
                        LazyVGrid(columns: columns, spacing: 3) {
                            ForEach(Array(tab.customIconIDs.enumerated()), id: \.element) { index, id in
                                choice(
                                    "Custom Icon \(index + 1)",
                                    reference: VaultIconReference(custom: id), selected: reference?.custom == id
                                ) { change = .custom(id) }
                            }
                        }
                    }
                }
                .padding(.trailing, 10)
            }
            .frame(width: 308, height: 285)
            Divider()
            Button("Import Image…", action: importImage)
        }
        .padding(12)
    }

    private func choice(
        _ name: String, reference: VaultIconReference, selected: Bool, action: @escaping () -> Void
    ) -> some View {
        Button {
            action()
            importFailed = false
            showingChoices = false
        } label: {
            VaultIcon(image: tab.customIcon(for: reference), reference: reference, fallback: "key", size: 18)
                .frame(width: 30, height: 30)
                .background(Color.accentColor.opacity(selected ? 0.22 : 0), in: RoundedRectangle(cornerRadius: 5))
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help(name)
        .accessibilityLabel(name)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private func importImage() {
        showingChoices = false
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.image]
        panel.begin { response in
            guard response == .OK, let url = panel.url else { return }
            importing = true
            importFailed = false
            Task {
                let icon = await Task.detached(priority: .userInitiated) { VaultIcon.importImage(from: url) }.value
                if let icon { change = icon }
                else { importFailed = true }
                importing = false
            }
        }
    }
}

struct EditSheet: View {
    @Environment(\.dismiss) private var dismiss
    @ObservedObject var tab: VaultTab
    var request: EditRequest
    @State private var title = ""
    @State private var username = ""
    @State private var password = ""
    @State private var url = ""
    @State private var notes = ""
    @State private var showPassword = false
    @State private var iconChange: EntryIconChange?
    @State private var importingIcon = false
    @State private var iconImportFailed = false

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(request.detail == nil ? "New Entry" : "Edit Entry")
                .font(.headline)
                .accessibilityAddTraits(.isHeader)

            fields
                .disabled(tab.busy)

            if let error = tab.error ?? (iconImportFailed ? "Couldn’t read this image." : nil) {
                Text(error)
                    .font(.callout)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Divider()
            HStack {
                Spacer()
                if tab.busy { ProgressView().controlSize(.small) }
                Button("Cancel") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                    .disabled(tab.busy)
                Button("Save") {
                    Task {
                        if await tab.save(
                            id: request.detail?.id,
                            fields: ["title": title, "username": username, "password": password, "url": url, "notes": notes],
                            icon: iconChange
                        ) { dismiss() }
                    }
                }.buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
                    .disabled(title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || tab.busy || importingIcon)
            }
        }
        .padding(20)
        .frame(width: 480)
        .interactiveDismissDisabled(tab.busy)
        .onAppear {
            if let detail = request.detail {
                title = detail.title
                username = detail.username
                password = detail.password
                url = detail.url
                notes = detail.notes
            }
        }
        .onDisappear {
            title = ""
            username = ""
            password = ""
            url = ""
            notes = ""
            tab.error = nil
        }
    }

    private var fields: some View {
        Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 9) {
            GridRow {
                Text("Title").gridColumnAlignment(.trailing)
                HStack(spacing: 6) {
                    TextField("", text: $title)
                        .accessibilityLabel("Title")
                    EntryIconPicker(
                        tab: tab, original: request.detail?.icon, change: $iconChange,
                        importing: $importingIcon, importFailed: $iconImportFailed
                    )
                }
            }
            GridRow {
                Text("Username")
                TextField("", text: $username)
                    .accessibilityLabel("Username")
            }
            GridRow {
                Text("Password")
                passwordField
            }
            GridRow {
                Text("Website")
                TextField("", text: $url)
                    .accessibilityLabel("Website")
            }
            GridRow(alignment: .top) {
                Text("Notes").padding(.top, 5)
                TextEditor(text: $notes)
                    .scrollContentBackground(.hidden)
                    .padding(3)
                    .frame(height: 90)
                    .background(.background, in: RoundedRectangle(cornerRadius: 5))
                    .overlay {
                        RoundedRectangle(cornerRadius: 5)
                            .strokeBorder(.secondary.opacity(0.22))
                            .allowsHitTesting(false)
                    }
                    .accessibilityLabel("Notes")
            }
        }
        .font(.callout)
        .textFieldStyle(.roundedBorder)
    }

    private var passwordField: some View {
        HStack(spacing: 6) {
            Group {
                if showPassword { TextField("", text: $password).autocorrectionDisabled() }
                else { SecureField("", text: $password) }
            }
            .accessibilityLabel("Password")

            Button { showPassword.toggle() } label: {
                Image(systemName: showPassword ? "eye.slash" : "eye")
                    .frame(width: 18)
            }
            .accessibilityLabel(showPassword ? "Hide password" : "Show password")
            .help(showPassword ? "Hide password" : "Show password")

            Button("Generate") {
                Task {
                    if let result = try? await tab.call("generate"), let value = result["password"] as? String {
                        password = value
                    }
                }
            }
            .help("Generate a password")
        }
    }
}

@main
struct KeePassMacApp: App {
    @StateObject private var store = Store()
    @FocusedValue(\.vaultSearch) private var vaultSearch
    var body: some Scene {
        WindowGroup("KeePassMac") {
            RootView().environmentObject(store)
        }
        .defaultSize(width: RootView.initialWindowSize.width, height: RootView.initialWindowSize.height)
        .restorationBehavior(.disabled)
        .windowStyle(.automatic)
        .commands {
            CommandGroup(replacing: .newItem) {
                Button("Open databases…", action: store.openPanel).keyboardShortcut("o")
                Button("Create vault…", action: store.createPanel).keyboardShortcut("n", modifiers: [.command, .shift])
            }
            CommandGroup(replacing: .help) {
                Button("KeePassMac on GitHub") {
                    NSWorkspace.shared.open(URL(string: "https://github.com/arwebSE/KeePassMac")!)
                }
                .keyboardShortcut("/", modifiers: [.command, .shift])
            }
            CommandMenu("Vault") {
                Button("Find Entries") { vaultSearch?.wrappedValue = true }
                    .keyboardShortcut("f")
                    .disabled(vaultSearch == nil)
                Divider()
                Button("Lock active vault", action: store.lockCurrent).keyboardShortcut("l")
                Button("Lock all vaults", action: store.lockAll).keyboardShortcut("l", modifiers: [.command, .shift])
                Divider()
                Button("Close active vault") { if let tab = store.current { store.close(tab) } }
                    .keyboardShortcut("w", modifiers: [.command, .shift])
            }
        }

        Settings {
            VaultSettingsView()
        }
    }
}

private struct VaultSettingsView: View {
    @AppStorage("openReadOnlyByDefault") private var openReadOnlyByDefault = false
    @AppStorage("lockAfterInactivity") private var lockAfterInactivity = false
    @AppStorage("backupRetentionCount") private var backupRetentionCount = 1

    var body: some View {
        Form {
            HStack(spacing: 6) {
                AppIcon()
                VStack(alignment: .leading, spacing: 2) {
                    Text("KeePassMac").font(.headline)
                    if let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String {
                        Text("Version \(version)").font(.callout).foregroundStyle(.secondary)
                    }
                }
            }
            Toggle("Open databases read-only by default", isOn: $openReadOnlyByDefault)
            Toggle("Lock after 5 minutes of inactivity", isOn: $lockAfterInactivity)
            Picker("Backups per database", selection: $backupRetentionCount) {
                ForEach([1, 3, 5, 10], id: \.self) { count in
                    Text("\(count)").tag(count)
                }
            }
        }
        .formStyle(.grouped)
        .frame(width: 360)
    }
}

private extension FocusedValues {
    @Entry var vaultSearch: FocusState<Bool>.Binding?
}
