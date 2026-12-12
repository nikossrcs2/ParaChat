import Foundation

enum Phase {
    case gate, create, link, createdInfo, rotate, main
}

enum MainTab: Hashable {
    case chats, contacts, groups, identity, admin
}

enum ChatTarget: Hashable {
    case direct(account: String)
    case group(id: String, name: String)
}

struct SentResult: Decodable {
    let sent: UInt32
}

struct DevicesListResult: Decodable {
    // placeholder to keep Decodable imports obvious; device lists decode directly
    let sent: UInt32?
}

/// Owns the Rust core and all UI state. Every native call runs on a detached
/// task (the Rust side block_on()s its own Tokio runtime, which must never
/// be entered from a runtime thread or the main thread).
@MainActor
final class MobileModel: ObservableObject {
    static let defaultServer = "https://parachatrelay.tail1982df.ts.net"
    static let minPinLength = 8

    let core: MobileCore

    @Published var phase: Phase
    @Published var account: AccountInfo?
    @Published var contacts: [ContactInfo] = []
    @Published var groups: [GroupInfo] = []
    @Published var history: [HistoryInfo] = []
    @Published var busy = false
    @Published var error: String?
    @Published var tab: MainTab = .chats
    @Published var serverUrl: String
    /// Selected profile for unlock/create/link, mirroring the desktop
    /// login screen. Persisted (with the relay) as the last-used pair.
    @Published var profileName: String

    init() {
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        let dataDir = support.appendingPathComponent("ParaChat", isDirectory: true)
        try? FileManager.default.createDirectory(at: dataDir, withIntermediateDirectories: true)
        self.core = MobileCore(dataDir: dataDir.path)
        let defaults = UserDefaults.standard
        self.profileName = defaults.string(forKey: "last_profile") ?? "main"
        self.serverUrl = defaults.string(forKey: "last_server") ?? Self.defaultServer
        let profilesDir = dataDir.appendingPathComponent("profiles").path
        let known = (try? FileManager.default.contentsOfDirectory(atPath: profilesDir)) ?? []
        let hasProfile = known.contains { $0.hasSuffix(".pc") }
        self.phase = hasProfile ? .gate : .create
    }

    /// Profiles present in the app directory (desktop-style picker source).
    func knownProfiles() -> [String] {
        let dir = URL(fileURLWithPath: core.dataDir).appendingPathComponent("profiles").path
        let files = (try? FileManager.default.contentsOfDirectory(atPath: dir)) ?? []
        return files.filter { $0.hasSuffix(".pc") }
            .map { String($0.dropLast(3)) }
            .sorted()
    }

    private func rememberSelection() {
        let defaults = UserDefaults.standard
        defaults.set(profileName, forKey: "last_profile")
        defaults.set(serverUrl, forKey: "last_server")
    }

    private func run<T>(_ work: @escaping (MobileCore) throws -> T) async -> T? {
        busy = true
        error = nil
        defer { busy = false }
        let core = self.core
        do {
            return try await Task.detached(priority: .userInitiated) { try work(core) }.value
        } catch let e as MobileCore.MobileError {
            error = e.message
            return nil
        } catch {
            self.error = "\(error)"
            return nil
        }
    }

    func open(pin: String) async {
        guard let info: AccountInfo = await run({ (core: MobileCore) -> AccountInfo in
            try core.callDecoded("open", [
                "profile": self.profileName,
                "data_dir": core.dataDir,
                "server": self.serverUrl,
                "pin": pin,
            ])
        }) else { return }
        enterMain(info)
    }

    func create(profile: String, server: String, pin: String) async {
        profileName = profile
        serverUrl = server
        guard let info: AccountInfo = await run({ (core: MobileCore) -> AccountInfo in
            try core.callDecoded("init", [
                "profile": profile,
                "data_dir": core.dataDir,
                "server": server,
                "pin": pin,
            ])
        }) else { return }
        account = info
        rememberSelection()
        phase = .createdInfo
    }

    func link(profile: String, server: String, code: String, key: String, pin: String) async {
        profileName = profile
        serverUrl = server
        guard let info: AccountInfo = await run({ (core: MobileCore) -> AccountInfo in
            try core.callDecoded("import_link", [
                "profile": profile,
                "data_dir": core.dataDir,
                "server": server,
                "code": code,
                "key": key,
                "pin": pin,
            ])
        }) else { return }
        account = info
        rememberSelection()
        phase = .createdInfo
    }

    func rotatePin(newPin: String) async {
        guard let info: AccountInfo = await run({ (core: MobileCore) -> AccountInfo in
            try core.callDecoded("rotate_pin", ["new_pin": newPin])
        }) else { return }
        enterMain(info)
    }

    func lock() async {
        _ = await run { core in try core.callObject("lock") }
        account = nil
        contacts = []
        groups = []
        history = []
        tab = .chats
        phase = .gate
    }

    private func enterMain(_ info: AccountInfo) {
        account = info
        profileName = info.profile
        serverUrl = info.server
        rememberSelection()
        phase = info.pinRotationDue ? .rotate : .main
        Task { await refreshLists() }
    }

    func finishCreatedInfo() {
        phase = .main
        Task { await refreshLists() }
    }

    func refreshLists() async {
        let fetchedContacts: [ContactInfo]? = await run { core in
            try core.callArrayDecoded("list_contacts")
        }
        if let fetchedContacts { contacts = fetchedContacts }
        let fetchedGroups: [GroupInfo]? = await run { core in
            try core.callArrayDecoded("list_groups")
        }
        if let fetchedGroups { groups = fetchedGroups }
        let fetchedHistory: [HistoryInfo]? = await run { core in
            try core.callArrayDecoded("history")
        }
        if let fetchedHistory { history = fetchedHistory }
    }

    func recvAndRefresh() async {
        _ = await run { core in try core.callObject("recv") }
        await refreshLists()
    }

    func sendText(to accountId: String, text: String) async {
        _ = await run { core in
            try core.callObject("send_text", ["uid": accountId, "text": text])
        }
        await refreshLists()
    }

    func sendGroup(name: String, text: String) async {
        _ = await run { core in
            try core.callObject("group_send", ["name": name, "text": text])
        }
        await refreshLists()
    }

    func addContact(uid: String, alias: String) async {
        _ = await run { core in
            try core.callObject("add_contact", ["uid": uid, "alias": alias])
        }
        await refreshLists()
    }

    func verifyContact(uid: String, code: String) async {
        _ = await run { core in
            try core.callObject("verify_contact", ["uid": uid, "code": code])
        }
        await refreshLists()
    }

    func deleteContact(uid: String) async {
        _ = await run { core in
            try core.callObject("delete_contact", ["uid": uid])
        }
        await refreshLists()
    }

    func createGroup(name: String, members: [String]) async {
        _ = await run { core in
            try core.callObject("create_group", ["name": name, "members": members])
        }
        await refreshLists()
    }

    func exportLink() async -> (code: String, key: String)? {
        await run { core in
            let dict = try core.callObject("export_link")
            return (dict["code"] as? String ?? "", dict["key"] as? String ?? "")
        }
    }

    func linkQrParts(code: String, key: String) async -> [String] {
        let parts: [String]? = await run { (core: MobileCore) -> [String] in
            let dict = try core.callObject("link_qr_parts", ["code": code, "key": key])
            return dict["parts"] as? [String] ?? []
        }
        return parts ?? []
    }

    func listDevices() async -> [DeviceInfo]? {
        await run { core in
            try core.callArrayDecoded("list_devices")
        }
    }

    func unlinkDevice(deviceId: String) async -> [DeviceInfo]? {
        _ = await run { core in
            try core.callObject("unlink_device", ["device_id": deviceId])
        }
        return await listDevices()
    }

    func publishRecovery() async {
        if let info: AccountInfo = await run({ (core: MobileCore) -> AccountInfo in
            try core.callDecoded("publish_recovery")
        }) {
            account = info
        }
    }

    var isAdminProfile: Bool {
        account?.profile.caseInsensitiveCompare("admin") == .orderedSame
    }

    /// Copy a picked (security-scoped) file into the temp directory where
    /// the Rust core can read it plainly, then send it in the chat.
    func sendFile(target: ChatTarget, sourceURL: URL, caption: String) async {
        let copiedPath: String? = await Task.detached(priority: .userInitiated) {
            let accessing = sourceURL.startAccessingSecurityScopedResource()
            defer { if accessing { sourceURL.stopAccessingSecurityScopedResource() } }
            let dest = FileManager.default.temporaryDirectory
                .appendingPathComponent("\(UUID().uuidString)-\(sourceURL.lastPathComponent)")
            do {
                try FileManager.default.copyItem(at: sourceURL, to: dest)
                return dest.path
            } catch {
                return nil
            }
        }.value
        guard let copiedPath else {
            error = "Could not read the picked file."
            return
        }
        switch target {
        case .direct(let accountId):
            _ = await run { core in
                try core.callObject("send_file", [
                    "uid": accountId,
                    "path": copiedPath,
                    "caption": caption,
                ])
            }
        case .group(_, let name):
            _ = await run { core in
                try core.callObject("group_send_file", [
                    "name": name,
                    "path": copiedPath,
                    "caption": caption,
                ])
            }
        }
        await refreshLists()
    }

    /// Download an attachment into Documents (unique name) and return its URL.
    func saveAttachment(id: String, fileName: String) async -> URL? {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        try? FileManager.default.createDirectory(at: docs, withIntermediateDirectories: true)
        var destination = docs.appendingPathComponent(fileName)
        var counter = 1
        while FileManager.default.fileExists(atPath: destination.path) {
            let base = (fileName as NSString).deletingPathExtension
            let ext = (fileName as NSString).pathExtension
            let name = ext.isEmpty ? "\(base) (\(counter))" : "\(base) (\(counter)).\(ext)"
            destination = docs.appendingPathComponent(name)
            counter += 1
        }
        let destPath = destination.path
        let result: [String: Any]? = await run { core in
            try core.callObject("save_attachment", [
                "attachment": id,
                "destination": destPath,
            ])
        }
        guard let result, let path = result["path"] as? String else { return nil }
        return URL(fileURLWithPath: path)
    }

    // MARK: - Relay Admin (profile named "admin" only, like desktop)

    struct AdminStatusInfo: Decodable {
        let initialized: Bool
        let tiersEnabled: Bool
        let loggedIn: Bool
        enum CodingKeys: String, CodingKey {
            case initialized
            case tiersEnabled = "tiers_enabled"
            case loggedIn = "logged_in"
        }
    }

    struct AdminAccountInfo: Decodable, Identifiable {
        var id: String { uid }
        let uid: String
        let tier: String
        let createdAt: UInt64
        enum CodingKeys: String, CodingKey {
            case uid, tier
            case createdAt = "created_at"
        }
    }

    func adminStatus(relay: String) async -> AdminStatusInfo? {
        await run { (core: MobileCore) -> AdminStatusInfo in
            try core.callDecoded("admin_status", ["relay": relay])
        }
    }

    func adminSetup(relay: String, password: String) async -> Bool {
        let ok: [String: Any]? = await run { core in
            try core.callObject("admin_setup", ["relay": relay, "password": password])
        }
        return ok != nil
    }

    func adminLogin(relay: String, password: String) async -> Bool {
        let ok: [String: Any]? = await run { core in
            try core.callObject("admin_login", ["relay": relay, "password": password])
        }
        return ok != nil
    }

    func adminAccounts(relay: String) async -> [AdminAccountInfo] {
        let data: [String: Any]? = await run { core in
            try core.callObject("admin_accounts", ["relay": relay])
        }
        guard let data, let raw = data["accounts"] as? [[String: Any]] else { return [] }
        let encoded = try? JSONSerialization.data(withJSONObject: raw)
        guard let encoded else { return [] }
        return (try? JSONDecoder().decode([AdminAccountInfo].self, from: encoded)) ?? []
    }

    func adminSetTier(relay: String, uid: String, tier: String) async -> Bool {
        let result: [String: Any]? = await run { core in
            try core.callObject("admin_set_tier", ["relay": relay, "uid": uid, "tier": tier])
        }
        return (result?["updated"] as? Bool) ?? false
    }

    func adminLogout() async {
        _ = await run { core in try core.callObject("admin_logout") }
    }
}
