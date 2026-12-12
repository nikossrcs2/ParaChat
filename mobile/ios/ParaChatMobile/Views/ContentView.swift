import SwiftUI
import UIKit
import AVFoundation
import CoreImage
import UniformTypeIdentifiers

struct ContentView: View {
    @EnvironmentObject var model: MobileModel

    var body: some View {
        Group {
            switch model.phase {
            case .gate:
                PinGateView(title: "Unlock ParaChat", button: "Unlock", showsProfileServer: true) { pin in
                    Task { await model.open(pin: pin) }
                }
            case .create:
                CreateLinkView(linking: false) { linking in
                    model.phase = linking ? .link : .create
                }
            case .link:
                CreateLinkView(linking: true) { linking in
                    model.phase = linking ? .link : .create
                }
            case .createdInfo:
                CreatedInfoView()
            case .rotate:
                PinGateView(
                    title: "PIN rotation required",
                    subtitle: "Your daily PIN rotation is due. Choose a new PIN to continue.",
                    button: "Set new PIN"
                ) { pin in
                    Task { await model.rotatePin(newPin: pin) }
                }
            case .main:
                MainView()
            }
        }
        .animation(.default, value: model.phase == .main)
    }
}

// MARK: - Shared bits

func chunkText(_ text: String, width: Int) -> String {
    var out = ""
    var count = 0
    for ch in text {
        if count > 0 && count % width == 0 { out.append("\n") }
        out.append(ch)
        count += 1
    }
    return out
}

struct AppMark: View {
    var size: CGFloat = 72
    var body: some View {
        Image("LaunchLogo")
            .resizable()
            .scaledToFit()
            .frame(width: size, height: size)
            .clipShape(RoundedRectangle(cornerRadius: size * 0.22))
            .accessibilityLabel("ParaChat")
    }
}

/// Render a QR code image for a link URI, or nil if it does not fit.
func qrImage(for text: String) -> UIImage? {
    guard let data = text.data(using: .utf8),
          let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
    filter.setValue(data, forKey: "inputMessage")
    filter.setValue("M", forKey: "inputCorrectionLevel")
    guard let ciImage = filter.outputImage else { return nil }
    let scaled = ciImage.transformed(by: CGAffineTransform(scaleX: 10, y: 10))
    let size = scaled.extent.size
    let renderer = UIGraphicsImageRenderer(size: size)
    return renderer.image { _ in
        if let ctx = UIGraphicsGetCurrentContext() {
            ctx.interpolationQuality = .none
        }
        UIImage(ciImage: scaled).draw(in: CGRect(origin: .zero, size: size))
    }
}

/// Parse a scanned link QR payload: full URI or a bare PCL1- code.
func parseLinkQr(_ raw: String) -> (code: String, key: String)? {
    let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    if text.hasPrefix("PCL1-") { return (text, "") }
    guard let query = text.split(separator: "?", maxSplits: 1).last,
          text.hasPrefix("parachat://link/v1?") else { return nil }
    var code: String?
    var key = ""
    for pair in query.split(separator: "&") {
        let parts = pair.split(separator: "=", maxSplits: 1)
        guard parts.count == 2 else { continue }
        if parts[0] == "code" { code = String(parts[1]) }
        if parts[0] == "key" { key = String(parts[1]) }
    }
    guard let code else { return nil }
    return (code, key)
}

struct LinkQrPart {
    let sid: String
    let index: Int
    let total: Int
    let data: String
}

func parseLinkQrPart(_ raw: String) -> LinkQrPart? {
    let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    guard text.hasPrefix("parachat://linkqr/v1?"),
          let query = text.split(separator: "?", maxSplits: 1).last else { return nil }
    var sid: String?
    var part: String?
    var data: String?
    for pair in query.split(separator: "&") {
        let parts = pair.split(separator: "=", maxSplits: 1)
        guard parts.count == 2 else { continue }
        switch parts[0] {
        case "sid": sid = String(parts[1])
        case "part": part = String(parts[1])
        case "data": data = String(parts[1])
        default: break
        }
    }
    guard let sid, let part, let data else { return nil }
    let indexTotal = part.split(separator: "/")
    guard indexTotal.count == 2,
          let index = Int(indexTotal[0]), let total = Int(indexTotal[1]),
          index >= 1, total >= 1, index <= total else { return nil }
    return LinkQrPart(sid: sid, index: index - 1, total: total, data: data)
}

/// Human-readable list of the first few missing 1-based part numbers.
func missingPartsText(_ parts: [Int: String], _ total: Int) -> String {
    guard total > 0 else { return "" }
    let missing = (1...total).filter { parts[$0 - 1] == nil }
    let shown = missing.prefix(3).map(String.init).joined(separator: ", ")
    return shown + (missing.count > 3 ? "…" : "")
}

func assembleLinkQr(parts: [Int: String], total: Int) -> String? {
    guard parts.count >= total else { return nil }
    var bytes = [UInt8]()
    for index in 0..<total {
        guard let hexChunk = parts[index], hexChunk.count.isMultiple(of: 2) else { return nil }
        var i = hexChunk.startIndex
        while i < hexChunk.endIndex {
            let j = hexChunk.index(i, offsetBy: 2)
            guard let byte = UInt8(hexChunk[i..<j], radix: 16) else { return nil }
            bytes.append(byte)
            i = j
        }
    }
    return String(bytes: bytes, encoding: .utf8)
}

struct QRScannerView: UIViewRepresentable {
    var onResult: (String) -> Void

    func makeUIView(context: Context) -> ScannerUIView {
        let view = ScannerUIView()
        view.onResult = onResult
        return view
    }

    func updateUIView(_ uiView: ScannerUIView, context: Context) {
        uiView.onResult = onResult
    }
}

final class ScannerUIView: UIView, AVCaptureMetadataOutputObjectsDelegate {
    var onResult: ((String) -> Void)?
    private let session = AVCaptureSession()
    private var previewLayer: AVCaptureVideoPreviewLayer?
    private var lastRaw: String?
    private var lastAt: Date?

    override init(frame: CGRect) {
        super.init(frame: frame)
        setup()
    }

    required init?(coder: NSCoder) {
        super.init(coder: coder)
        setup()
    }

    private func setup() {
        guard let device = AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: device),
              session.canAddInput(input) else { return }
        session.addInput(input)
        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else { return }
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: DispatchQueue.main)
        output.metadataObjectTypes = [.qr]
        let layer = AVCaptureVideoPreviewLayer(session: session)
        layer.videoGravity = .resizeAspectFill
        self.previewLayer = layer
        self.layer.addSublayer(layer)
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.session.startRunning()
        }
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        previewLayer?.frame = bounds
    }

    func metadataOutput(
        _ output: AVCaptureMetadataOutput,
        didOutput objects: [AVMetadataObject],
        from connection: AVCaptureConnection
    ) {
        guard let object = objects.first as? AVMetadataMachineReadableCodeObject,
              let raw = object.stringValue else { return }
        // Multi-part links scan several codes in a row: forward each new
        // code (throttling repeats of the one still in view) and let the
        // caller decide when the set is complete.
        let now = Date()
        if raw == lastRaw, let lastAt, now.timeIntervalSince(lastAt) < 1.5 {
            return
        }
        lastRaw = raw
        lastAt = now
        onResult?(raw)
    }
}

struct IdentifiableURL: Identifiable {
    let url: URL
    var id: String { url.path }
}

struct ShareSheet: UIViewControllerRepresentable {
    let url: URL
    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: [url], applicationActivities: nil)
    }
    func updateUIViewController(_ controller: UIActivityViewController, context: Context) {}
}

/// Bounded display for huge pasted/scanned secrets: the full value stays
/// in state for submission, the field itself never lays out tens of
/// thousands of characters.
struct LargePasteSummary: View {
    let label: String
    let value: String
    var onClear: () -> Void
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text("\(label) pasted (\(value.count) characters)").font(.footnote)
                Spacer()
                Button("Clear") { onClear() }.font(.footnote)
            }
            Text("\(String(value.prefix(16)))…\(String(value.suffix(8)))")
                .font(.system(.footnote, design: .monospaced))
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color(.secondarySystemBackground))
        .cornerRadius(8)
    }
}

struct SecretBox: View {
    let label: String
    let value: String
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(label).font(.headline)
                Spacer()
                Button("copy") { UIPasteboard.general.string = value }
            }
            ScrollView(.vertical) {
                Text(chunkText(value, width: 48))
                    .font(.system(.footnote, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(8)
            }
            .frame(height: 84)
            .background(Color(.secondarySystemBackground))
            .cornerRadius(8)
        }
    }
}

func fmtTime(_ unixSecs: UInt64) -> String {
    let formatter = DateFormatter()
    formatter.dateFormat = "dd MMM HH:mm"
    formatter.locale = Locale(identifier: "en_US_POSIX")
    return formatter.string(from: Date(timeIntervalSince1970: TimeInterval(unixSecs)))
}

struct ErrorBanner: View {
    let text: String?
    var body: some View {
        if let text {
            Text("Error: \(text)")
                .font(.footnote)
                .foregroundColor(.red)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

// MARK: - Gate / rotate

struct PinGateView: View {
    @EnvironmentObject var model: MobileModel
    let title: String
    var subtitle: String? = nil
    let button: String
    /// Desktop-style profile + relay selection (unlock screen only).
    var showsProfileServer: Bool = false
    let onSubmit: (String) -> Void

    @State private var pin = ""

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                AppMark()
                Text(title).font(.title2).bold()
                if let subtitle {
                    Text(subtitle).multilineTextAlignment(.center)
                }
                if showsProfileServer {
                    TextField("Profile", text: $model.profileName)
                        .textFieldStyle(.roundedBorder)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    let known = model.knownProfiles()
                    if !known.isEmpty {
                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack {
                                ForEach(known, id: \.self) { name in
                                    Button(name == model.profileName ? "● \(name)" : name) {
                                        model.profileName = name
                                    }
                                    .font(.footnote)
                                }
                            }
                        }
                    }
                    TextField("Relay URL", text: $model.serverUrl)
                        .textFieldStyle(.roundedBorder)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    HStack {
                        Button("Public relay") { model.serverUrl = MobileModel.defaultServer }
                        Button("Local relay") { model.serverUrl = "http://127.0.0.1:8080" }
                        Spacer()
                    }
                    .font(.footnote)
                }
                SecureField("PIN", text: $pin)
                    .textFieldStyle(.roundedBorder)
                ErrorBanner(text: model.error)
                Button {
                    onSubmit(pin)
                    pin = ""
                } label: {
                    Text(model.busy ? "Working…" : button)
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .disabled(model.busy || pin.count < MobileModel.minPinLength
                    || (showsProfileServer && (model.profileName.trimmingCharacters(in: .whitespaces).isEmpty
                        || model.serverUrl.trimmingCharacters(in: .whitespaces).isEmpty)))
                if !pin.isEmpty && pin.count < MobileModel.minPinLength {
                    Text("PIN must be at least \(MobileModel.minPinLength) characters.")
                        .font(.footnote)
                }
                if showsProfileServer {
                    HStack {
                        Button("Create new identity") { model.phase = .create }
                        Button("Link a device") { model.phase = .link }
                    }
                    .font(.footnote)
                }
            }
            .padding(24)
        }
    }
}

// MARK: - Create / link

struct CreateLinkView: View {
    @EnvironmentObject var model: MobileModel
    let linking: Bool
    let onSwitchMode: (Bool) -> Void

    @State private var server = MobileModel.defaultServer
    @State private var code = ""
    @State private var key = ""
    @State private var pin = ""
    @State private var confirm = ""
    @State private var scanning = false
    @State private var scanError: String?
    @State private var scanSid: String?
    @State private var scanTotal = 0
    @State private var scanParts: [Int: String] = [:]

    var body: some View {
        ScrollView {
            VStack(spacing: 12) {
                AppMark()
                Text("ParaChat").font(.largeTitle).bold()
                Picker("Mode", selection: Binding(
                    get: { linking },
                    set: { onSwitchMode($0) }
                )) {
                    Text("Create identity").tag(false)
                    Text("Link a device").tag(true)
                }
                .pickerStyle(.segmented)

                TextField("Profile name", text: $model.profileName)
                    .textFieldStyle(.roundedBorder)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)

                if linking {
                    Text("Join an existing account with a one-time PCL1 link code + key generated on another device (desktop GUI Identity → Device link, or `parachat device export`).")
                        .font(.body)
                    if code.count <= 2000 {
                        TextField("Link code (PCL1-…)", text: $code)
                            .textFieldStyle(.roundedBorder)
                            .autocorrectionDisabled()
                    } else {
                        LargePasteSummary(label: "Link code", value: code) { code = "" }
                    }
                    if key.count <= 2000 {
                        TextField("Link key (64 hex)", text: $key)
                            .textFieldStyle(.roundedBorder)
                            .autocorrectionDisabled()
                            .textInputAutocapitalization(.never)
                    } else {
                        LargePasteSummary(label: "Link key", value: key) { key = "" }
                    }
                    Button("Scan QR code") {
                        Task {
                            let granted = await withCheckedContinuation { (cont: CheckedContinuation<Bool, Never>) in
                                AVCaptureDevice.requestAccess(for: .video) { granted in
                                    cont.resume(returning: granted)
                                }
                            }
                            if granted {
                                scanning = true
                            } else {
                                scanError = "Camera permission denied. Paste the link code instead."
                            }
                        }
                    }
                    if let scanError {
                        Text(scanError).font(.footnote).foregroundColor(.red)
                    }
                }
                TextField("Relay URL", text: $server)
                    .textFieldStyle(.roundedBorder)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                HStack {
                    Button("Public relay") { server = MobileModel.defaultServer }
                    Button("Local relay") { server = "http://127.0.0.1:8080" }
                    Spacer()
                }
                .font(.footnote)
                SecureField(linking ? "New PIN for this device" : "Passphrase / PIN", text: $pin)
                    .textFieldStyle(.roundedBorder)
                SecureField("Repeat PIN", text: $confirm)
                    .textFieldStyle(.roundedBorder)
                ErrorBanner(text: model.error)
                if pin != confirm && !confirm.isEmpty {
                    Text("PINs do not match.").font(.footnote)
                }
                let ready = !model.busy && pin.count >= MobileModel.minPinLength && pin == confirm
                    && !server.isEmpty && !model.profileName.trimmingCharacters(in: .whitespaces).isEmpty
                    && (!linking || (!code.isEmpty && (!key.isEmpty || code.contains("key="))))
                Button {
                    Task {
                        let profile = model.profileName.trimmingCharacters(in: .whitespaces)
                        if linking {
                            await model.link(profile: profile,
                                             server: server.trimmingCharacters(in: .whitespaces),
                                             code: code.trimmingCharacters(in: .whitespaces),
                                             key: key.trimmingCharacters(in: .whitespaces),
                                             pin: pin)
                        } else {
                            await model.create(profile: profile,
                                               server: server.trimmingCharacters(in: .whitespaces),
                                               pin: pin)
                        }
                    }
                } label: {
                    Text(model.busy ? "Working…" : (linking ? "Link this device" : "Create identity"))
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .disabled(!ready)
            }
            .padding(24)
        }
        .sheet(isPresented: $scanning) {
            ZStack {
                QRScannerView { raw in
                    if let part = parseLinkQrPart(raw) {
                        if scanSid != part.sid {
                            scanSid = part.sid
                            scanTotal = part.total
                            scanParts = [:]
                        }
                        scanParts[part.index] = part.data
                        if let inner = assembleLinkQr(parts: scanParts, total: part.total),
                           let parsed = parseLinkQr(inner) {
                            code = parsed.code
                            if !parsed.key.isEmpty { key = parsed.key }
                            scanError = nil
                            scanSid = nil
                            scanParts = [:]
                            scanTotal = 0
                            scanning = false
                        }
                    } else {
                        scanning = false
                        if let parsed = parseLinkQr(raw) {
                            code = parsed.code
                            if !parsed.key.isEmpty { key = parsed.key }
                            scanError = nil
                        } else {
                            scanError = "That QR code is not a ParaChat device-link code."
                        }
                    }
                }
                .ignoresSafeArea()
                VStack {
                    HStack {
                        Spacer()
                        Button("Cancel") {
                            scanning = false
                            scanSid = nil
                            scanParts = [:]
                            scanTotal = 0
                        }
                        .padding()
                    }
                    Spacer()
                    if scanSid != nil {
                        Text("Captured \(scanParts.count) of \(scanTotal) - missing part(s) \(missingPartsText(scanParts, scanTotal)). Keep scanning; they come around again.")
                            .font(.headline)
                            .padding(8)
                            .background(Color.black.opacity(0.55))
                            .foregroundColor(.white)
                            .cornerRadius(8)
                            .padding(.bottom, 32)
                    }
                }
            }
        }
    }
}

// MARK: - Created info

struct CreatedInfoView: View {
    @EnvironmentObject var model: MobileModel
    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                AppMark()
                Text("Save your identity offline").font(.title2).bold()
                Text("These two values are the only way back into this account if the local profile is wiped. Without both, a wiped profile cannot be restored.")
                if let account = model.account {
                    SecretBox(label: "UID", value: account.account)
                    SecretBox(label: "Recovery key", value: account.recoveryKey)
                    Text("The recovery key is also shown later under Identity.")
                        .font(.footnote)
                }
                Button("I've saved them — enter ParaChat") {
                    model.finishCreatedInfo()
                }
                .buttonStyle(.borderedProminent)
            }
            .padding(24)
        }
    }
}

// MARK: - Main

struct MainView: View {
    @EnvironmentObject var model: MobileModel
    var body: some View {
        TabView(selection: $model.tab) {
            ChatsTab()
                .tabItem { Label("Chats", systemImage: "message") }
                .tag(MainTab.chats)
            ContactsView()
                .tabItem { Label("Contacts", systemImage: "person.2") }
                .tag(MainTab.contacts)
            GroupsView()
                .tabItem { Label("Groups", systemImage: "person.3") }
                .tag(MainTab.groups)
            IdentityView()
                .tabItem { Label("Identity", systemImage: "identification") }
                .tag(MainTab.identity)
            if model.isAdminProfile {
                AdminView()
                    .tabItem { Label("Admin", systemImage: "gearshape") }
                    .tag(MainTab.admin)
            }
        }
    }
}

struct ChatsTab: View {
    @EnvironmentObject var model: MobileModel
    var body: some View {
        NavigationStack {
            Group {
                if model.contacts.isEmpty && model.groups.isEmpty {
                    Text("No conversations yet. Add and verify a contact, then chat.")
                        .padding()
                } else {
                    List {
                        if !model.contacts.isEmpty {
                            Section("DIRECT") {
                                ForEach(model.contacts) { contact in
                                    NavigationLink(value: ChatTarget.direct(account: contact.account)) {
                                        VStack(alignment: .leading) {
                                            Text(contact.label).font(.headline)
                                            Text(contact.verified ? "verified" : "UNVERIFIED — tap to verify")
                                                .font(.footnote)
                                        }
                                    }
                                }
                            }
                        }
                        if !model.groups.isEmpty {
                            Section("GROUPS") {
                                ForEach(model.groups) { group in
                                    NavigationLink(value: ChatTarget.group(id: group.groupId, name: group.name)) {
                                        VStack(alignment: .leading) {
                                            Text("# \(group.name)").font(.headline)
                                            Text("group").font(.footnote)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            .navigationTitle("ParaChat")
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button("Check messages") {
                        Task { await model.recvAndRefresh() }
                    }
                    .disabled(model.busy)
                }
            }
            .navigationDestination(for: ChatTarget.self) { target in
                ChatView(target: target)
            }
        }
    }
}

struct ChatView: View {
    @EnvironmentObject var model: MobileModel
    let target: ChatTarget
    @State private var composer = ""
    @State private var importing = false
    @State private var downloaded: IdentifiableURL?

    private var title: String {
        switch target {
        case .direct(let account): return String(account.prefix(8)) + "…"
        case .group(_, let name): return "# \(name)"
        }
    }

    private var visible: [HistoryInfo] {
        guard let me = model.account?.account else { return [] }
        let filtered = model.history.filter { entry in
            switch target {
            case .direct(let account):
                return entry.group == nil &&
                    ((entry.from == account && entry.to == me) ||
                     (entry.from == me && entry.to == account))
            case .group(let id, _):
                return entry.group == id
            }
        }
        return filtered.sorted { ($0.sentAt, $0.at) < ($1.sentAt, $1.at) }
    }

    var body: some View {
        VStack(spacing: 0) {
            ErrorBanner(text: model.error).padding(.horizontal)
            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 8) {
                        if visible.isEmpty {
                            Text("No messages yet.").padding()
                        }
                        ForEach(Array(visible.enumerated()), id: \.offset) { index, entry in
                            HStack {
                                if entry.outgoing { Spacer(minLength: 40) }
                                VStack(alignment: entry.outgoing ? .trailing : .leading, spacing: 2) {
                                    if !entry.outgoing, case .group = target {
                                        Text(String(entry.from.prefix(8))).font(.caption2)
                                    }
                                    Text(entry.text)
                                    if let fileName = entry.fileName {
                                        Text("[file] \(fileName) (\(entry.fileSize ?? 0) bytes)")
                                            .font(.footnote)
                                        if let attachmentId = entry.fileAttachment {
                                            Button("Save file") {
                                                Task {
                                                    if let url = await model.saveAttachment(
                                                        id: attachmentId, fileName: fileName
                                                    ) {
                                                        downloaded = IdentifiableURL(url: url)
                                                    }
                                                }
                                            }
                                            .font(.footnote)
                                            .disabled(model.busy)
                                        }
                                    }
                                    Text(fmtTime(entry.sentAt)).font(.caption2).foregroundColor(.secondary)
                                }
                                .padding(10)
                                .background(entry.outgoing ? Color.blue.opacity(0.18) : Color.gray.opacity(0.15))
                                .cornerRadius(12)
                                if !entry.outgoing { Spacer(minLength: 40) }
                            }
                            .id(index)
                        }
                    }
                    .padding()
                }
                .onChange(of: visible.count) { _ in
                    if let last = visible.indices.last {
                        withAnimation { proxy.scrollTo(last, anchor: .bottom) }
                    }
                }
            }
            HStack {
                Button("Attach") { importing = true }
                    .disabled(model.busy)
                TextField("Message", text: $composer)
                    .textFieldStyle(.roundedBorder)
                Button("Send") {
                    let text = composer
                    composer = ""
                    Task {
                        switch target {
                        case .direct(let account):
                            await model.sendText(to: account, text: text)
                        case .group(_, let name):
                            await model.sendGroup(name: name, text: text)
                        }
                    }
                }
                .disabled(model.busy || composer.isEmpty)
            }
            .padding()
        }
        .navigationTitle(title)
        .fileImporter(isPresented: $importing, allowedContentTypes: [.item]) { result in
            if case .success(let url) = result {
                let caption = composer
                composer = ""
                Task { await model.sendFile(target: target, sourceURL: url, caption: caption) }
            }
        }
        .sheet(item: $downloaded) { item in
            ShareSheet(url: item.url)
        }
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button("Refresh") { Task { await model.recvAndRefresh() } }
                    .disabled(model.busy)
            }
        }
        .task {
            await model.recvAndRefresh()
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 20_000_000_000)
                if Task.isCancelled { break }
                await model.recvAndRefresh()
            }
        }
    }
}

struct ContactsView: View {
    @EnvironmentObject var model: MobileModel
    @State private var uid = ""
    @State private var alias = ""
    @State private var verifyCodes: [String: String] = [:]
    @State private var confirmDelete: String?

    var body: some View {
        NavigationStack {
            VStack(spacing: 12) {
                ErrorBanner(text: model.error)
                HStack {
                    TextField("Contact UID (32 hex)", text: $uid)
                        .textFieldStyle(.roundedBorder)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    TextField("Alias (optional)", text: $alias)
                        .textFieldStyle(.roundedBorder)
                    Button("Add") {
                        let u = uid.trimmingCharacters(in: .whitespaces)
                        let a = alias.trimmingCharacters(in: .whitespaces)
                        uid = ""
                        alias = ""
                        Task { await model.addContact(uid: u, alias: a) }
                    }
                    .disabled(model.busy || uid.isEmpty)
                }
                if model.contacts.isEmpty {
                    Text("No contacts yet.")
                    Spacer()
                } else {
                    List(model.contacts) { contact in
                        VStack(alignment: .leading, spacing: 4) {
                            Text("\(contact.label)  " + (contact.verified ? "VERIFIED" : "UNVERIFIED"))
                                .font(.headline)
                            Text(contact.account).font(.footnote).textSelection(.enabled)
                            Text("SAS: \(contact.sas)").font(.footnote)
                            Text("\(contact.devices) device(s)").font(.footnote)
                            if !contact.verified {
                                HStack {
                                    TextField("SAS from them", text: binding(for: contact.account))
                                        .textFieldStyle(.roundedBorder)
                                    Button("Verify") {
                                        Task {
                                            await model.verifyContact(
                                                uid: contact.account,
                                                code: verifyCodes[contact.account] ?? ""
                                            )
                                        }
                                    }
                                    .disabled(model.busy || (verifyCodes[contact.account] ?? "").isEmpty)
                                }
                            }
                            if confirmDelete == contact.account {
                                HStack {
                                    Button("Confirm delete", role: .destructive) {
                                        confirmDelete = nil
                                        Task { await model.deleteContact(uid: contact.account) }
                                    }
                                    Button("Keep") { confirmDelete = nil }
                                }
                            } else {
                                Button("Delete contact", role: .destructive) {
                                    confirmDelete = contact.account
                                }
                                .font(.footnote)
                            }
                        }
                        .padding(.vertical, 4)
                    }
                }
            }
            .padding()
            .navigationTitle("Contacts")
        }
    }

    private func binding(for account: String) -> Binding<String> {
        Binding(
            get: { verifyCodes[account] ?? "" },
            set: { verifyCodes[account] = $0 }
        )
    }
}

struct GroupsView: View {
    @EnvironmentObject var model: MobileModel
    @State private var name = ""
    @State private var members = ""

    var body: some View {
        NavigationStack {
            VStack(spacing: 12) {
                ErrorBanner(text: model.error)
                TextField("Group name", text: $name)
                    .textFieldStyle(.roundedBorder)
                TextField("Member UIDs (comma separated)", text: $members)
                    .textFieldStyle(.roundedBorder)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                Button("Create group") {
                    let groupName = name.trimmingCharacters(in: .whitespaces)
                    let memberList = members
                        .split(whereSeparator: { $0 == "," || $0 == ";" || $0 == " " || $0 == "\n" })
                        .map { $0.trimmingCharacters(in: .whitespaces) }
                        .filter { !$0.isEmpty }
                    name = ""
                    members = ""
                    Task { await model.createGroup(name: groupName, members: memberList) }
                }
                .disabled(model.busy || name.trimmingCharacters(in: .whitespaces).isEmpty)
                .frame(maxWidth: .infinity, alignment: .leading)

                if model.groups.isEmpty {
                    Text("No groups yet.")
                    Spacer()
                } else {
                    List(model.groups) { group in
                        NavigationLink(value: ChatTarget.group(id: group.groupId, name: group.name)) {
                            VStack(alignment: .leading) {
                                Text("# \(group.name)").font(.headline)
                                Text("\(group.members.count) member(s)" + (group.isCreator ? " · you are the creator" : ""))
                                    .font(.footnote)
                            }
                        }
                    }
                }
            }
            .padding()
            .navigationTitle("Groups")
            .navigationDestination(for: ChatTarget.self) { target in
                ChatView(target: target)
            }
        }
    }
}

struct AdminView: View {
    @EnvironmentObject var model: MobileModel
    @State private var relay = ""
    @State private var password = ""
    @State private var initialized: Bool?
    @State private var tiersEnabled = false
    @State private var loggedIn = false
    @State private var accounts: [MobileModel.AdminAccountInfo] = []
    @State private var localError: String?

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    Text("Set account storage tiers on the relay. Only the profile named “admin” sees this screen; tier changes are authenticated by the relay.")
                        .font(.footnote)
                    TextField("Relay URL", text: $relay)
                        .textFieldStyle(.roundedBorder)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    SecureField("Admin password", text: $password)
                        .textFieldStyle(.roundedBorder)
                    if let localError {
                        Text(localError).font(.footnote).foregroundColor(.red)
                    }
                    ErrorBanner(text: model.error)
                    HStack {
                        Button("Status") {
                            Task {
                                if let status = await model.adminStatus(relay: relay.trimmingCharacters(in: .whitespaces)) {
                                    initialized = status.initialized
                                    tiersEnabled = status.tiersEnabled
                                    loggedIn = status.loggedIn
                                }
                            }
                        }
                        Button("Set password") {
                            guard password.count >= 8 else {
                                localError = "Admin password must be at least 8 characters."
                                return
                            }
                            localError = nil
                            Task {
                                if await model.adminSetup(relay: relay.trimmingCharacters(in: .whitespaces), password: password) {
                                    password = ""
                                    initialized = true
                                    loggedIn = true
                                    accounts = await model.adminAccounts(relay: relay.trimmingCharacters(in: .whitespaces))
                                }
                            }
                        }
                        .disabled(model.busy || password.count < 8)
                        Button("Log in") {
                            localError = nil
                            Task {
                                if await model.adminLogin(relay: relay.trimmingCharacters(in: .whitespaces), password: password) {
                                    password = ""
                                    loggedIn = true
                                    accounts = await model.adminAccounts(relay: relay.trimmingCharacters(in: .whitespaces))
                                }
                            }
                        }
                        .disabled(model.busy || password.isEmpty)
                    }
                    if let initialized {
                        Text(initialized ? "Admin password is set on this relay." : "No Admin password yet — set one above.")
                            .font(.footnote)
                        Text(tiersEnabled
                             ? "Storage tiers enabled; logged in: \(loggedIn)"
                             : "Self-hosted relay: uniform limits, no tiers (tier buttons hidden).")
                            .font(.footnote)
                    }
                    if loggedIn {
                        HStack {
                            Button("Refresh accounts") {
                                Task { accounts = await model.adminAccounts(relay: relay.trimmingCharacters(in: .whitespaces)) }
                            }
                            .disabled(model.busy)
                            Button("Log out") {
                                Task {
                                    await model.adminLogout()
                                    loggedIn = false
                                    accounts = []
                                }
                            }
                            .disabled(model.busy)
                        }
                    }
                    if accounts.isEmpty {
                        Text("No accounts loaded. Log in, then refresh.")
                            .font(.footnote)
                    } else {
                        ForEach(accounts) { row in
                            VStack(alignment: .leading, spacing: 4) {
                                Text(row.uid).font(.footnote).textSelection(.enabled)
                                Text("tier: \(row.tier) · created \(fmtTime(row.createdAt))")
                                    .font(.footnote)
                                if tiersEnabled {
                                    HStack {
                                        Button("Premium") {
                                            Task {
                                                _ = await model.adminSetTier(
                                                    relay: relay.trimmingCharacters(in: .whitespaces),
                                                    uid: row.uid, tier: "premium")
                                                accounts = await model.adminAccounts(
                                                    relay: relay.trimmingCharacters(in: .whitespaces))
                                            }
                                        }
                                        .disabled(model.busy || row.tier == "premium")
                                        Button("Standard") {
                                            Task {
                                                _ = await model.adminSetTier(
                                                    relay: relay.trimmingCharacters(in: .whitespaces),
                                                    uid: row.uid, tier: "standard")
                                                accounts = await model.adminAccounts(
                                                    relay: relay.trimmingCharacters(in: .whitespaces))
                                            }
                                        }
                                        .disabled(model.busy || row.tier == "standard")
                                    }
                                }
                            }
                            .padding(.vertical, 4)
                        }
                    }
                }
                .padding()
            }
            .navigationTitle("Relay Admin")
            .onAppear {
                if relay.isEmpty {
                    relay = model.serverUrl
                }
            }
        }
    }
}

struct IdentityView: View {
    @EnvironmentObject var model: MobileModel
    @State private var linkCode: String?
    @State private var linkKey: String?
    @State private var qrParts: [String] = []
    @State private var qrPartIndex = 0
    @State private var qrPaused = false
    @State private var devices: [DeviceInfo] = []
    @State private var confirmUnlink: String?

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    ErrorBanner(text: model.error)
                    if let account = model.account {
                        infoRow("Profile", account.profile)
                        infoRow("UID", account.account, copyable: true)
                        infoRow("Device", account.deviceId, copyable: true)
                        infoRow("Mailbox", account.mailbox, copyable: true)
                        infoRow("Relay", account.server)
                        infoRow("Tier", account.tier)
                        SecretBox(label: "Recovery key", value: account.recoveryKey)
                        Text(account.recoveryPublishedAt == 0
                             ? "Recovery backup: not published"
                             : "Recovery backup: published \(fmtTime(account.recoveryPublishedAt))")
                            .font(.footnote)
                        Button("Publish recovery backup") {
                            Task { await model.publishRecovery() }
                        }
                        .disabled(model.busy)
                    }
                    Divider()
                    Text("Device link (multi-device)").font(.headline)
                    Text("Generate a one-time PCL1 code + key for another device/profile of this account.")
                        .font(.footnote)
                    HStack {
                        Button("Generate link code") {
                            Task {
                                if let pair = await model.exportLink() {
                                    linkCode = pair.code
                                    linkKey = pair.key
                                    qrParts = await model.linkQrParts(code: pair.code, key: pair.key)
                                    qrPartIndex = 0
                                }
                            }
                        }
                        .disabled(model.busy)
                        Button("Refresh devices") {
                            Task {
                                if let list = await model.listDevices() { devices = list }
                            }
                        }
                        .disabled(model.busy)
                    }
                    if let linkCode, let linkKey {
                        Text("Treat both as secrets. Anyone with both can link their device to this account.")
                            .font(.footnote)
                            .foregroundColor(.red)
                        SecretBox(label: "1 · Link code", value: linkCode)
                        SecretBox(label: "2 · Link key", value: linkKey)
                        if !qrParts.isEmpty {
                            let partUri = qrParts[min(qrPartIndex, qrParts.count - 1)]
                            if qrParts.count > 1 {
                                Text("Part \(qrPartIndex + 1) of \(qrParts.count) — auto-advances. Scan each code; the other device keeps scanning until all parts are captured. Tap the QR to pause/resume.")
                                    .font(.footnote)
                            } else {
                                Text("Scan with ParaChat mobile (Link a device → Scan QR code):")
                                    .font(.footnote)
                            }
                            if let image = qrImage(for: partUri) {
                                Image(uiImage: image)
                                    .interpolation(.none)
                                    .resizable()
                                    .scaledToFit()
                                    .frame(width: 220, height: 220)
                                    .onTapGesture { qrPaused.toggle() }
                                    .task(id: qrParts) {
                                        while qrParts.count > 1 && !Task.isCancelled {
                                            var waitedMs = 0
                                            while waitedMs < 2500 {
                                                try? await Task.sleep(nanoseconds: 250_000_000)
                                                if Task.isCancelled { break }
                                                waitedMs += 250
                                                if qrPaused { waitedMs = 0 }
                                            }
                                            if Task.isCancelled { break }
                                            qrPartIndex = (qrPartIndex + 1) % qrParts.count
                                        }
                                    }
                            } else {
                                Text("Could not render this QR part — copy the code and key as text instead.")
                                    .font(.footnote)
                                    .foregroundColor(.red)
                            }
                            if qrParts.count > 1 {
                                HStack {
                                    Button("‹ Prev") {
                                        if qrPartIndex > 0 { qrPartIndex -= 1 }
                                        qrPaused = true
                                    }
                                    .disabled(qrPartIndex <= 0)
                                    if qrPaused {
                                        Button("Resume") { qrPaused = false }
                                    }
                                    Button("Next ›") {
                                        if qrPartIndex < qrParts.count - 1 { qrPartIndex += 1 }
                                        qrPaused = true
                                    }
                                    .disabled(qrPartIndex >= qrParts.count - 1)
                                }
                                Text("Scanner missing a part? Jump to it here — it holds still while paused.")
                                    .font(.footnote)
                            }
                        }
                        Button("Done - clear code and key from screen") {
                            self.linkCode = nil
                            self.linkKey = nil
                            self.qrParts = []
                            self.qrPartIndex = 0
                            self.qrPaused = false
                        }
                    }
                    Text("Linked devices").font(.headline)
                    if devices.isEmpty {
                        Text("Press “Refresh devices” to load the list.").font(.footnote)
                    } else {
                        ForEach(devices) { device in
                            HStack(alignment: .firstTextBaseline) {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(device.deviceId + (device.thisDevice ? "  (this device)" : ""))
                                        .font(.footnote)
                                    Text("mailbox \(String(device.mailbox.prefix(8)))… · registered " +
                                         (device.createdAt == 0 ? "before device tracking" : fmtTime(device.createdAt)))
                                        .font(.footnote)
                                        .foregroundColor(.secondary)
                                }
                                Spacer()
                                if !device.thisDevice {
                                    if confirmUnlink == device.deviceId {
                                        Button("Confirm revoke", role: .destructive) {
                                            confirmUnlink = nil
                                            Task {
                                                if let list = await model.unlinkDevice(deviceId: device.deviceId) {
                                                    devices = list
                                                }
                                            }
                                        }
                                        Button("Keep") { confirmUnlink = nil }
                                    } else {
                                        Button("revoke", role: .destructive) {
                                            confirmUnlink = device.deviceId
                                        }
                                        .font(.footnote)
                                    }
                                }
                            }
                        }
                    }
                    Divider()
                    Button("Lock & switch profile", role: .destructive) {
                        Task { await model.lock() }
                    }
                    .disabled(model.busy)
                }
                .padding()
            }
            .navigationTitle("Identity")
        }
    }

    private func infoRow(_ label: String, _ value: String, copyable: Bool = false) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text("\(label):").font(.subheadline).bold()
            Text(value).font(.footnote).textSelection(.enabled)
            Spacer()
            if copyable {
                Button("copy") { UIPasteboard.general.string = value }
                    .font(.footnote)
            }
        }
    }
}
