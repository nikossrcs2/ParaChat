import Foundation
import ParaChatMobileFFI

/// Thin Swift wrapper over the Rust JSON dispatch core (see
/// crates/parachat-mobile-ffi). All protocol logic — including PIN unlock,
/// daily rotation and panic wipe — lives in Rust; this type only marshals
/// JSON in and out. Callers must not invoke it on the main thread for
/// network operations (enforced by MobileModel's detached tasks).
final class MobileCore {
    private var handle: UnsafeMutableRawPointer?
    /// Serializes every pm_call. The Rust Core holds one Client behind
    /// &mut references; concurrent calls (chat poll loop vs. user send)
    /// would race on session pickles/state and corrupt them. Mirrors the
    /// synchronized lock in Android's MobileCore.
    private let lock = NSLock()
    let dataDir: String

    struct MobileError: Error, LocalizedError {
        let message: String
        var errorDescription: String? { message }
    }

    init(dataDir: String) {
        self.dataDir = dataDir
        self.handle = pm_new()
    }

    deinit {
        if let handle {
            pm_free(handle)
        }
    }

    /// Returns the parsed JSON value of the envelope's `data` field.
    private func call(_ method: String, _ request: [String: Any]) throws -> Any {
        guard let handle else { throw MobileError(message: "core already freed") }
        let requestData = try JSONSerialization.data(withJSONObject: request)
        let requestJson = String(decoding: requestData, as: UTF8.self)
        lock.lock()
        defer { lock.unlock() }
        let responsePtr = pm_call(handle, method, requestJson)
        guard let responsePtr else { throw MobileError(message: "native call returned null") }
        defer { pm_free_string(responsePtr) }
        let responseJson = String(cString: responsePtr)
        let parsed = try JSONSerialization.jsonObject(with: Data(responseJson.utf8))
        guard let envelope = parsed as? [String: Any], let ok = envelope["ok"] as? Bool else {
            throw MobileError(message: "malformed native response")
        }
        if !ok {
            throw MobileError(message: envelope["error"] as? String ?? "unknown error")
        }
        return envelope["data"] ?? [String: Any]()
    }

    func callObject(_ method: String, _ request: [String: Any] = [:]) throws -> [String: Any] {
        try call(method, request) as? [String: Any] ?? [:]
    }

    func callArray(_ method: String, _ request: [String: Any] = [:]) throws -> [[String: Any]] {
        try call(method, request) as? [[String: Any]] ?? []
    }
}

private func decode<T: Decodable>(_ value: Any) throws -> T {
    let data = try JSONSerialization.data(withJSONObject: value)
    return try JSONDecoder().decode(T.self, from: data)
}

extension MobileCore {
    func callDecoded<T: Decodable>(_ method: String, _ request: [String: Any] = [:]) throws -> T {
        try decode(try callObject(method, request))
    }

    func callArrayDecoded<T: Decodable>(_ method: String, _ request: [String: Any] = [:]) throws -> [T] {
        try callArray(method, request).map { try decode($0) }
    }
}

struct AccountInfo: Decodable {
    let profile: String
    let server: String
    let account: String
    let masterPub: String
    let mailbox: String
    let deviceId: String
    let tier: String
    let pinRotationDue: Bool
    let recoveryKey: String
    let recoveryPublishedAt: UInt64

    enum CodingKeys: String, CodingKey {
        case profile, server, account
        case masterPub = "master_pub"
        case mailbox
        case deviceId = "device_id"
        case tier
        case pinRotationDue = "pin_rotation_due"
        case recoveryKey = "recovery_key"
        case recoveryPublishedAt = "recovery_published_at"
    }
}

struct ContactInfo: Decodable, Identifiable {
    var id: String { account }
    let account: String
    let alias: String
    let verified: Bool
    let sas: String
    let masterPub: String
    let devices: Int

    enum CodingKeys: String, CodingKey {
        case account, alias, verified, sas
        case masterPub = "master_pub"
        case devices
    }

    var label: String { alias.isEmpty ? String(account.prefix(8)) + "…" : alias }
}

struct GroupInfo: Decodable, Identifiable {
    var id: String { name }
    let groupId: String
    let name: String
    let creator: String
    let isCreator: Bool
    let members: [String]

    enum CodingKeys: String, CodingKey {
        case groupId = "id"
        case name, creator
        case isCreator = "is_creator"
        case members
    }
}

struct HistoryInfo: Decodable, Identifiable {
    var id: String { "\(sentAt)-\(from)-\(text)-\(at)" }
    let at: UInt64
    let sentAt: UInt64
    let from: String
    let to: String?
    let group: String?
    let text: String
    let outgoing: Bool
    let warning: String?
    let fileName: String?
    let fileSize: UInt64?
    let fileAttachment: String?

    enum CodingKeys: String, CodingKey {
        case at
        case sentAt = "sent_at"
        case from, to, group, text, outgoing, warning
        case fileName = "file_name"
        case fileSize = "file_size"
        case fileAttachment = "file_attachment"
    }
}

struct DeviceInfo: Decodable, Identifiable {
    var id: String { deviceId }
    let deviceId: String
    let mailbox: String
    let createdAt: UInt64
    let thisDevice: Bool

    enum CodingKeys: String, CodingKey {
        case deviceId = "device_id"
        case mailbox
        case createdAt = "created_at"
        case thisDevice = "this_device"
    }
}
