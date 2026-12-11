import Foundation
import CryptoKit
import Security

/// PROTOTYPE ONLY — see mobile/README.md. No real Olm/Megolm client,
/// sealed sender, or account/session handling exists in this stub; do not
/// enter real keys into builds from this code.
///
/// Mirrors the Android stub's PIN-gate semantics (minimum length, failed
/// attempt budget, 48h panic-wipe grace, distinct wrong-pin vs wiped
/// outcomes). Note the hash here is still salted SHA-256, not Argon2id —
/// a real client needs a proper KDF port.
public struct ParaChatCrypto {
    private static let pinHashKey = "com.parachat.pin_hash"
    private static let pinSaltKey = "com.parachat.pin_salt"
    private static let failedAttemptsKey = "com.parachat.failed_attempts"
    private static let lastRotationKey = "com.parachat.last_rotation"
    private static let graceWindowSeconds: TimeInterval = 48 * 60 * 60 // 48 hours
    private static let maxFailedAttempts = 10
    public static let minPinLength = 8

    public enum PinResult {
        case unlocked
        case wrongPin
        case wiped
    }

    public static func enforcePinPolicyAndGraceWindow(pin: String) -> PinResult {
        let defaults = UserDefaults.standard
        let lastRotation = defaults.double(forKey: lastRotationKey)
        let currentTime = Date().timeIntervalSince1970

        if lastRotation > 0 && (currentTime - lastRotation > graceWindowSeconds) {
            panicWipe()
            return .wiped
        }
        if pin.count < minPinLength {
            return .wrongPin
        }

        guard let storedHash = defaults.string(forKey: pinHashKey) else {
            setPin(pin)
            return .unlocked
        }

        let candidate = hashPin(pin, salt: loadSalt())
        if constantTimeEqual(candidate, storedHash) {
            defaults.set(0, forKey: failedAttemptsKey)
            return .unlocked
        }

        let attempts = defaults.integer(forKey: failedAttemptsKey) + 1
        if attempts >= maxFailedAttempts {
            panicWipe()
            return .wiped
        }
        defaults.set(attempts, forKey: failedAttemptsKey)
        return .wrongPin
    }

    public static func setPin(_ pin: String) {
        precondition(pin.count >= minPinLength, "PIN must be at least \(minPinLength) characters")
        let defaults = UserDefaults.standard
        var salt = Data(count: 16)
        salt.withUnsafeMutableBytes { buffer in
            _ = SecRandomCopyBytes(kSecRandomDefault, 16, buffer.baseAddress!)
        }
        defaults.set(hashPin(pin, salt: salt), forKey: pinHashKey)
        defaults.set(salt, forKey: pinSaltKey)
        defaults.set(0, forKey: failedAttemptsKey)
        defaults.set(Date().timeIntervalSince1970, forKey: lastRotationKey)
    }

    /// Salt for verifying an existing hash. `nil` means a legacy install
    /// whose hash was unsalted SHA-256(pin) (earliest prototype).
    private static func loadSalt() -> Data? {
        UserDefaults.standard.data(forKey: pinSaltKey)
    }

    private static func hashPin(_ pin: String, salt: Data?) -> String {
        var data = salt ?? Data()
        data.append(Data(pin.utf8))
        return SHA256.hash(data: data)
            .compactMap { String(format: "%02x", $0) }
            .joined()
    }

    private static func constantTimeEqual(_ lhs: String, _ rhs: String) -> Bool {
        let a = Array(lhs.utf8)
        let b = Array(rhs.utf8)
        var diff = a.count ^ b.count
        for i in 0..<max(a.count, b.count) {
            let x: UInt8 = i < a.count ? a[i] : 0
            let y: UInt8 = i < b.count ? b[i] : 0
            diff |= Int(x ^ y)
        }
        return diff == 0
    }

    public static func panicWipe() {
        let defaults = UserDefaults.standard
        defaults.removeObject(forKey: pinHashKey)
        defaults.removeObject(forKey: pinSaltKey)
        defaults.removeObject(forKey: failedAttemptsKey)
        defaults.removeObject(forKey: lastRotationKey)
    }
}
