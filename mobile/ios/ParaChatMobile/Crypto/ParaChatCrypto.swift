import Foundation
import CryptoKit

/// PROTOTYPE ONLY — see mobile/README.md. No real Olm/Megolm client,
/// sealed sender, or account/session handling exists in this stub; do not
/// enter real keys into builds from this code.
public struct ParaChatCrypto {
    private static let pinHashKey = "com.parachat.pin_hash"
    private static let lastRotationKey = "com.parachat.last_rotation"
    private static let graceWindowSeconds: TimeInterval = 48 * 60 * 60 // 48 hours

    public static func enforcePinPolicyAndGraceWindow(pin: String) -> Bool {
        let defaults = UserDefaults.standard
        let lastRotation = defaults.double(forKey: lastRotationKey)
        let currentTime = Date().timeIntervalSince1970

        if lastRotation > 0 && (currentTime - lastRotation > graceWindowSeconds) {
            panicWipe()
            return false
        }

        let hashedPin = hashPin(pin)
        guard let storedHash = defaults.string(forKey: pinHashKey) else {
            setPin(pin)
            return true
        }

        return storedHash == hashedPin
    }

    public static func setPin(_ pin: String) {
        let defaults = UserDefaults.standard
        let hashed = hashPin(pin)
        defaults.set(hashed, forKey: pinHashKey)
        defaults.set(Date().timeIntervalSince1970, forKey: lastRotationKey)
    }

    private static func hashPin(_ pin: String) -> String {
        let inputData = Data(pin.utf8)
        let hashed = SHA256.hash(data: inputData)
        return hashed.compactMap { String(format: "%02x", $0) }.joined()
    }

    public static func panicWipe() {
        let defaults = UserDefaults.standard
        defaults.removeObject(forKey: pinHashKey)
        defaults.removeObject(forKey: lastRotationKey)

        if let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first {
            try? FileManager.default.removeItem(at: docs)
        }
    }
}
