package com.parachat.mobile.crypto

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import org.bouncycastle.crypto.digests.Blake3Digest
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import java.io.File
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * PROTOTYPE ONLY — see mobile/README.md. This stub has no real Olm/Megolm
 * client, no sealed sender, and no relay account/session handling. Do not
 * enter real keys into builds from this code.
 *
 * What *is* implemented correctly here: the local PIN gate semantics
 * (minimum length, Argon2id with a per-install random salt, failed-attempt
 * limit, 48h panic-wipe grace) and the BLAKE3 account fingerprint.
 */
object ParaChatCrypto {

    private const val PREF_FILE = "parachat_secure_prefs"
    private const val KEY_PIN_HASH = "pin_hash"
    private const val KEY_PIN_SALT = "pin_salt"
    private const val KEY_FAILED_ATTEMPTS = "failed_attempts"
    private const val KEY_LAST_ROTATION = "last_rotation_timestamp"
    private const val GRACE_WINDOW_MS = 24 * 60 * 60 * 1000L * 2 // 48 hours total (24h required + 24h grace)
    private const val MAX_FAILED_ATTEMPTS = 10
    const val MIN_PIN_LENGTH = 8

    // Installs of the earliest prototype hashed with this fixed salt and
    // have no stored salt; keep accepting their hash until the PIN rotates.
    private val LEGACY_SALT = "ParaChatAndroidSalt".toByteArray(Charsets.UTF_8)

    enum class PinResult { Unlocked, WrongPin, Wiped }

    fun getSecurePrefs(context: Context): SharedPreferences {
        val masterKey = MasterKey.Builder(context)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()

        return EncryptedSharedPreferences.create(
            context,
            PREF_FILE,
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        )
    }

    /**
     * Check [pin] against the stored one. First use sets the PIN (subject
     * to [MIN_PIN_LENGTH]). The three outcomes are kept distinct: a wrong
     * PIN is *not* a wipe, only grace expiry or exhausting the failed
     * attempt budget wipes local data.
     */
    fun enforcePinPolicyAndGraceWindow(context: Context, pin: String): PinResult {
        val prefs = getSecurePrefs(context)
        val lastRotation = prefs.getLong(KEY_LAST_ROTATION, System.currentTimeMillis())

        if (System.currentTimeMillis() - lastRotation > GRACE_WINDOW_MS) {
            wipeLocalData(context)
            return PinResult.Wiped
        }
        if (pin.length < MIN_PIN_LENGTH) {
            return PinResult.WrongPin
        }

        val storedHash = prefs.getString(KEY_PIN_HASH, null)
        if (storedHash == null) {
            setPin(context, pin)
            return PinResult.Unlocked
        }

        val candidate = hashPin(pin, loadSalt(prefs))
        val unlocked = MessageDigest.isEqual(
            decodeHex(storedHash),
            decodeHex(candidate)
        )
        return if (unlocked) {
            prefs.edit().putInt(KEY_FAILED_ATTEMPTS, 0).apply()
            PinResult.Unlocked
        } else {
            val attempts = prefs.getInt(KEY_FAILED_ATTEMPTS, 0) + 1
            if (attempts >= MAX_FAILED_ATTEMPTS) {
                wipeLocalData(context)
                PinResult.Wiped
            } else {
                prefs.edit().putInt(KEY_FAILED_ATTEMPTS, attempts).apply()
                PinResult.WrongPin
            }
        }
    }

    fun setPin(context: Context, pin: String) {
        require(pin.length >= MIN_PIN_LENGTH) { "PIN must be at least $MIN_PIN_LENGTH characters" }
        val prefs = getSecurePrefs(context)
        val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
        prefs.edit()
            .putString(KEY_PIN_HASH, hashPin(pin, salt))
            .putString(KEY_PIN_SALT, encodeHex(salt))
            .putInt(KEY_FAILED_ATTEMPTS, 0)
            .putLong(KEY_LAST_ROTATION, System.currentTimeMillis())
            .apply()
    }

    private fun loadSalt(prefs: SharedPreferences): ByteArray {
        val stored = prefs.getString(KEY_PIN_SALT, null)
        return if (stored == null) LEGACY_SALT else decodeHex(stored)
    }

    private fun hashPin(pin: String, salt: ByteArray): String {
        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withIterations(2)
            .withMemoryAsKB(65536)
            .withParallelism(1)
            .withSalt(salt)
            .build()
        val generator = Argon2BytesGenerator()
        generator.init(params)
        val result = ByteArray(32)
        generator.generateBytes(pin.toByteArray(Charsets.UTF_8), result, 0, result.size)
        return encodeHex(result)
    }

    private fun encodeHex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it) }

    private fun decodeHex(hex: String): ByteArray {
        if (hex.length % 2 != 0) return ByteArray(0)
        return ByteArray(hex.length / 2) { i ->
            val hi = Character.digit(hex[2 * i], 16)
            val lo = Character.digit(hex[2 * i + 1], 16)
            if (hi < 0 || lo < 0) 0 else ((hi shl 4) + lo).toByte()
        }
    }

    fun wipeLocalData(context: Context) {
        val prefs = getSecurePrefs(context)
        prefs.edit().clear().apply()
        val profilesDir = File(context.filesDir, "profiles")
        if (profilesDir.exists()) {
            profilesDir.deleteRecursively()
        }
    }

    /** BLAKE3("ParaChat-account-v1" || masterPub)[..16], as in the protocol. */
    fun deriveAccountId(masterPub: ByteArray): String {
        val digest = Blake3Digest()
        val prefix = "ParaChat-account-v1".toByteArray(Charsets.UTF_8)
        digest.update(prefix, 0, prefix.size)
        digest.update(masterPub, 0, masterPub.size)
        val hash = ByteArray(32)
        digest.doFinal(hash, 0)
        return encodeHex(hash.copyOfRange(0, 16))
    }

    fun validateEpoch(receivedEpoch: Long, localEpoch: Long): Boolean {
        val diff = receivedEpoch - localEpoch
        return diff in -1..1
    }

    fun generateFileAttachmentKey(): Pair<ByteArray, ByteArray> {
        val key = ByteArray(32)
        val nonce = ByteArray(24)
        SecureRandom().nextBytes(key)
        SecureRandom().nextBytes(nonce)
        return Pair(key, nonce)
    }

    fun generateRandomBytes(size: Int): ByteArray {
        val bytes = ByteArray(size)
        SecureRandom().nextBytes(bytes)
        return bytes
    }
}
