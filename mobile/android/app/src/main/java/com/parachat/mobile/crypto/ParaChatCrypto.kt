package com.parachat.mobile.crypto

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import java.io.File
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * PROTOTYPE ONLY — see mobile/README.md. This stub has no real Olm/Megolm
 * client, no sealed sender, and no relay account/session handling; the
 * derivations below do not all match the production protocol. Do not enter
 * real keys into builds from this code.
 */
object ParaChatCrypto {

    private const val PREF_FILE = "parachat_secure_prefs"
    private const val KEY_PIN_HASH = "pin_hash"
    private const val KEY_LAST_ROTATION = "last_rotation_timestamp"
    private const val GRACE_WINDOW_MS = 24 * 60 * 60 * 1000L * 2 // 48 hours total (24h required + 24h grace)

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

    fun enforcePinPolicyAndGraceWindow(context: Context, pin: String): Boolean {
        val prefs = getSecurePrefs(context)
        val storedHash = prefs.getString(KEY_PIN_HASH, null)
        val lastRotation = prefs.getLong(KEY_LAST_ROTATION, System.currentTimeMillis())

        val currentTime = System.currentTimeMillis()
        if (currentTime - lastRotation > GRACE_WINDOW_MS) {
            wipeLocalData(context)
            return false
        }

        val hashedPin = hashPin(pin)
        if (storedHash == null) {
            setPin(context, pin)
            return true
        }

        return storedHash == hashedPin
    }

    fun setPin(context: Context, pin: String) {
        val prefs = getSecurePrefs(context)
        val hash = hashPin(pin)
        prefs.edit()
            .putString(KEY_PIN_HASH, hash)
            .putLong(KEY_LAST_ROTATION, System.currentTimeMillis())
            .apply()
    }

    private fun hashPin(pin: String): String {
        val salt = "ParaChatAndroidSalt".toByteArray()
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
        generator.generateBytes(pin.toByteArray(), result, 0, result.size)
        return result.joinToString("") { "%02x".format(it) }
    }

    fun wipeLocalData(context: Context) {
        val prefs = getSecurePrefs(context)
        prefs.edit().clear().apply()
        val profilesDir = File(context.filesDir, "profiles")
        if (profilesDir.exists()) {
            profilesDir.deleteRecursively()
        }
    }

    fun deriveAccountId(masterPub: ByteArray): String {
        val prefix = "ParaChat-account-v1".toByteArray()
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update(prefix)
        digest.update(masterPub)
        val hash = digest.digest()
        return hash.copyOfRange(0, 16).joinToString("") { "%02x".format(it) }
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
