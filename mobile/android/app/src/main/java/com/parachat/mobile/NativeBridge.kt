package com.parachat.mobile

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

/**
 * JNI bridge to the Rust `parachat-mobile-ffi` core. The declaring class
 * name matters: JNI symbols are `Java_com_parachat_mobile_Native_*`.
 */
class Native {
    external fun newCore(): Long
    external fun call(core: Long, method: String, json: String): String
    external fun freeCore(core: Long)

    companion object {
        init {
            System.loadLibrary("parachat_mobile_ffi")
        }
    }
}

class MobileException(message: String) : Exception(message)

/**
 * Owns one Rust core (at most one unlocked profile). All calls are
 * synchronous JNI round-trips into Rust, which block_on its own Tokio
 * runtime — always call from a background dispatcher.
 */
class MobileCore(context: Context) {
    private val native = Native()
    private var handle: Long = native.newCore()
    private val lock = Any()

    val dataDir: String = context.filesDir.absolutePath

    fun callObject(method: String, request: JSONObject = JSONObject()): JSONObject {
        val data = call(method, request)
        return data as? JSONObject ?: JSONObject()
    }

    fun callArray(method: String, request: JSONObject = JSONObject()): JSONArray {
        val data = call(method, request)
        return data as? JSONArray ?: JSONArray()
    }

    private fun call(method: String, request: JSONObject): Any? {
        val envelope = synchronized(lock) {
            check(handle != 0L) { "core already freed" }
            val raw = native.call(handle, method, request.toString())
            JSONObject(raw)
        }
        if (!envelope.optBoolean("ok", false)) {
            throw MobileException(envelope.optString("error", "unknown error"))
        }
        return when (val data = envelope.opt("data")) {
            JSONObject.NULL, null -> JSONObject()
            else -> data
        }
    }

    fun close() {
        synchronized(lock) {
            if (handle != 0L) {
                native.freeCore(handle)
                handle = 0L
            }
        }
    }
}

data class AccountInfo(
    val profile: String,
    val server: String,
    val account: String,
    val masterPub: String,
    val mailbox: String,
    val deviceId: String,
    val tier: String,
    val pinRotationDue: Boolean,
    val recoveryKey: String,
    val recoveryPublishedAt: Long,
)

data class ContactInfo(
    val account: String,
    val alias: String,
    val verified: Boolean,
    val sas: String,
    val masterPub: String,
    val devices: Int,
) {
    val label: String get() = alias.ifEmpty { account.take(8) + "…" }
}

data class GroupInfo(
    val id: String,
    val name: String,
    val creator: String,
    val isCreator: Boolean,
    val members: List<String>,
)

data class HistoryInfo(
    val at: Long,
    val sentAt: Long,
    val from: String,
    val to: String?,
    val group: String?,
    val text: String,
    val outgoing: Boolean,
    val warning: String?,
    val fileName: String?,
    val fileSize: Long?,
    val fileAttachment: String?,
)

data class DeviceInfo(
    val deviceId: String,
    val mailbox: String,
    val createdAt: Long,
    val thisDevice: Boolean,
)

fun JSONObject.toAccountInfo() = AccountInfo(
    profile = optString("profile"),
    server = optString("server"),
    account = optString("account"),
    masterPub = optString("master_pub"),
    mailbox = optString("mailbox"),
    deviceId = optString("device_id"),
    tier = optString("tier"),
    pinRotationDue = optBoolean("pin_rotation_due", false),
    recoveryKey = optString("recovery_key"),
    recoveryPublishedAt = optLong("recovery_published_at", 0),
)

fun JSONObject.toContactInfo() = ContactInfo(
    account = optString("account"),
    alias = optString("alias"),
    verified = optBoolean("verified", false),
    sas = optString("sas"),
    masterPub = optString("master_pub"),
    devices = optInt("devices", 0),
)

fun JSONObject.toGroupInfo() = GroupInfo(
    id = optString("id"),
    name = optString("name"),
    creator = optString("creator"),
    isCreator = optBoolean("is_creator", false),
    members = optJSONArray("members")?.let { arr ->
        (0 until arr.length()).map { arr.optString(it) }
    } ?: emptyList(),
)

/**
 * org.json's optString coerces JSON null to the literal string "null", so
 * nullable fields must go through isNull() first — otherwise "null" leaks
 * through as a real value (e.g. every direct message parsed with
 * group == "null" and was filtered out of the chat view entirely).
 */
private fun JSONObject.optNullableString(name: String): String? {
    if (!has(name) || isNull(name)) return null
    return optString(name).ifEmpty { null }
}

fun JSONObject.toHistoryInfo() = HistoryInfo(
    at = optLong("at", 0),
    sentAt = optLong("sent_at", 0),
    from = optString("from"),
    to = optNullableString("to"),
    group = optNullableString("group"),
    text = optString("text"),
    outgoing = optBoolean("outgoing", false),
    warning = optNullableString("warning"),
    fileName = optNullableString("file_name"),
    fileSize = if (has("file_size") && !isNull("file_size")) optLong("file_size") else null,
    fileAttachment = optNullableString("file_attachment"),
)

fun JSONObject.toDeviceInfo() = DeviceInfo(
    deviceId = optString("device_id"),
    mailbox = optString("mailbox"),
    createdAt = optLong("created_at", 0),
    thisDevice = optBoolean("this_device", false),
)
