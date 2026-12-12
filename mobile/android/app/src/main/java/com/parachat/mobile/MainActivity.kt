package com.parachat.mobile

import android.content.Context
import android.Manifest
import android.annotation.SuppressLint
import android.content.Intent
import android.graphics.Bitmap
import android.provider.OpenableColumns
import android.webkit.MimeTypeMap
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ExperimentalGetImage
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.core.content.ContextCompat
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.FileProvider
import com.google.mlkit.vision.barcode.BarcodeScannerOptions
import com.google.mlkit.vision.barcode.BarcodeScanning
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.common.InputImage
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.MultiFormatWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import kotlinx.coroutines.suspendCancellableCoroutine
import java.util.concurrent.Executors
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private const val DEFAULT_SERVER = "https://parachatrelay.tail1982df.ts.net"
private const val MIN_PIN = 8

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme {
                Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                    ParaChatAppRoot()
                }
            }
        }
    }
}

private enum class Phase { Gate, Create, Link, CreatedInfo, Rotate, Main }
private enum class MainTab { Chats, Contacts, Groups, Identity, Admin }

private sealed interface ChatTarget {
    data class Direct(val account: String) : ChatTarget
    data class GroupChat(val id: String, val name: String) : ChatTarget
}

@Composable
fun ParaChatAppRoot() {
    val context = LocalContext.current
    val coreResult = remember { runCatching { MobileCore(context.applicationContext) } }
    val core = coreResult.getOrNull()
    if (core == null) {
        Box(modifier = Modifier.fillMaxSize().padding(24.dp), contentAlignment = Alignment.Center) {
            Text(
                "ParaChat failed to load its encrypted native core.\n\n${coreResult.exceptionOrNull()?.message}\n\n" +
                    "This build may lack the native library for this device architecture.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.error
            )
        }
        return
    }

    val scope = rememberCoroutineScope()
    val clipboard = LocalClipboardManager.current
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var account by remember { mutableStateOf<AccountInfo?>(null) }
    var contacts by remember { mutableStateOf<List<ContactInfo>>(emptyList()) }
    var groups by remember { mutableStateOf<List<GroupInfo>>(emptyList()) }
    var history by remember { mutableStateOf<List<HistoryInfo>>(emptyList()) }
    var tab by remember { mutableStateOf(MainTab.Chats) }
    var chatTarget by remember { mutableStateOf<ChatTarget?>(null) }
    // Profile + relay selection, like the desktop login screen: several
    // profiles can live in the app directory; the last-used pair is kept.
    val prefs = remember { context.getSharedPreferences("parachat_mobile", Context.MODE_PRIVATE) }
    fun knownProfiles(): List<String> =
        File(context.filesDir, "profiles").listFiles()
            ?.filter { it.name.endsWith(".pc") }
            ?.map { it.name.removeSuffix(".pc") }
            ?.sorted()
            ?: emptyList()
    var profileName by remember {
        mutableStateOf(prefs.getString("last_profile", null) ?: "main")
    }
    var serverUrl by remember {
        mutableStateOf(prefs.getString("last_server", null) ?: DEFAULT_SERVER)
    }
    fun rememberProfileSelection() {
        prefs.edit()
            .putString("last_profile", profileName)
            .putString("last_server", serverUrl)
            .apply()
    }
    var phase by remember {
        mutableStateOf(if (knownProfiles().isEmpty()) Phase.Create else Phase.Gate)
    }

    suspend fun <T> runBusy(block: suspend () -> T): T? {
        busy = true
        error = null
        return try {
            withContext(Dispatchers.IO) { block() }
        } catch (e: MobileException) {
            error = e.message
            null
        } catch (e: Exception) {
            error = e.message ?: e.javaClass.simpleName
            null
        } finally {
            busy = false
        }
    }

    fun launchBusy(block: suspend () -> Unit) {
        scope.launch { runBusy(block) }
    }

    fun loadLists() {
        contacts = core.callArray("list_contacts").mapObjects { it.toContactInfo() }
        groups = core.callArray("list_groups").mapObjects { it.toGroupInfo() }
        history = core.callArray("history").mapObjects { it.toHistoryInfo() }
    }

    suspend fun refreshLists() {
        runBusy { loadLists() }
    }

    fun enterMain(info: AccountInfo) {
        account = info
        profileName = info.profile
        serverUrl = info.server
        rememberProfileSelection()
        phase = if (info.pinRotationDue) Phase.Rotate else Phase.Main
        scope.launch { refreshLists() }
    }

    fun copy(text: String) = clipboard.setText(AnnotatedString(text))

    when (phase) {
        Phase.Gate -> PinGateScreen(
            title = "Unlock ParaChat",
            busy = busy,
            error = error,
            profileName = profileName,
            onProfileName = { profileName = it },
            serverUrl = serverUrl,
            onServerUrl = { serverUrl = it },
            knownProfiles = knownProfiles(),
            onCreateMode = { phase = Phase.Create },
            onLinkMode = { phase = Phase.Link },
            onUnlock = { pin ->
                scope.launch {
                    val info = runBusy {
                        core.callObject(
                            "open",
                            JSONObject()
                                .put("profile", profileName.trim())
                                .put("data_dir", core.dataDir)
                                .put("server", serverUrl.trim())
                                .put("pin", pin)
                        ).toAccountInfo()
                    }
                    if (info != null) enterMain(info)
                }
            }
        )

        Phase.Create, Phase.Link -> CreateOrLinkScreen(
            linking = phase == Phase.Link,
            busy = busy,
            error = error,
            profileName = profileName,
            onProfileName = { profileName = it },
            initialServer = serverUrl,
            onSwitchMode = { linking -> phase = if (linking) Phase.Link else Phase.Create },
            onSubmit = { profile, server, code, key, pin ->
                scope.launch {
                    profileName = profile
                    serverUrl = server
                    val info = runBusy {
                        if (phase == Phase.Link) {
                            core.callObject(
                                "import_link",
                                JSONObject()
                                    .put("profile", profile)
                                    .put("data_dir", core.dataDir)
                                    .put("server", server)
                                    .put("code", code)
                                    .put("key", key)
                                    .put("pin", pin)
                            ).toAccountInfo()
                        } else {
                            core.callObject(
                                "init",
                                JSONObject()
                                    .put("profile", profile)
                                    .put("data_dir", core.dataDir)
                                    .put("server", server)
                                    .put("pin", pin)
                            ).toAccountInfo()
                        }
                    }
                    if (info != null) {
                        account = info
                        rememberProfileSelection()
                        phase = Phase.CreatedInfo
                    }
                }
            }
        )

        Phase.CreatedInfo -> {
            val info = account
            Column(
                modifier = Modifier.fillMaxSize().padding(24.dp).verticalScroll(rememberScrollState()),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                AppIcon(72)
                Spacer(Modifier.height(16.dp))
                Text("Save your identity offline", style = MaterialTheme.typography.headlineSmall)
                Spacer(Modifier.height(8.dp))
                Text(
                    "These two values are the only way back into this account if the local " +
                        "profile is wiped. Without both, a wiped profile cannot be restored.",
                    style = MaterialTheme.typography.bodyMedium
                )
                Spacer(Modifier.height(16.dp))
                SecretBox("UID", info?.account ?: "", onCopy = { copy(info?.account ?: "") })
                Spacer(Modifier.height(8.dp))
                SecretBox("Recovery key", info?.recoveryKey ?: "", onCopy = { copy(info?.recoveryKey ?: "") })
                Spacer(Modifier.height(16.dp))
                Text("The recovery key is also shown later under Identity.", style = MaterialTheme.typography.bodySmall)
                Spacer(Modifier.height(16.dp))
                Button(enabled = !busy, onClick = { phase = Phase.Main; scope.launch { refreshLists() } }) {
                    Text("I've saved them — enter ParaChat")
                }
            }
        }

        Phase.Rotate -> PinGateScreen(
            title = "PIN rotation required",
            subtitle = "Your daily PIN rotation is due. Choose a new PIN to continue.",
            busy = busy,
            error = error,
            onUnlock = { newPin ->
                scope.launch {
                    val info = runBusy {
                        core.callObject("rotate_pin", JSONObject().put("new_pin", newPin)).toAccountInfo()
                    }
                    if (info != null) enterMain(info)
                }
            }
        )

        Phase.Main -> {
            val me = account
            Column(modifier = Modifier.fillMaxSize()) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(8.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        AppIcon(28)
                        Spacer(Modifier.width(8.dp))
                        Text("ParaChat", style = MaterialTheme.typography.titleLarge)
                    }
                    TextButton(enabled = !busy, onClick = {
                        scope.launch {
                            runBusy { core.callObject("recv") }
                            refreshLists()
                        }
                    }) { Text("Check messages") }
                }
                if (error != null) {
                    Text(
                        "Error: $error",
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(horizontal = 16.dp)
                    )
                }
                val target = chatTarget
                if (target != null && me != null) {
                    ChatScreen(
                        core = core,
                        target = target,
                        me = me.account,
                        history = history,
                        busy = busy,
                        onBack = { chatTarget = null },
                        onChanged = { scope.launch { refreshLists() } },
                        onError = { error = it }
                    )
                } else {
                    Row(modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp)) {
                        val isAdminProfile = me?.profile?.equals("admin", ignoreCase = true) == true
                        val visibleTabs = if (isAdminProfile) {
                            MainTab.values().toList()
                        } else {
                            MainTab.values().filter { it != MainTab.Admin }
                        }
                        visibleTabs.forEach { t ->
                            TextButton(
                                onClick = { tab = t },
                                colors = if (tab == t) ButtonDefaults.textButtonColors(
                                    contentColor = MaterialTheme.colorScheme.primary
                                ) else ButtonDefaults.textButtonColors()
                            ) { Text(t.name) }
                        }
                    }
                    when (tab) {
                        MainTab.Chats -> ChatsScreen(
                            contacts = contacts,
                            groups = groups,
                            onOpenContact = { chatTarget = ChatTarget.Direct(it) },
                            onOpenGroup = { chatTarget = ChatTarget.GroupChat(it.id, it.name) }
                        )
                        MainTab.Contacts -> ContactsScreen(
                            core = core,
                            contacts = contacts,
                            busy = busy,
                            onChanged = { scope.launch { refreshLists() } },
                            run = { block -> launchBusy(block) }
                        )
                        MainTab.Groups -> GroupsScreen(
                            core = core,
                            groups = groups,
                            busy = busy,
                            onOpenGroup = { chatTarget = ChatTarget.GroupChat(it.id, it.name) },
                            onChanged = { scope.launch { refreshLists() } },
                            run = { block -> launchBusy(block) }
                        )
                        MainTab.Identity -> IdentityScreen(
                            core = core,
                            account = me,
                            busy = busy,
                            onCopy = { copy(it) },
                            onLock = {
                                scope.launch {
                                    runBusy { core.callObject("lock") }
                                    account = null
                                    contacts = emptyList()
                                    groups = emptyList()
                                    history = emptyList()
                                    chatTarget = null
                                    phase = Phase.Gate
                                }
                            },
                            run = { block -> launchBusy(block) }
                        )
                        MainTab.Admin -> AdminScreen(
                            core = core,
                            account = me,
                            busy = busy,
                            onChanged = { scope.launch { refreshLists() } },
                            run = { block -> launchBusy(block) }
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun AppIcon(sizeDp: Int) {
    Image(
        painter = painterResource(R.drawable.ic_parachat_logo),
        contentDescription = "ParaChat",
        modifier = Modifier.size(sizeDp.dp)
    )
}

/** Bounded, selectable secret display (never expands to fill the screen). */
@Composable
private fun SecretBox(label: String, value: String, onCopy: () -> Unit) {
    Column(modifier = Modifier.fillMaxWidth()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(label, style = MaterialTheme.typography.labelLarge)
            Spacer(Modifier.width(8.dp))
            TextButton(onClick = onCopy) { Text("copy") }
        }
        Card(modifier = Modifier.fillMaxWidth()) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 96.dp)
                    .verticalScroll(rememberScrollState())
                    .padding(12.dp)
            ) {
                SelectionContainer {
                    Text(chunkText(value, 48), style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
}

private fun chunkText(text: String, width: Int): String =
    text.chunked(width.coerceAtLeast(1)).joinToString("\n")

@Composable
private fun PinGateScreen(
    title: String,
    subtitle: String? = null,
    busy: Boolean,
    error: String?,
    profileName: String? = null,
    onProfileName: ((String) -> Unit)? = null,
    serverUrl: String? = null,
    onServerUrl: ((String) -> Unit)? = null,
    knownProfiles: List<String> = emptyList(),
    onCreateMode: (() -> Unit)? = null,
    onLinkMode: (() -> Unit)? = null,
    onUnlock: (String) -> Unit,
) {
    var pin by remember { mutableStateOf("") }
    Column(
        modifier = Modifier.fillMaxSize().padding(24.dp).verticalScroll(rememberScrollState()),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        AppIcon(72)
        Spacer(Modifier.height(16.dp))
        Text(title, style = MaterialTheme.typography.headlineSmall)
        if (subtitle != null) {
            Spacer(Modifier.height(8.dp))
            Text(subtitle, style = MaterialTheme.typography.bodyMedium)
        }
        Spacer(Modifier.height(16.dp))
        if (profileName != null && onProfileName != null) {
            OutlinedTextField(
                value = profileName,
                onValueChange = onProfileName,
                label = { Text("Profile") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            if (knownProfiles.isNotEmpty()) {
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    knownProfiles.forEach { known ->
                        TextButton(onClick = { onProfileName(known) }) {
                            Text(if (known == profileName) "● $known" else known)
                        }
                    }
                }
            }
            Spacer(Modifier.height(8.dp))
        }
        if (serverUrl != null && onServerUrl != null) {
            OutlinedTextField(
                value = serverUrl,
                onValueChange = onServerUrl,
                label = { Text("Relay URL") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Row {
                TextButton(onClick = { onServerUrl(DEFAULT_SERVER) }) { Text("Public relay") }
                TextButton(onClick = { onServerUrl("http://127.0.0.1:8080") }) { Text("Local relay") }
            }
            Spacer(Modifier.height(8.dp))
        }
        OutlinedTextField(
            value = pin,
            onValueChange = { pin = it },
            label = { Text("PIN") },
            singleLine = true,
            visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            modifier = Modifier.fillMaxWidth()
        )
        if (error != null) {
            Spacer(Modifier.height(8.dp))
            Text(error, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
        }
        Spacer(Modifier.height(16.dp))
        Button(
            enabled = !busy && pin.length >= MIN_PIN &&
                (profileName == null || profileName.isNotBlank()) &&
                (serverUrl == null || serverUrl.isNotBlank()),
            onClick = { onUnlock(pin) }
        ) { Text(if (busy) "Working…" else "Unlock") }
        if (pin.isNotEmpty() && pin.length < MIN_PIN) {
            Spacer(Modifier.height(8.dp))
            Text("PIN must be at least $MIN_PIN characters.", style = MaterialTheme.typography.bodySmall)
        }
        if (onCreateMode != null || onLinkMode != null) {
            Spacer(Modifier.height(12.dp))
            Row {
                if (onCreateMode != null) {
                    TextButton(onClick = onCreateMode) { Text("Create new identity") }
                }
                if (onLinkMode != null) {
                    TextButton(onClick = onLinkMode) { Text("Link a device") }
                }
            }
        }
    }
}

/**
 * Text field for potentially huge pasted/scanned secrets (link codes).
 * Compose crashes ("Can't represent a size of N in Constraints") when a
 * single-line field lays out a tens-of-thousands-of-characters string, so
 * beyond a sane length the value is shown as a bounded summary instead —
 * the full string stays in state and is submitted unchanged.
 */
@Composable
private fun CodeInputField(label: String, value: String, onValueChange: (String) -> Unit) {
    val clipboard = LocalClipboardManager.current
    var manual by remember { mutableStateOf(false) }
    fun pasteFromClipboard() {
        clipboard.getText()?.text?.let(onValueChange)
    }
    Column(modifier = Modifier.fillMaxWidth()) {
        if (value.isNotEmpty() && value.length > 2000) {
            // Huge pasted/scanned value: chunked scrollable preview only.
            // It never goes through a text field, so neither the Compose
            // Constraints crash on giant lines nor mid-paste truncation
            // when the field unmounts can happen.
            SecretBox(
                label = "$label pasted (${value.length} characters)",
                value = value,
                onCopy = { clipboard.setText(AnnotatedString(value)) }
            )
            Row {
                TextButton(onClick = { pasteFromClipboard() }) { Text("Paste again") }
                TextButton(onClick = { onValueChange("") }) { Text("Clear") }
            }
        } else if (value.isEmpty() && !manual) {
            OutlinedButton(onClick = { pasteFromClipboard() }) {
                Text("Paste $label from clipboard")
            }
            TextButton(onClick = { manual = true }) { Text("Type manually") }
        } else {
            OutlinedTextField(
                value = value,
                onValueChange = onValueChange,
                label = { Text(label) },
                singleLine = true,
                modifier = Modifier
                    .fillMaxWidth()
                    // Hardware-keyboard paste (emulator/host Ctrl+V) is
                    // intercepted and routed through the clipboard read, so
                    // a huge commit never enters the text field's layout.
                    .onPreviewKeyEvent { event ->
                        val native = event.nativeKeyEvent
                        if (event.type == KeyEventType.KeyDown &&
                            (native.keyCode == android.view.KeyEvent.KEYCODE_PASTE ||
                                (native.isCtrlPressed && native.keyCode == android.view.KeyEvent.KEYCODE_V))
                        ) {
                            pasteFromClipboard()
                            true
                        } else {
                            false
                        }
                    }
            )
            Row {
                TextButton(onClick = { pasteFromClipboard() }) { Text("Paste") }
                if (value.isNotEmpty()) {
                    TextButton(onClick = { onValueChange("") }) { Text("Clear") }
                }
            }
        }
    }
}

@Composable
private fun CreateOrLinkScreen(
    linking: Boolean,
    busy: Boolean,
    error: String?,
    profileName: String,
    onProfileName: (String) -> Unit,
    initialServer: String,
    onSwitchMode: (Boolean) -> Unit,
    onSubmit: (profile: String, server: String, code: String, key: String, pin: String) -> Unit,
) {
    var server by remember { mutableStateOf(initialServer) }
    var code by remember { mutableStateOf("") }
    var key by remember { mutableStateOf("") }
    var pin by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var scanning by remember { mutableStateOf(false) }
    var scanError by remember { mutableStateOf<String?>(null) }
    var scanSid by remember { mutableStateOf<String?>(null) }
    var scanTotal by remember { mutableIntStateOf(0) }
    var scanParts by remember { mutableStateOf<Map<Int, String>>(emptyMap()) }
    val cameraPermission = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        if (granted) {
            scanning = true
        } else {
            scanError = "Camera permission denied. Paste the link code instead."
        }
    }
    if (scanning) {
        QrScannerScreen(
            onResult = { raw ->
                val part = parseLinkQrPart(raw)
                if (part != null) {
                    if (scanSid != part.sid) {
                        scanSid = part.sid
                        scanTotal = part.total
                        scanParts = emptyMap()
                    }
                    val updated = scanParts + (part.index to part.data)
                    scanParts = updated
                    val assembled = assembleLinkQr(updated, part.total)
                    val parsed = assembled?.let { parseLinkQr(it) }
                    if (parsed != null) {
                        code = parsed.first
                        if (parsed.second.isNotEmpty()) key = parsed.second
                        scanError = null
                        scanSid = null
                        scanParts = emptyMap()
                        scanTotal = 0
                        scanning = false
                    }
                } else {
                    scanning = false
                    val parsed = parseLinkQr(raw)
                    if (parsed != null) {
                        code = parsed.first
                        if (parsed.second.isNotEmpty()) key = parsed.second
                        scanError = null
                    } else {
                        scanError = "That QR code is not a ParaChat device-link code."
                    }
                }
            },
            onCancel = {
                scanning = false
                scanSid = null
                scanParts = emptyMap()
                scanTotal = 0
            },
            onError = { message ->
                scanning = false
                scanError = message
            },
            progressText = if (scanSid != null) {
                val missing = (1..(scanTotal + 1)).filter { scanParts[it - 1] == null }
                "Captured ${scanParts.size} of $scanTotal - missing part(s) " +
                    missing.take(3).joinToString(", ") +
                    if (missing.size > 3) "…" else ""
            } else {
                null
            }
        )
        return
    }
    Column(
        modifier = Modifier.fillMaxSize().padding(24.dp).verticalScroll(rememberScrollState()),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        AppIcon(72)
        Spacer(Modifier.height(16.dp))
        Text("ParaChat", style = MaterialTheme.typography.headlineMedium)
        Spacer(Modifier.height(8.dp))
        Row {
            TextButton(onClick = { onSwitchMode(false) }) {
                Text(if (!linking) "● Create identity" else "Create identity")
            }
            TextButton(onClick = { onSwitchMode(true) }) {
                Text(if (linking) "● Link a device" else "Link a device")
            }
        }
        Spacer(Modifier.height(8.dp))
        OutlinedTextField(
            value = profileName, onValueChange = onProfileName,
            label = { Text("Profile name") },
            singleLine = true, modifier = Modifier.fillMaxWidth()
        )
        Spacer(Modifier.height(8.dp))
        if (linking) {
            Text(
                "Join an existing account with a one-time PCL1 link code + key " +
                    "generated on another device (desktop GUI Identity → Device link, " +
                    "or `parachat device export`).",
                style = MaterialTheme.typography.bodyMedium
            )
            Spacer(Modifier.height(12.dp))
            CodeInputField(label = "Link code (PCL1-…)", value = code, onValueChange = { code = it })
            Spacer(Modifier.height(8.dp))
            CodeInputField(label = "Link key (64 hex)", value = key, onValueChange = { key = it })
            Spacer(Modifier.height(8.dp))
            Button(onClick = { cameraPermission.launch(Manifest.permission.CAMERA) }) {
                Text("Scan QR code")
            }
            if (scanError != null) {
                Spacer(Modifier.height(8.dp))
                Text(scanError ?: "", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
            }
            Spacer(Modifier.height(8.dp))
        }
        OutlinedTextField(
            value = server, onValueChange = { server = it },
            label = { Text("Relay URL") },
            singleLine = true, modifier = Modifier.fillMaxWidth()
        )
        Row {
            TextButton(onClick = { server = DEFAULT_SERVER }) { Text("Public relay") }
            TextButton(onClick = { server = "http://127.0.0.1:8080" }) { Text("Local relay") }
        }
        Spacer(Modifier.height(8.dp))
        OutlinedTextField(
            value = pin, onValueChange = { pin = it },
            label = { Text(if (linking) "New PIN for this device" else "Passphrase / PIN") },
            singleLine = true,
            visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            modifier = Modifier.fillMaxWidth()
        )
        Spacer(Modifier.height(8.dp))
        OutlinedTextField(
            value = confirm, onValueChange = { confirm = it },
            label = { Text("Repeat PIN") },
            singleLine = true,
            visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            modifier = Modifier.fillMaxWidth()
        )
        if (error != null) {
            Spacer(Modifier.height(8.dp))
            Text(error, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
        }
        Spacer(Modifier.height(16.dp))
        val ready = !busy && pin.length >= MIN_PIN && pin == confirm && server.isNotBlank() &&
            profileName.isNotBlank() &&
            (!linking || (code.isNotBlank() && (key.isNotBlank() || code.contains("key="))))
        Button(enabled = ready, onClick = {
            onSubmit(profileName.trim(), server.trim(), code.trim(), key.trim(), pin)
        }) {
            Text(if (busy) "Working…" else if (linking) "Link this device" else "Create identity")
        }
        if (pin != confirm && confirm.isNotEmpty()) {
            Spacer(Modifier.height(8.dp))
            Text("PINs do not match.", style = MaterialTheme.typography.bodySmall)
        }
    }
}

/** Parse a scanned/pasted link QR payload: full URI or a bare PCL1- code. */
private fun parseLinkQr(text: String): Pair<String, String>? {
    val trimmed = text.trim()
    if (trimmed.startsWith("PCL1-")) return trimmed to ""
    val query = trimmed.removePrefix("parachat://link/v1?")
    if (query == trimmed) return null
    var code: String? = null
    var key = ""
    for (pair in query.split('&')) {
        val parts = pair.split('=', limit = 2)
        if (parts.size == 2) {
            when (parts[0]) {
                "code" -> code = parts[1]
                "key" -> key = parts[1]
            }
        }
    }
    val resolvedCode = code ?: return null
    return resolvedCode to key
}

private data class LinkQrPart(val sid: String, val index: Int, val total: Int, val data: String)

private fun parseLinkQrPart(text: String): LinkQrPart? {
    val query = text.trim().removePrefix("parachat://linkqr/v1?")
    if (query == text.trim()) return null
    var sid: String? = null
    var part: String? = null
    var data: String? = null
    for (pair in query.split('&')) {
        val parts = pair.split('=', limit = 2)
        if (parts.size == 2) {
            when (parts[0]) {
                "sid" -> sid = parts[1]
                "part" -> part = parts[1]
                "data" -> data = parts[1]
            }
        }
    }
    val indexTotal = part?.split('/') ?: return null
    if (indexTotal.size != 2) return null
    val index = indexTotal[0].toIntOrNull() ?: return null
    val total = indexTotal[1].toIntOrNull() ?: return null
    if (index < 1 || total < 1 || index > total) return null
    return LinkQrPart(sid ?: return null, index - 1, total, data ?: return null)
}

private fun assembleLinkQr(parts: Map<Int, String>, total: Int): String? {
    if (parts.size < total || (0 until total).any { it !in parts }) return null
    val bytes = mutableListOf<Byte>()
    for (index in 0 until total) {
        val hexChunk = parts[index] ?: return null
        if (hexChunk.length % 2 != 0) return null
        for (i in hexChunk.indices step 2) {
            val hi = Character.digit(hexChunk[i], 16)
            val lo = Character.digit(hexChunk[i + 1], 16)
            if (hi < 0 || lo < 0) return null
            bytes.add(((hi shl 4) + lo).toByte())
        }
    }
    return bytes.toByteArray().toString(Charsets.UTF_8)
}

private fun qrBitmap(text: String, size: Int = 640): Bitmap? = try {
    val hints = mapOf(
        EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M,
        EncodeHintType.MARGIN to 1
    )
    val matrix = MultiFormatWriter().encode(text, BarcodeFormat.QR_CODE, size, size, hints)
    val bitmap = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888)
    for (y in 0 until size) {
        for (x in 0 until size) {
            bitmap.setPixel(x, y, if (matrix.get(x, y)) android.graphics.Color.BLACK else android.graphics.Color.WHITE)
        }
    }
    bitmap
} catch (e: Exception) {
    null
}

// getImage() is deliberate here: ML Kit needs the MediaImage, and the
// @OptIn alone does not reach into the analyzer lambda for lint.
@SuppressLint("UnsafeOptInUsageError")
@OptIn(ExperimentalGetImage::class)
@Composable
private fun QrScannerScreen(
    onResult: (String) -> Unit,
    onCancel: () -> Unit,
    onError: (String) -> Unit,
    progressText: String? = null,
) {
    val context = LocalContext.current
    val lifecycleOwner = context as ComponentActivity
    val previewView = remember {
        PreviewView(context).apply { scaleType = PreviewView.ScaleType.FILL_CENTER }
    }
    val executor = remember { Executors.newSingleThreadExecutor() }
    val scanner = remember {
        BarcodeScanning.getClient(
            BarcodeScannerOptions.Builder().setBarcodeFormats(Barcode.FORMAT_QR_CODE).build()
        )
    }
    // Multi-part links keep the scanner open across QRs: suppress repeats
    // of the same code within a short window instead of stopping outright.
    var lastRaw by remember { mutableStateOf<String?>(null) }
    var lastAt by remember { mutableLongStateOf(0L) }
    val providerHolder = remember { mutableStateOf<ProcessCameraProvider?>(null) }
    DisposableEffect(Unit) {
        onDispose {
            providerHolder.value?.unbindAll()
            scanner.close()
            executor.shutdown()
        }
    }
    LaunchedEffect(Unit) {
        try {
            val provider = suspendCancellableCoroutine { cont ->
                ProcessCameraProvider.getInstance(context).addListener({
                    try {
                        cont.resume(ProcessCameraProvider.getInstance(context).get())
                    } catch (e: Exception) {
                        cont.resumeWithException(e)
                    }
                }, ContextCompat.getMainExecutor(context))
            }
            val preview = Preview.Builder().build().also {
                it.setSurfaceProvider(previewView.surfaceProvider)
            }
            val analysis = ImageAnalysis.Builder()
                .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                .build()
            analysis.setAnalyzer(executor) { imageProxy ->
                val mediaImage = imageProxy.image
                if (mediaImage == null) {
                    imageProxy.close()
                    return@setAnalyzer
                }
                val input = InputImage.fromMediaImage(mediaImage, imageProxy.imageInfo.rotationDegrees)
                scanner.process(input)
                    .addOnSuccessListener { barcodes ->
                        val raw = barcodes.firstOrNull()?.rawValue
                        if (raw != null) {
                            val now = System.currentTimeMillis()
                            if (raw != lastRaw || now - lastAt > 1500L) {
                                lastRaw = raw
                                lastAt = now
                                onResult(raw)
                            }
                        }
                    }
                    .addOnCompleteListener { imageProxy.close() }
            }
            providerHolder.value = provider
            provider.unbindAll()
            provider.bindToLifecycle(lifecycleOwner, CameraSelector.DEFAULT_BACK_CAMERA, preview, analysis)
        } catch (e: Exception) {
            onError("Camera unavailable: ${e.message}")
        }
    }
    Box(modifier = Modifier.fillMaxSize()) {
        AndroidView(factory = { previewView }, modifier = Modifier.fillMaxSize())
        Column(
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .fillMaxWidth()
                .background(androidx.compose.ui.graphics.Color.Black.copy(alpha = 0.55f))
                .padding(16.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            if (progressText != null) {
                Text(
                    progressText,
                    color = androidx.compose.ui.graphics.Color.White,
                    style = MaterialTheme.typography.titleSmall
                )
                Spacer(Modifier.height(8.dp))
            }
            Text(
                "Point at a ParaChat device-link QR code",
                color = androidx.compose.ui.graphics.Color.White,
                style = MaterialTheme.typography.bodyMedium
            )
            Spacer(Modifier.height(8.dp))
            Button(onClick = onCancel) { Text("Cancel") }
        }
    }
}

@Composable
private fun ChatsScreen(
    contacts: List<ContactInfo>,
    groups: List<GroupInfo>,
    onOpenContact: (String) -> Unit,
    onOpenGroup: (GroupInfo) -> Unit,
) {
    if (contacts.isEmpty() && groups.isEmpty()) {
        Box(modifier = Modifier.fillMaxSize().padding(24.dp), contentAlignment = Alignment.Center) {
            Text("No conversations yet. Add and verify a contact, then chat.")
        }
        return
    }
    LazyColumn(modifier = Modifier.fillMaxSize().padding(16.dp)) {
        if (contacts.isNotEmpty()) {
            item { Text("DIRECT", style = MaterialTheme.typography.labelMedium) }
            items(contacts) { contact ->
                ListRow(
                    title = contact.label,
                    subtitle = if (contact.verified) "verified" else "UNVERIFIED — tap to verify",
                    onClick = { onOpenContact(contact.account) }
                )
            }
        }
        if (groups.isNotEmpty()) {
            item {
                Spacer(Modifier.height(12.dp))
                Text("GROUPS", style = MaterialTheme.typography.labelMedium)
            }
            items(groups) { group ->
                ListRow(title = "# ${group.name}", subtitle = "group", onClick = { onOpenGroup(group) })
            }
        }
    }
}

@Composable
private fun ListRow(title: String, subtitle: String, onClick: () -> Unit) {
    Card(modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp), onClick = onClick) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium)
            Text(subtitle, style = MaterialTheme.typography.bodySmall)
        }
    }
}

@Composable
private fun ChatScreen(
    core: MobileCore,
    target: ChatTarget,
    me: String,
    history: List<HistoryInfo>,
    busy: Boolean,
    onBack: () -> Unit,
    onChanged: () -> Unit,
    onError: (String?) -> Unit,
) {
    val scope = rememberCoroutineScope()
    var composer by remember { mutableStateOf("") }
    val context = LocalContext.current
    var attachBusy by remember { mutableStateOf(false) }

    fun copyPickedToCache(uri: android.net.Uri): String {
        var name = "attachment"
        context.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
            val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            if (idx >= 0 && cursor.moveToFirst()) {
                name = cursor.getString(idx) ?: name
            }
        }
        val safe = name.replace('/', '_').replace('\\', '_').ifBlank { "attachment" }
        val dest = File(context.cacheDir, "attach-${System.currentTimeMillis()}-$safe")
        context.contentResolver.openInputStream(uri)?.use { input ->
            dest.outputStream().use { output -> input.copyTo(output) }
        } ?: throw MobileException("could not read picked file")
        return dest.absolutePath
    }

    val pickFile = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        if (uri != null) {
            val caption = composer
            scope.launch {
                attachBusy = true
                try {
                    val path = withContext(Dispatchers.IO) { copyPickedToCache(uri) }
                    withContext(Dispatchers.IO) {
                        when (target) {
                            is ChatTarget.Direct -> core.callObject(
                                "send_file",
                                JSONObject()
                                    .put("uid", target.account)
                                    .put("path", path)
                                    .put("caption", caption)
                            )
                            is ChatTarget.GroupChat -> core.callObject(
                                "group_send_file",
                                JSONObject()
                                    .put("name", target.name)
                                    .put("path", path)
                                    .put("caption", caption)
                            )
                        }
                    }
                    composer = ""
                    onChanged()
                } catch (e: MobileException) {
                    onError(e.message)
                } catch (e: Exception) {
                    onError(e.message ?: "file send failed")
                } finally {
                    attachBusy = false
                }
            }
        }
    }

    fun saveAndShare(entry: HistoryInfo) {
        val attachmentId = entry.fileAttachment ?: return
        scope.launch {
            try {
                val savedPath = withContext(Dispatchers.IO) {
                    val dir = context.getExternalFilesDir(null)?.let { File(it, "Download") }
                        ?: File(context.cacheDir, "Download")
                    dir.mkdirs()
                    val dest = uniqueDestFile(dir, entry.fileName ?: "attachment")
                    core.callObject(
                        "save_attachment",
                        JSONObject()
                            .put("attachment", attachmentId)
                            .put("destination", dest.absolutePath)
                    ).optString("path")
                }
                val file = File(savedPath)
                val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", file)
                val mime = MimeTypeMap.getSingleton()
                    .getMimeTypeFromExtension(file.extension.lowercase())
                    ?: "application/octet-stream"
                val intent = Intent(Intent.ACTION_SEND).apply {
                    type = mime
                    putExtra(Intent.EXTRA_STREAM, uri)
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
                context.startActivity(Intent.createChooser(intent, "Save file"))
            } catch (e: MobileException) {
                onError(e.message)
            } catch (e: Exception) {
                onError(e.message ?: "could not save file")
            }
        }
    }
    val title = when (target) {
        is ChatTarget.Direct -> target.account.take(8) + "…"
        is ChatTarget.GroupChat -> "# ${target.name}"
    }
    val visible = history.filter { entry ->
        when (target) {
            is ChatTarget.Direct ->
                entry.group == null &&
                    ((entry.from == target.account && entry.to == me) ||
                        (entry.from == me && entry.to == target.account))
            is ChatTarget.GroupChat -> entry.group == target.id
        }
    }.sortedWith(compareBy<HistoryInfo> { it.sentAt }.thenBy { it.at })

    suspend fun refreshFromRelay() {
        try {
            withContext(Dispatchers.IO) { core.callObject("recv") }
        } catch (e: MobileException) {
            onError(e.message)
        }
        onChanged()
    }

    LaunchedEffect(target) {
        refreshFromRelay()
        while (true) {
            delay(20_000)
            refreshFromRelay()
        }
    }

    Column(modifier = Modifier.fillMaxSize().padding(horizontal = 16.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            TextButton(onClick = onBack) { Text("‹ Back") }
            Text(title, style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.weight(1f))
            TextButton(enabled = !busy, onClick = { scope.launch { refreshFromRelay() } }) {
                Text("Refresh")
            }
        }
        LazyColumn(modifier = Modifier.weight(1f).fillMaxWidth()) {
            items(visible) { entry ->
                val mine = entry.outgoing
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 3.dp),
                    horizontalAlignment = if (mine) Alignment.End else Alignment.Start
                ) {
                    Box(
                        modifier = Modifier
                            .background(
                                if (mine) MaterialTheme.colorScheme.primaryContainer
                                else MaterialTheme.colorScheme.surfaceVariant,
                                RoundedCornerShape(12.dp)
                            )
                            .padding(10.dp)
                    ) {
                        Column {
                            if (!mine && target is ChatTarget.GroupChat) {
                                Text(entry.from.take(8), style = MaterialTheme.typography.labelSmall)
                            }
                            Text(entry.text, style = MaterialTheme.typography.bodyMedium)
                            if (entry.fileName != null) {
                                Text(
                                    "[file] ${entry.fileName} (${entry.fileSize ?: 0} bytes)",
                                    style = MaterialTheme.typography.bodySmall
                                )
                                if (entry.fileAttachment != null) {
                                    TextButton(
                                        enabled = !busy && !attachBusy,
                                        onClick = { saveAndShare(entry) }
                                    ) { Text("Save file") }
                                }
                            }
                            Text(
                                fmtTime(entry.sentAt),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                    if (entry.warning != null) {
                        Text(
                            entry.warning,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.error
                        )
                    }
                }
            }
            if (visible.isEmpty()) {
                item {
                    Text(
                        "No messages yet.",
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.padding(16.dp)
                    )
                }
            }
        }
        Row(modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            Button(
                enabled = !busy && !attachBusy,
                onClick = { pickFile.launch("*/*") }
            ) { Text(if (attachBusy) "…" else "Attach") }
            Spacer(Modifier.width(8.dp))
            OutlinedTextField(
                value = composer,
                onValueChange = { composer = it },
                label = { Text("Message") },
                modifier = Modifier.weight(1f)
            )
            Spacer(Modifier.width(8.dp))
            Button(
                enabled = !busy && !attachBusy && composer.isNotBlank(),
                onClick = {
                    val text = composer
                    composer = ""
                    scope.launch {
                        try {
                            withContext(Dispatchers.IO) {
                                when (target) {
                                    is ChatTarget.Direct -> core.callObject(
                                        "send_text",
                                        JSONObject().put("uid", target.account).put("text", text)
                                    )
                                    is ChatTarget.GroupChat -> core.callObject(
                                        "group_send",
                                        JSONObject().put("name", target.name).put("text", text)
                                    )
                                }
                            }
                            onChanged()
                        } catch (e: MobileException) {
                            onError(e.message)
                        }
                    }
                }
            ) { Text("Send") }
        }
    }
}

@Composable
private fun ContactsScreen(
    core: MobileCore,
    contacts: List<ContactInfo>,
    busy: Boolean,
    onChanged: () -> Unit,
    run: (suspend () -> Unit) -> Unit,
) {
    var uid by remember { mutableStateOf("") }
    var alias by remember { mutableStateOf("") }
    val verifyCodes = remember { mutableStateMapOf<String, String>() }
    var confirmDelete by remember { mutableStateOf<String?>(null) }
    Column(modifier = Modifier.fillMaxSize().padding(16.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(
                value = uid, onValueChange = { uid = it },
                label = { Text("Contact UID (32 hex)") },
                singleLine = true, modifier = Modifier.weight(1f)
            )
            Spacer(Modifier.width(8.dp))
            OutlinedTextField(
                value = alias, onValueChange = { alias = it },
                label = { Text("Alias (optional)") },
                singleLine = true, modifier = Modifier.weight(1f)
            )
        }
        Spacer(Modifier.height(8.dp))
        Button(
            enabled = !busy && uid.isNotBlank(),
            onClick = {
                val u = uid.trim()
                val a = alias.trim()
                uid = ""
                alias = ""
                run {
                    withContext(Dispatchers.IO) {
                        core.callObject("add_contact", JSONObject().put("uid", u).put("alias", a))
                    }
                    onChanged()
                }
            }
        ) { Text("Add contact") }
        Spacer(Modifier.height(16.dp))
        if (contacts.isEmpty()) {
            Text("No contacts yet.")
        } else {
            LazyColumn(modifier = Modifier.weight(1f)) {
                items(contacts) { contact ->
                    Card(modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                        Column(modifier = Modifier.padding(12.dp)) {
                            Text(
                                "${contact.label}  " + if (contact.verified) "VERIFIED" else "UNVERIFIED",
                                style = MaterialTheme.typography.titleSmall
                            )
                            Text(contact.account, style = MaterialTheme.typography.bodySmall)
                            Text("SAS: ${contact.sas}", style = MaterialTheme.typography.bodySmall)
                            Text("${contact.devices} device(s)", style = MaterialTheme.typography.bodySmall)
                            if (!contact.verified) {
                                Spacer(Modifier.height(6.dp))
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    OutlinedTextField(
                                        value = verifyCodes[contact.account] ?: "",
                                        onValueChange = { verifyCodes[contact.account] = it },
                                        label = { Text("SAS from them") },
                                        singleLine = true,
                                        modifier = Modifier.weight(1f)
                                    )
                                    Spacer(Modifier.width(8.dp))
                                    Button(
                                        enabled = !busy && !(verifyCodes[contact.account].isNullOrBlank()),
                                        onClick = {
                                            val code = verifyCodes[contact.account] ?: ""
                                            run {
                                                withContext(Dispatchers.IO) {
                                                    core.callObject(
                                                        "verify_contact",
                                                        JSONObject().put("uid", contact.account).put("code", code)
                                                    )
                                                }
                                                onChanged()
                                            }
                                        }
                                    ) { Text("Verify") }
                                }
                            }
                            Spacer(Modifier.height(6.dp))
                            if (confirmDelete == contact.account) {
                                Row {
                                    Button(
                                        enabled = !busy,
                                        colors = ButtonDefaults.buttonColors(
                                            containerColor = MaterialTheme.colorScheme.error
                                        ),
                                        onClick = {
                                            confirmDelete = null
                                            run {
                                                withContext(Dispatchers.IO) {
                                                    core.callObject(
                                                        "delete_contact",
                                                        JSONObject().put("uid", contact.account)
                                                    )
                                                }
                                                onChanged()
                                            }
                                        }
                                    ) { Text("Confirm delete") }
                                    Spacer(Modifier.width(8.dp))
                                    TextButton(onClick = { confirmDelete = null }) { Text("Keep") }
                                }
                            } else {
                                TextButton(enabled = !busy, onClick = { confirmDelete = contact.account }) {
                                    Text("Delete contact")
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun GroupsScreen(
    core: MobileCore,
    groups: List<GroupInfo>,
    busy: Boolean,
    onOpenGroup: (GroupInfo) -> Unit,
    onChanged: () -> Unit,
    run: (suspend () -> Unit) -> Unit,
) {
    var name by remember { mutableStateOf("") }
    var members by remember { mutableStateOf("") }
    Column(modifier = Modifier.fillMaxSize().padding(16.dp)) {
        OutlinedTextField(
            value = name, onValueChange = { name = it },
            label = { Text("Group name") }, singleLine = true, modifier = Modifier.fillMaxWidth()
        )
        Spacer(Modifier.height(8.dp))
        OutlinedTextField(
            value = members, onValueChange = { members = it },
            label = { Text("Member UIDs (comma separated)") },
            singleLine = true, modifier = Modifier.fillMaxWidth()
        )
        Spacer(Modifier.height(8.dp))
        Button(
            enabled = !busy && name.isNotBlank(),
            onClick = {
                val groupName = name.trim()
                val memberList = members.split(',', ';', ' ', '\n')
                    .map { it.trim() }
                    .filter { it.isNotEmpty() }
                name = ""
                members = ""
                run {
                    withContext(Dispatchers.IO) {
                        core.callObject(
                            "create_group",
                            JSONObject()
                                .put("name", groupName)
                                .put("members", JSONArray(memberList))
                        )
                    }
                    onChanged()
                }
            }
        ) { Text("Create group") }
        Spacer(Modifier.height(16.dp))
        if (groups.isEmpty()) {
            Text("No groups yet.")
        } else {
            LazyColumn(modifier = Modifier.weight(1f)) {
                items(groups) { group ->
                    ListRow(
                        title = "# ${group.name}",
                        subtitle = "${group.members.size} member(s)" + if (group.isCreator) " · you are the creator" else "",
                        onClick = { onOpenGroup(group) }
                    )
                }
            }
        }
    }
}

@Composable
private fun IdentityScreen(
    core: MobileCore,
    account: AccountInfo?,
    busy: Boolean,
    onCopy: (String) -> Unit,
    onLock: () -> Unit,
    run: (suspend () -> Unit) -> Unit,
) {
    var linkCode by remember { mutableStateOf<String?>(null) }
    var linkKey by remember { mutableStateOf<String?>(null) }
    var qrParts by remember { mutableStateOf<List<String>>(emptyList()) }
    var qrPartIndex by remember { mutableIntStateOf(0) }
    var qrPaused by remember { mutableStateOf(false) }
    var devices by remember { mutableStateOf<List<DeviceInfo>>(emptyList()) }
    var confirmUnlink by remember { mutableStateOf<String?>(null) }
    Column(modifier = Modifier.fillMaxSize().padding(16.dp).verticalScroll(rememberScrollState())) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            AppIcon(40)
            Spacer(Modifier.width(12.dp))
            Text("Identity", style = MaterialTheme.typography.headlineSmall)
        }
        Spacer(Modifier.height(12.dp))
        if (account != null) {
            InfoRow("Profile", account.profile)
            InfoRow("UID", account.account, onCopy)
            InfoRow("Device", account.deviceId, onCopy)
            InfoRow("Mailbox", account.mailbox, onCopy)
            InfoRow("Relay", account.server)
            InfoRow("Tier", account.tier)
            Spacer(Modifier.height(8.dp))
            SecretBox("Recovery key", account.recoveryKey, onCopy = { onCopy(account.recoveryKey) })
            Spacer(Modifier.height(8.dp))
            Text(
                if (account.recoveryPublishedAt == 0L) "Recovery backup: not published"
                else "Recovery backup: published ${fmtTime(account.recoveryPublishedAt)}",
                style = MaterialTheme.typography.bodySmall
            )
            Spacer(Modifier.height(8.dp))
            Button(
                enabled = !busy,
                onClick = {
                    run {
                        withContext(Dispatchers.IO) { core.callObject("publish_recovery") }
                    }
                }
            ) { Text("Publish recovery backup") }
        }
        Spacer(Modifier.height(16.dp))
        Text("Device link (multi-device)", style = MaterialTheme.typography.titleMedium)
        Text(
            "Generate a one-time PCL1 code + key for another device/profile of this account.",
            style = MaterialTheme.typography.bodySmall
        )
        Spacer(Modifier.height(8.dp))
        Row {
            Button(
                enabled = !busy,
                onClick = {
                    run {
                        val data = withContext(Dispatchers.IO) { core.callObject("export_link") }
                        val generatedCode = data.optString("code")
                        val generatedKey = data.optString("key")
                        linkCode = generatedCode
                        linkKey = generatedKey
                        val partsData = withContext(Dispatchers.IO) {
                            core.callObject(
                                "link_qr_parts",
                                JSONObject().put("code", generatedCode).put("key", generatedKey)
                            )
                        }
                        val arr = partsData.optJSONArray("parts")
                        qrParts = if (arr != null) {
                            (0 until arr.length()).map { arr.optString(it) }
                        } else {
                            emptyList()
                        }
                        qrPartIndex = 0
                    }
                }
            ) { Text("Generate link code") }
            Spacer(Modifier.width(8.dp))
            OutlinedButton(
                enabled = !busy,
                onClick = {
                    run {
                        val arr = withContext(Dispatchers.IO) { core.callArray("list_devices") }
                        devices = (0 until arr.length()).map { (arr.get(it) as JSONObject).toDeviceInfo() }
                    }
                }
            ) { Text("Refresh devices") }
        }
        if (linkCode != null && linkKey != null) {
            Spacer(Modifier.height(12.dp))
            Text(
                "Treat both as secrets. Anyone with both can link their device to this account.",
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodySmall
            )
            Spacer(Modifier.height(8.dp))
            SecretBox("1 · Link code", linkCode ?: "", onCopy = { onCopy(linkCode ?: "") })
            Spacer(Modifier.height(8.dp))
            SecretBox("2 · Link key", linkKey ?: "", onCopy = { onCopy(linkKey ?: "") })
            Spacer(Modifier.height(8.dp))
            if (qrParts.isNotEmpty()) {
                LaunchedEffect(qrParts) {
                    while (qrParts.size > 1) {
                        var waitedMs = 0
                        while (waitedMs < 2500) {
                            delay(250)
                            waitedMs += 250
                            if (qrPaused) waitedMs = 0
                        }
                        qrPartIndex = (qrPartIndex + 1) % qrParts.size
                    }
                }
                val partUri = qrParts[qrPartIndex.coerceIn(0, qrParts.lastIndex)]
                val qr = remember(partUri) { qrBitmap(partUri) }
                if (qrParts.size > 1) {
                    Text(
                        "Part ${qrPartIndex + 1} of ${qrParts.size} - auto-advances. Scan each code; the other device keeps scanning until all parts are captured. Tap the QR to pause/resume.",
                        style = MaterialTheme.typography.bodySmall
                    )
                } else {
                    Text("Scan with ParaChat mobile (Link a device → Scan QR code):", style = MaterialTheme.typography.bodySmall)
                }
                Spacer(Modifier.height(6.dp))
                if (qr != null) {
                    Image(
                        bitmap = qr.asImageBitmap(),
                        contentDescription = "Device link QR code",
                        modifier = Modifier
                            .size(220.dp)
                            .clickable { qrPaused = !qrPaused }
                    )
                } else {
                    Text(
                        "Could not render this QR part — copy the code and key as text instead.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error
                    )
                }
                Spacer(Modifier.height(8.dp))
                if (qrParts.size > 1) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            enabled = qrPartIndex > 0,
                            onClick = {
                                qrPartIndex -= 1
                                qrPaused = true
                            }
                        ) { Text("‹ Prev") }
                        OutlinedButton(
                            enabled = qrPartIndex < qrParts.lastIndex,
                            onClick = {
                                qrPartIndex += 1
                                qrPaused = true
                            }
                        ) { Text("Next ›") }
                        if (qrPaused) {
                            TextButton(onClick = { qrPaused = false }) { Text("Resume") }
                        }
                    }
                    Text(
                        "Scanner missing a part? Jump to it here — it holds still while paused.",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }
            Button(onClick = {
                linkCode = null
                linkKey = null
                qrParts = emptyList()
                qrPartIndex = 0
                qrPaused = false
            }) {
                Text("Done — clear code and key from screen")
            }
        }
        Spacer(Modifier.height(16.dp))
        Text("Linked devices", style = MaterialTheme.typography.titleMedium)
        if (devices.isEmpty()) {
            Text("Press “Refresh devices” to load the list.", style = MaterialTheme.typography.bodySmall)
        } else {
            devices.forEach { device ->
                Row(
                    modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            device.deviceId + if (device.thisDevice) "  (this device)" else "",
                            style = MaterialTheme.typography.bodySmall
                        )
                        Text(
                            "mailbox ${device.mailbox.take(8)}… · registered " +
                                if (device.createdAt == 0L) "before device tracking" else fmtTime(device.createdAt),
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                    if (!device.thisDevice) {
                        if (confirmUnlink == device.deviceId) {
                            Button(
                                enabled = !busy,
                                colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                                onClick = {
                                    confirmUnlink = null
                                    run {
                                        withContext(Dispatchers.IO) {
                                            core.callObject(
                                                "unlink_device",
                                                JSONObject().put("device_id", device.deviceId)
                                            )
                                        }
                                        val arr = withContext(Dispatchers.IO) { core.callArray("list_devices") }
                                        devices = (0 until arr.length()).map {
                                            (arr.get(it) as JSONObject).toDeviceInfo()
                                        }
                                    }
                                }
                            ) { Text("Confirm revoke") }
                            Spacer(Modifier.width(8.dp))
                            TextButton(onClick = { confirmUnlink = null }) { Text("Keep") }
                        } else {
                            TextButton(enabled = !busy, onClick = { confirmUnlink = device.deviceId }) {
                                Text("revoke")
                            }
                        }
                    }
                }
            }
        }
        Spacer(Modifier.height(20.dp))
        OutlinedButton(enabled = !busy, onClick = onLock) { Text("Lock & switch profile") }
    }
}

@Composable
private fun AdminScreen(
    core: MobileCore,
    account: AccountInfo?,
    busy: Boolean,
    onChanged: () -> Unit,
    run: (suspend () -> Unit) -> Unit,
) {
    var relay by remember { mutableStateOf(account?.server ?: DEFAULT_SERVER) }
    var password by remember { mutableStateOf("") }
    var initialized by remember { mutableStateOf<Boolean?>(null) }
    var tiersEnabled by remember { mutableStateOf(false) }
    var loggedIn by remember { mutableStateOf(false) }
    var accounts by remember { mutableStateOf<List<AdminAccountRow>>(emptyList()) }
    var localError by remember { mutableStateOf<String?>(null) }

    fun loadAccounts() {
        // Caller is inside runBusy (IO); errors surface via root error state.
        val data = core.callObject("admin_accounts", JSONObject().put("relay", relay.trim()))
        val arr = data.optJSONArray("accounts") ?: JSONArray()
        accounts = (0 until arr.length()).map { i ->
            val row = arr.getJSONObject(i)
            AdminAccountRow(
                uid = row.optString("uid"),
                tier = row.optString("tier"),
                createdAt = row.optLong("created_at", 0)
            )
        }
    }

    Column(modifier = Modifier.fillMaxSize().padding(16.dp).verticalScroll(rememberScrollState())) {
        Text("Relay Admin", style = MaterialTheme.typography.headlineSmall)
        Spacer(Modifier.height(8.dp))
        Text(
            "Set account storage tiers on the relay. Only the profile named “admin” sees this screen; " +
                "the Admin password is verified by the relay, and tier changes are server-side.",
            style = MaterialTheme.typography.bodySmall
        )
        Spacer(Modifier.height(12.dp))
        OutlinedTextField(
            value = relay, onValueChange = { relay = it },
            label = { Text("Relay URL") }, singleLine = true, modifier = Modifier.fillMaxWidth()
        )
        Spacer(Modifier.height(8.dp))
        OutlinedTextField(
            value = password, onValueChange = { password = it },
            label = { Text("Admin password") }, singleLine = true,
            visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            modifier = Modifier.fillMaxWidth()
        )
        if (localError != null) {
            Spacer(Modifier.height(8.dp))
            Text(localError ?: "", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
        }
        Spacer(Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(
                enabled = !busy,
                onClick = {
                    localError = null
                    run {
                        val status = withContext(Dispatchers.IO) {
                            core.callObject("admin_status", JSONObject().put("relay", relay.trim()))
                        }
                        initialized = status.optBoolean("initialized", false)
                        tiersEnabled = status.optBoolean("tiers_enabled", false)
                        loggedIn = status.optBoolean("logged_in", false)
                    }
                }
            ) { Text("Status") }
            Button(
                enabled = !busy && password.length >= 8,
                onClick = {
                    localError = null
                    run {
                        withContext(Dispatchers.IO) {
                            core.callObject(
                                "admin_setup",
                                JSONObject().put("relay", relay.trim()).put("password", password)
                            )
                        }
                        password = ""
                        initialized = true
                        loggedIn = true
                        withContext(Dispatchers.IO) { loadAccounts() }
                    }
                }
            ) { Text("Set password") }
            Button(
                enabled = !busy && password.isNotEmpty(),
                onClick = {
                    localError = null
                    run {
                        withContext(Dispatchers.IO) {
                            core.callObject(
                                "admin_login",
                                JSONObject().put("relay", relay.trim()).put("password", password)
                            )
                        }
                        password = ""
                        loggedIn = true
                        withContext(Dispatchers.IO) { loadAccounts() }
                    }
                }
            ) { Text("Log in") }
        }
        if (initialized != null) {
            Spacer(Modifier.height(8.dp))
            Text(
                if (initialized == true) "Admin password is set on this relay." else "No Admin password yet — set one above.",
                style = MaterialTheme.typography.bodySmall
            )
            Text(
                if (tiersEnabled) "Storage tiers enabled; logged in: $loggedIn"
                else "Self-hosted relay: uniform limits, no tiers (tier buttons hidden).",
                style = MaterialTheme.typography.bodySmall
            )
        }
        Spacer(Modifier.height(12.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(
                enabled = !busy && loggedIn,
                onClick = { run { withContext(Dispatchers.IO) { loadAccounts() } } }
            ) { Text("Refresh accounts") }
            OutlinedButton(
                enabled = !busy && loggedIn,
                onClick = {
                    run {
                        withContext(Dispatchers.IO) {
                            core.callObject("admin_logout", JSONObject())
                        }
                        loggedIn = false
                        accounts = emptyList()
                    }
                }
            ) { Text("Log out") }
        }
        Spacer(Modifier.height(12.dp))
        if (accounts.isEmpty()) {
            Text("No accounts loaded. Log in, then refresh.", style = MaterialTheme.typography.bodySmall)
        } else {
            accounts.forEach { row ->
                Card(modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                    Column(modifier = Modifier.padding(12.dp)) {
                        Text(row.uid, style = MaterialTheme.typography.bodySmall)
                        Text(
                            "tier: ${row.tier} · created ${fmtTime(row.createdAt)}",
                            style = MaterialTheme.typography.bodySmall
                        )
                        if (tiersEnabled) {
                            Spacer(Modifier.height(6.dp))
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                OutlinedButton(
                                    enabled = !busy && row.tier != "premium",
                                    onClick = {
                                        run {
                                            withContext(Dispatchers.IO) {
                                                core.callObject(
                                                    "admin_set_tier",
                                                    JSONObject()
                                                        .put("relay", relay.trim())
                                                        .put("uid", row.uid)
                                                        .put("tier", "premium")
                                                )
                                            }
                                            withContext(Dispatchers.IO) { loadAccounts() }
                                            onChanged()
                                        }
                                    }
                                ) { Text("Premium") }
                                OutlinedButton(
                                    enabled = !busy && row.tier != "standard",
                                    onClick = {
                                        run {
                                            withContext(Dispatchers.IO) {
                                                core.callObject(
                                                    "admin_set_tier",
                                                    JSONObject()
                                                        .put("relay", relay.trim())
                                                        .put("uid", row.uid)
                                                        .put("tier", "standard")
                                                )
                                            }
                                            withContext(Dispatchers.IO) { loadAccounts() }
                                            onChanged()
                                        }
                                    }
                                ) { Text("Standard") }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun InfoRow(label: String, value: String, onCopy: ((String) -> Unit)? = null) {
    Row(modifier = Modifier.fillMaxWidth().padding(vertical = 3.dp), verticalAlignment = Alignment.CenterVertically) {
        Text("$label: ", style = MaterialTheme.typography.labelLarge)
        Text(value, style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
        if (onCopy != null) {
            TextButton(onClick = { onCopy(value) }) { Text("copy") }
        }
    }
}

private fun fmtTime(unixSecs: Long): String =
    SimpleDateFormat("dd MMM HH:mm", Locale.US).format(Date(unixSecs * 1000))

private fun uniqueDestFile(dir: File, name: String): File {
    var candidate = File(dir, name)
    var counter = 1
    while (candidate.exists()) {
        val dot = name.lastIndexOf('.')
        val base = if (dot > 0) name.substring(0, dot) else name
        val ext = if (dot > 0) name.substring(dot) else ""
        candidate = File(dir, "$base ($counter)$ext")
        counter++
    }
    return candidate
}

private data class AdminAccountRow(val uid: String, val tier: String, val createdAt: Long)

private fun <T> JSONArray.mapObjects(transform: (JSONObject) -> T): List<T> =
    (0 until length()).map { transform(get(it) as JSONObject) }

