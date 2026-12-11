package com.parachat.mobile

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import com.parachat.mobile.crypto.ParaChatCrypto
import com.parachat.mobile.data.ParaChatApiClient
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background
                ) {
                    ParaChatAppRoot()
                }
            }
        }
    }
}

@Composable
fun ParaChatAppRoot() {
    val context = androidx.compose.ui.platform.LocalContext.current
    var isAuthenticated by remember { mutableStateOf(false) }
    var isMultiSessionMode by remember { mutableStateOf(false) }
    var pinInput by remember { mutableStateOf("") }
    var errorMsg by remember { mutableStateOf("") }
    var isWiped by remember { mutableStateOf(false) }
    var relayStatus by remember { mutableStateOf("") }

    val apiClient = remember { ParaChatApiClient() }

    if (isWiped) {
        Box(modifier = Modifier.fillMaxSize().padding(24.dp), contentAlignment = Alignment.Center) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Text("Panic Wipe Triggered", style = MaterialTheme.typography.headlineMedium, color = MaterialTheme.colorScheme.error)
                Spacer(modifier = Modifier.height(8.dp))
                Text("Daily rotation grace period expired. Local profile data has been securely wiped.", style = MaterialTheme.typography.bodyMedium)
                Spacer(modifier = Modifier.height(16.dp))
                Button(onClick = { isWiped = false }) {
                    Text("Restart Setup")
                }
            }
        }
        return
    }

    if (isMultiSessionMode) {
        // No key-entry fields here by design: this prototype must not solicit
        // master secrets it cannot use. Real linking is a PCL1 code imported
        // in the desktop GUI or CLI; mobile import is not implemented.
        Box(modifier = Modifier.fillMaxSize().padding(24.dp), contentAlignment = Alignment.Center) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Text("Multi-Session Device Login", style = MaterialTheme.typography.headlineMedium)
                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    "Mobile device linking is not implemented in this prototype.\n\n" +
                        "To link another device, use the desktop GUI (Identity →\n" +
                        "Device link) or the CLI (`parachat device export`), then\n" +
                        "import the PCL1 code on the new desktop/CLI profile.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.secondary
                )
                Spacer(modifier = Modifier.height(16.dp))
                TextButton(onClick = { isMultiSessionMode = false }) {
                    Text("Back to PIN Unlock")
                }
            }
        }
        return
    }

    if (!isAuthenticated) {
        Box(modifier = Modifier.fillMaxSize().padding(24.dp), contentAlignment = Alignment.Center) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Text("ParaChat Security Gate", style = MaterialTheme.typography.headlineMedium)
                Spacer(modifier = Modifier.height(8.dp))
                Text("Enter your daily-rotated local PIN", style = MaterialTheme.typography.bodyMedium)
                Spacer(modifier = Modifier.height(16.dp))
                OutlinedTextField(
                    value = pinInput,
                    onValueChange = { pinInput = it },
                    label = { Text("PIN (first entry sets it)") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password)
                )
                if (errorMsg.isNotEmpty()) {
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(errorMsg, color = MaterialTheme.colorScheme.error)
                }
                Spacer(modifier = Modifier.height(16.dp))
                Button(onClick = {
                    if (pinInput.length < ParaChatCrypto.MIN_PIN_LENGTH) {
                        errorMsg = "PIN must be at least ${ParaChatCrypto.MIN_PIN_LENGTH} characters."
                        return@Button
                    }
                    when (ParaChatCrypto.enforcePinPolicyAndGraceWindow(context, pinInput)) {
                        ParaChatCrypto.PinResult.Unlocked -> {
                            errorMsg = ""
                            pinInput = ""
                            isAuthenticated = true
                        }
                        ParaChatCrypto.PinResult.WrongPin ->
                            errorMsg = "Incorrect PIN."
                        ParaChatCrypto.PinResult.Wiped -> isWiped = true
                    }
                }) {
                    Text("Unlock Profile")
                }
                Spacer(modifier = Modifier.height(8.dp))
                TextButton(onClick = { isMultiSessionMode = true }) {
                    Text("About device linking")
                }
            }
        }
    } else {
        Box(modifier = Modifier.fillMaxSize().padding(24.dp), contentAlignment = Alignment.Center) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Text("ParaChat Secure Mobile", style = MaterialTheme.typography.headlineMedium)
                Spacer(modifier = Modifier.height(8.dp))
                Text("Prototype UI only. The desktop GUI and CLI are the real ParaChat clients; this build cannot send or receive messages.", style = MaterialTheme.typography.bodyMedium)
                Spacer(modifier = Modifier.height(24.dp))
                val scope = rememberCoroutineScope()
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(16.dp)) {
                        Text("Active Relay: Public Relay (Tailscale)", style = MaterialTheme.typography.titleMedium)
                        Spacer(modifier = Modifier.height(4.dp))
                        Text("Status: Prototype UI only — not connected to any relay", style = MaterialTheme.typography.bodySmall)
                        Spacer(modifier = Modifier.height(8.dp))
                        Button(onClick = {
                            relayStatus = "Checking…"
                            scope.launch {
                                val result = withContext(Dispatchers.IO) {
                                    runCatching { apiClient.health() }
                                }
                                relayStatus = result.fold(
                                    onSuccess = { "Relay reachable: $it" },
                                    onFailure = { "Relay check failed: ${it.message}" }
                                )
                            }
                        }) {
                            Text("Check relay")
                        }
                        if (relayStatus.isNotEmpty()) {
                            Spacer(modifier = Modifier.height(8.dp))
                            Text(relayStatus, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        }
    }
}
