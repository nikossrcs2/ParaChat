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
import com.parachat.mobile.crypto.ParaChatCrypto
import com.parachat.mobile.data.ParaChatApiClient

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
    var uidInput by remember { mutableStateOf("") }
    var masterKeyInput by remember { mutableStateOf("") }
    var errorMsg by remember { mutableStateOf("") }
    var isWiped by remember { mutableStateOf(false) }
    var successMsg by remember { mutableStateOf("") }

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
        Box(modifier = Modifier.fillMaxSize().padding(24.dp), contentAlignment = Alignment.Center) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Text("Multi-Session Device Login", style = MaterialTheme.typography.headlineMedium)
                Spacer(modifier = Modifier.height(8.dp))
                Text("Link this device using your Master Key & UID\n(Keeps other client sessions active)", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.secondary)
                Spacer(modifier = Modifier.height(16.dp))
                OutlinedTextField(
                    value = uidInput,
                    onValueChange = { uidInput = it },
                    label = { Text("Account UID (32 hex chars)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(modifier = Modifier.height(8.dp))
                OutlinedTextField(
                    value = masterKeyInput,
                    onValueChange = { masterKeyInput = it },
                    label = { Text("Master Secret Key (Hex)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                if (errorMsg.isNotEmpty()) {
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(errorMsg, color = MaterialTheme.colorScheme.error)
                }
                if (successMsg.isNotEmpty()) {
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(successMsg, color = MaterialTheme.colorScheme.primary)
                }
                Spacer(modifier = Modifier.height(16.dp))
                Button(
                    onClick = {
                        // Prototype only: no linking is implemented here. The
                        // supported path is a PCL1 code from the desktop GUI
                        // or CLI (`parachat device export`).
                        errorMsg = "Mobile device linking is not implemented in this prototype. Use the desktop GUI or CLI to link a device (PCL1 code)."
                        successMsg = ""
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Link Secondary Device")
                }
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
                    label = { Text("PIN") },
                    singleLine = true
                )
                if (errorMsg.isNotEmpty()) {
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(errorMsg, color = MaterialTheme.colorScheme.error)
                }
                Spacer(modifier = Modifier.height(16.dp))
                Button(onClick = {
                    val valid = ParaChatCrypto.enforcePinPolicyAndGraceWindow(context, pinInput)
                    if (valid) {
                        isAuthenticated = true
                    } else {
                        isWiped = true
                    }
                }) {
                    Text("Unlock Profile")
                }
                Spacer(modifier = Modifier.height(8.dp))
                TextButton(onClick = { isMultiSessionMode = true }) {
                    Text("Login with Master Key (Multi-Session)")
                }
            }
        }
    } else {
        Box(modifier = Modifier.fillMaxSize().padding(24.dp), contentAlignment = Alignment.Center) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Text("ParaChat Secure Mobile", style = MaterialTheme.typography.headlineMedium)
                Spacer(modifier = Modifier.height(8.dp))
                Text("Zero-trust E2E encrypted messaging active.", style = MaterialTheme.typography.bodyMedium)
                Spacer(modifier = Modifier.height(24.dp))
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(16.dp)) {
                        Text("Active Relay: Public Relay (Tailscale)", style = MaterialTheme.typography.titleMedium)
                        Spacer(modifier = Modifier.height(4.dp))
                        Text("Status: Prototype UI only — not connected to any relay", style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }
    }
}
