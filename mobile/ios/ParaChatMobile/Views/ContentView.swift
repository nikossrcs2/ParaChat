import SwiftUI

struct ContentView: View {
    @State private var isAuthenticated = false
    @State private var isMultiSessionMode = false
    @State private var pinInput = ""
    @State private var uidInput = ""
    @State private var masterKeyInput = ""
    @State private var errorMessage = ""
    @State private var successMessage = ""
    @State private var isWiped = false

    var body: some View {
        NavigationView {
            VStack {
                if isWiped {
                    VStack(spacing: 16) {
                        Text("Panic Wipe Triggered")
                            .font(.title)
                            .foregroundColor(.red)
                        Text("Daily rotation grace period expired. Local profile data has been securely wiped.")
                            .multilineTextAlignment(.center)
                        Button("Restart Setup") {
                            isWiped = false
                        }
                    }
                    .padding()
                } else if isMultiSessionMode {
                    VStack(spacing: 16) {
                        Text("Multi-Session Device Login")
                            .font(.title)
                        Text("Link this iOS device using your Master Key & UID\n(Keeps other client sessions active)")
                            .font(.caption)
                            .foregroundColor(.secondary)
                            .multilineTextAlignment(.center)

                        TextField("Account UID (32 hex)", text: $uidInput)
                            .textFieldStyle(RoundedBorderTextFieldStyle())
                            .frame(width: 280)

                        SecureField("Master Secret Key (Hex)", text: $masterKeyInput)
                            .textFieldStyle(RoundedBorderTextFieldStyle())
                            .frame(width: 280)

                        if !errorMessage.isEmpty {
                            Text(errorMessage)
                                .foregroundColor(.red)
                        }
                        if !successMessage.isEmpty {
                            Text(successMessage)
                                .foregroundColor(.green)
                        }

                        Button("Link Secondary Device") {
                            // Prototype only: no linking is implemented here.
                            // Use a PCL1 code from the desktop GUI or CLI.
                            errorMessage = "Mobile device linking is not implemented in this prototype. Use the desktop GUI or CLI to link a device (PCL1 code)."
                            successMessage = ""
                        }
                        .buttonStyle(.borderedProminent)

                        Button("Back to PIN Unlock") {
                            isMultiSessionMode = false
                        }
                    }
                    .padding()
                } else if !isAuthenticated {
                    VStack(spacing: 16) {
                        Text("ParaChat Security Gate")
                            .font(.title)
                        Text("Enter your daily-rotated local PIN")
                            .font(.subheadline)
                            .foregroundColor(.secondary)

                        SecureField("PIN", text: $pinInput)
                            .textFieldStyle(RoundedBorderTextFieldStyle())
                            .frame(width: 200)

                        if !errorMessage.isEmpty {
                            Text(errorMessage)
                                .foregroundColor(.red)
                        }

                        Button("Unlock Profile") {
                            let valid = ParaChatCrypto.enforcePinPolicyAndGraceWindow(pin: pinInput)
                            if valid {
                                isAuthenticated = true
                            } else {
                                isWiped = true
                            }
                        }
                        .buttonStyle(.borderedProminent)

                        Button("Login with Master Key (Multi-Session)") {
                            isMultiSessionMode = true
                        }
                        .font(.caption)
                    }
                    .padding()
                } else {
                    VStack(spacing: 16) {
                        Text("ParaChat Secure iOS")
                            .font(.title)
                        Text("Zero-trust E2E encrypted messaging active.")
                            .font(.subheadline)
                            .foregroundColor(.secondary)

                        GroupBox(label: Text("Active Relay")) {
                            Text("Public Relay (Tailscale)")
                                .font(.headline)
                            Text("Status: Prototype UI only — not connected to any relay")
                                .font(.caption)
                                .foregroundColor(.green)
                        }
                        .padding()
                    }
                    .padding()
                }
            }
            .navigationTitle("ParaChat")
        }
    }
}
