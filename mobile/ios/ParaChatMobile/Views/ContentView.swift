import SwiftUI

struct ContentView: View {
    @State private var isAuthenticated = false
    @State private var isMultiSessionMode = false
    @State private var pinInput = ""
    @State private var errorMessage = ""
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
                    // No key-entry fields by design: this prototype must not
                    // solicit master secrets it cannot use. Real linking is
                    // a PCL1 code imported in the desktop GUI or CLI.
                    VStack(spacing: 16) {
                        Text("Multi-Session Device Login")
                            .font(.title)
                        Text("Mobile device linking is not implemented in this prototype.\n\nUse the desktop GUI (Identity → Device link) or the CLI (`parachat device export`) to link a device, then import the PCL1 code on the new desktop/CLI profile.")
                            .font(.body)
                            .foregroundColor(.secondary)
                            .multilineTextAlignment(.center)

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
                            if pinInput.count < ParaChatCrypto.minPinLength {
                                errorMessage = "PIN must be at least \(ParaChatCrypto.minPinLength) characters."
                                return
                            }
                            switch ParaChatCrypto.enforcePinPolicyAndGraceWindow(pin: pinInput) {
                            case .unlocked:
                                errorMessage = ""
                                pinInput = ""
                                isAuthenticated = true
                            case .wrongPin:
                                errorMessage = "Incorrect PIN."
                            case .wiped:
                                isWiped = true
                            }
                        }
                        .buttonStyle(.borderedProminent)

                        Button("About device linking") {
                            isMultiSessionMode = true
                        }
                        .font(.caption)
                    }
                    .padding()
                } else {
                    VStack(spacing: 16) {
                        Text("ParaChat Secure iOS")
                            .font(.title)
                        Text("Prototype UI only. The desktop GUI and CLI are the real ParaChat clients; this build cannot send or receive messages.")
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
