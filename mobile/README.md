# Mobile clients — real protocol via the shared Rust core

The Android (`android/`) and iOS (`ios/`) apps are thin native UIs over
`crates/parachat-mobile-ffi`, a JSON dispatch layer over the same
`parachat-client` the desktop GUI/CLI use. There is one protocol
implementation (vodozemac Olm/Megolm, sealed sender, bundle verification,
encrypted local state, PIN policy with daily rotation and panic wipe) and
the mobile apps call it through JNI (Android) / a C ABI (iOS):

- Create a new identity, or link this device to an existing account with a
  one-time PCL1 code + key (`parachat device export`, or the desktop GUI's
  Identity → Device link)
- PIN unlock with the exact desktop policy (rotation due → forced change;
  48h missed → panic wipe; wrong-PIN attempt budget)
- 1:1 and group send/receive with per-device fan-out and self-sync to your
  other devices, contact add + SAS verify, group create/send, recovery-key
  display/publish, device list/revoke
- The actual ParaChat icon (black tile, white angular mark) on both platforms

Not yet on mobile: background notifications
(messages are fetched while a chat is open and on demand — no push).
File attachments work in both directions (pick/send, save via share sheet /
Downloads), and the Relay Admin panel is available on the `admin` profile,
mirroring desktop.
Multiple profiles per install are supported like desktop (profile name +
relay chosen at unlock/create/link, with a picker for existing profiles). iOS PIN hashing is the
Rust Argon2id state encryption, same as desktop.

Build status:

- **Android:** CI (`.github/workflows/android-ci.yml`, ubuntu) cross-builds
  the Rust core with cargo-ndk for `arm64-v8a` + `x86_64` into
  `app/src/main/jniLibs`, then `./gradlew assembleDebug` (JDK 17 + SDK 34)
  produces `app-debug.apk` (debug-signed, installable). Local builds need
  an NDK: `cargo ndk -t arm64-v8a -t x86_64 -o app/src/main/jniLibs build
  --release -p parachat-mobile-ffi` from the repo root, then the Gradle
  build. The vendored `gradle-*/` distributions and `jdk17/` under
  `android/` are local tooling only, git-ignored, and not needed by the
  wrapper.
- **iOS:** CI (the **Build Apple** workflow's iOS job, macOS runner) runs
  `mobile/ios/build-rust.sh` (cargo staticlibs for device + simulator →
  `ParaChatMobileFFI.xcframework`), generates the Xcode project with
  XcodeGen from `mobile/ios/project.yml`, and packages an unsigned `.ipa`
  — sign it with your own team/cert before a device will install it.
  Local macOS builds: run `build-rust.sh`, then `xcodegen generate` in
  `mobile/ios/`, then open the project in Xcode. iOS cannot be built on
  Windows.
