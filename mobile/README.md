# Mobile prototypes — NOT working clients

The Android (`android/`) and iOS (`ios/`) code in this directory is an
exploratory UI prototype only. It has **no working ParaChat client** behind
the screens:

- There is no Olm/Megolm implementation, no sealed-sender handling, and no
  real account creation, linking, sending, or receiving. The PIN gate is a
  local harness only (minimum length, per-install salt, failed-attempt
  limit, 48h panic wipe — semantics mirrored on Android and iOS; iOS still
  hashes with salted SHA-256 rather than Argon2id). The Android build can
  check relay reachability (`/v1/health`) from its status card; that is
  the only network call wired up.
- Do not enter real keys, recovery keys, or master secrets into these
  builds. Neither mobile UI solicits key material any more.

Build status:

- **Android:** builds. `mobile/android/gradlew assembleDebug` (JDK 17 +
  Android SDK 34) produces `app/build/outputs/apk/debug/app-debug.apk`.
  The Gradle wrapper is a real generated wrapper; the vendored
  `gradle-*/` distributions and `jdk17/` in that directory are local
  tooling only, git-ignored, and not needed by the wrapper.
- **iOS:** source-only locally (no Xcode project is committed and iOS
  cannot be built on Windows), but CI builds it: the **Build Apple**
  workflow (`.github/workflows/build-apple.yml`) generates the Xcode
  project with XcodeGen from `mobile/ios/project.yml` on a macOS runner
  and packages an unsigned `.ipa`. The Swift sources are patched to match
  the Android stub's behavior; signing/notarization for real distribution
  still needs your own Apple developer identity.

The supported ParaChat clients with real multi-device linking are the Rust
desktop GUI and CLI in `crates/parachat-gui` and `crates/parachat-client`.
Link another desktop/CLI profile as a device of the same account with a
one-time `PCL1-…` code + link key (`parachat device export` /
`parachat device import`, or "Link another device" in the GUI), and revoke
it with `parachat device unlink <device-id>`.

Building a real mobile client would mean porting the full protocol
(vodozemac Olm/Megolm, sealed sender, bundle verification, local encrypted
state, PIN policy) to Android/iOS. That is a separate project, not a UI
layer on top of these stubs.
