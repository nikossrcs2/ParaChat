# Mobile prototypes — NOT working clients

The Android (`android/`) and iOS (`ios/`) code in this directory is an
exploratory UI prototype only. It has **no working ParaChat client** behind
the screens:

- There is no Olm/Megolm implementation, no sealed-sender handling, and no
  real account creation, linking, sending, or receiving. The PIN gate,
  "linked successfully" messages, and "Connected & Multi-Device Synced"
  status text in earlier drafts were placeholders, not functionality.
- Several derivations in the prototype crypto stubs (e.g. the Android
  SHA-256 account-id hash) do **not** match the real protocol (BLAKE3
  fingerprints, BLAKE3 token hashes, hourly epoch chain). Do not enter real
  keys, recovery keys, or master secrets into these builds.
- The vendored Gradle distributions and JDK under `android/` are local
  tooling only and are git-ignored; they are not part of the project.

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
