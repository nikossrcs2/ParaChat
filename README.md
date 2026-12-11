# ParaChat

**ParaChat** is a security-first, open-source messaging system for people who are
genuinely at risk of eavesdropping or server compromise. The server is a dumb,
zero-trust encrypted relay: compromise or a full database dump yields ciphertext,
opaque mailbox IDs, sizes and timestamps — **not** plaintext, social graphs, group
membership, filenames, or keys.

> Status: **Day-1 architecture + core implementation.** No voice/video, no
> microphone, no camera access, no mobile apps, no billing. See `docs/`.

## Why it is different

- **Master identity + device keys.** A long-term Ed25519 master identity signs
  device keys. Humans verify fingerprints out of band.
- **Hourly rotating epoch keys.** A one-way hash chain derives short-lived epoch
  keys; leaking one hour does not leak the master or other epochs, and a clock
  mismatch is detected and reported (never rendered as gibberish).
- **Verified contacts only.** Adding by UID creates a *pending* contact. Normal
  chat and group participation require explicit in-person verification
  (fingerprint + short authentication string; QR is display/import only).
- **Sealed sender.** Deposits are encrypted to the recipient's device seal key.
  The relay cannot see who sent what.
- **Real AEAD everywhere.** No custom ciphers. Olm (double ratchet) for 1:1 and
  Megolm (sender keys) for groups, from the audited `vodozemac` crate.
- **Groups fail closed.** Members whose keys are not verified are shown as
  locked/unverified; their messages are not decrypted or displayed until
  verification completes.
- **Server-enforced retention.** The public relay has a Standard pool
  (7 days / 50 MB uploads) and a Premium pool (permanent / 1 GB) to protect its
  storage. Premium is assigned by the relay operator or relay Admin, never
  selected by the client. Self-hosted relays use one uniform, operator-defined
  limit set and have no Premium concept. No payment code.
- **Encrypted file transfer.** Attachments are encrypted with a random
  per-file key; only the recipient can decrypt them. The relay stores opaque
  ciphertext under a random attachment ID.
- **PIN policy and panic wipe.** Every launch requires the local PIN. The PIN
  must be rotated daily; missing a full grace period wipes local data on the
  next launch. A previously saved UID and recovery key restore the profile from
  an encrypted relay backup.

## Repository layout

```
crates/parachat-proto    wire types, canonical CBOR, validation, PoW
crates/parachat-crypto   epoch chain, bundles, sealed sender, SAS, Olm/Megolm
crates/parachat-store    passphrase-encrypted local state file
crates/parachat-server   zero-trust relay (public or self-hosted)
crates/parachat-client   client library + `parachat` CLI (Windows/Linux)
crates/parachat-gui      desktop GUI and relay launcher (egui)
crates/parachat-testkit  3-node integration harness
docs/                    architecture, protocol, threat model, self-host runbook
scripts/                 one-command GUI + relay launchers
assets/                  ParaChat dark/light SVG logos
config/                  example server and client configuration
deploy/                  systemd, nginx, Docker
```

## Desktop GUI

The GUI is a thin front-end over the same audited client library as the CLI.
Normal users connect to the ParaChat public relay by default:

```text
https://parachatrelay.tail1982df.ts.net
```

Set `PARACHAT_RELAY_URL`, or pass `--server`, to use a different relay. The
relay URL can also be selected directly on the open/create/restore screen; the
public relay is pre-filled, and a **Local relay** shortcut points at
`http://127.0.0.1:8080`. Opening an existing profile with a different URL
updates that profile's stored relay. The hostname above is the single
build-time default and must be updated when the production public relay moves.
See "Public relay over Tailscale Funnel" below.

The relay is the central server. Its SQLite database, encrypted message blobs
and encrypted attachments live on the relay host; they are not part of a normal
desktop install. On the public relay, Standard accounts keep messages and files
for 7 days; Premium (permanent / 1 GB uploads) is enabled by the relay operator
or relay Admin and cannot be selected by a client. A self-hosted relay instead
uses one uniform, operator-configured limit set (`tiers_enabled = false`, the
default) with no Premium concept.

Only local client data is stored on the user's machine, in the standard
application-data directory:

| Data | Default path |
| --- | --- |
| Encrypted client profiles (Windows) | `%LOCALAPPDATA%\ParaChat\profiles\<name>.pc` |
| Encrypted client profiles (Linux) | `$XDG_DATA_HOME/parachat/profiles/<name>.pc` |
| Encrypted client profiles (macOS) | `~/Library/Application Support/ParaChat/profiles/<name>.pc` |

Override the location with `PARACHAT_DATA_DIR` or `--data-dir`.

Build and launch the GUI:

```powershell
# Windows: double-click scripts\run-gui.cmd, or:
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\run-gui.ps1

# Linux/macOS:
./scripts/run-gui.sh
```

To run a local relay from this checkout instead of the public relay:

```powershell
scripts\run-gui.cmd -SelfHosted
```

```bash
./scripts/run-gui.sh --self-hosted
```

Or run the GUI directly against any relay:

```bash
cargo run -p parachat-gui -- --server https://relay.example.org
```

`--launch-server` starts `parachat-server` with `config/server.gui.toml`, waits
for it to become reachable, and stops it when the GUI exits. Self-hosted relay
data defaults to `data/parachat.db`, `data/blobs/`, and `data/pow.key` under the
relay working directory. Override the database and blob path with `--database`
and `--blob-dir`.

The GUI shows the UID, SAS and QR verification material, supports 1:1 and group
chat, encrypted file upload/save, daily PIN rotation, recovery backup/restore,
light/dark themes, and refuses to send to unverified contacts. It also has a
**Relay Admin** screen for the relay's Admin account (see below).

### Files

Both the CLI and GUI send files as encrypted attachments:

```bash
parachat --profile alice send-file <bob-uid> ./report.pdf --caption "Q3"
parachat --profile bob recv
parachat --profile bob save-file <attachment-id> ./downloads/
parachat --profile alice group send-file team ./photo.jpg
```

In the GUI, drag a file anywhere onto the window (or paste a path into the
file field) and press **Send file**. Paths pasted from Explorer's "Copy as
path" work with or without the surrounding quotes.

The file is encrypted locally with a fresh random key and XChaCha20-Poly1305.
The key, nonce, filename and MIME type travel only inside the end-to-end
encrypted payload. The relay stores the ciphertext under a random attachment ID.
On the public relay, Standard accounts may upload files up to 50 MB and keep
them for 7 days; Premium accounts may upload up to 1 GB without automatic
expiry. A self-hosted relay applies its own uniform upload, quota and retention
settings.

### Local PIN, panic wipe and recovery

- The local PIN/passphrase decrypts the profile on every launch.
- A PIN change is required once every 24 hours. The client keeps a 24-hour
  grace window; after 48 hours without a rotation, the next launch performs a
  panic wipe of that profile's local files.
- The relay Admin profile (`admin`) is exempt from rotation and keeps a single
  permanent PIN/password.
- On first creation, restore the generated recovery key from the Identity
  screen (or `parachat recovery show`). Save the UID and key offline.
- `parachat recovery publish` uploads an AEAD-encrypted copy of the local state
  to the relay; the relay sees only an opaque blob.
- After a wipe: `parachat recovery restore --uid <uid> --key <key> --server
  <relay>` (or "Restore from backup" in the GUI) recreates the profile and pulls
  the encrypted messages back locally.

### Linking another device or profile (multi-device)

One account (UID) can be used from several devices/profiles at once. Each
linked device gets its own device keys, mailbox, relay credential, Olm
account and PIN, but shares the account identity: verified contacts, group
membership/inbound keys, and the account recovery key carry over, and
senders fan out one encrypted copy per device. Messages either device sends
are carbon-copied to the account's other devices so they appear in the same
conversations everywhere, and history up to the moment of linking is
included in the link code. (Copies deposited only to another device's
mailbox before linking are not retroactively re-delivered; their text and
file keys are in the transferred history.)

To link a second device, generate a one-time link code on an existing
device and import it on the new one:

```bash
# On the existing device:
parachat --profile alice device export
# -> prints a PCL1-... code and a separate 64-hex link key; treat both as
#    secrets, use them once, then destroy them.

# On the new device (profile must not exist yet):
parachat --profile alice-phone device import --code-file link.txt --key <link-key>
```

In the GUI, use **Identity → Generate link code** on the existing device and
**Link another device** on the login screen of the new one. The code is
AEAD-encrypted under the link key, so neither half alone is useful; the
relay only accepts the new device when the request is signed with the
account master key carried in the encrypted payload.

Manage linked devices with:

```bash
parachat --profile alice device list
parachat --profile alice device unlink <device-id>   # e.g. a lost phone
```

Unlinking revokes that device's relay credential immediately and drops its
queued mail; other devices keep working. All clients of an account must run
a current build: publishing merges device records into the account bundle,
and older clients that publish single-device bundles are rejected by the
relay instead of erasing linked devices. The relay must also be upgraded
for device registration/listing endpoints.

Residual risk, honestly: every linked device holds the account master
secret (needed to re-sign the merged bundle), so compromising any one
device compromises the account. Revoking a device stops its relay
credential, but cannot erase keys already copied from it.

### Relay Admin

The public relay exposes an Admin account that is separate from ordinary user
UIDs. On first use, set its password; the relay stores only an Argon2id password
hash and 12-hour hashed session tokens. All tier changes are authenticated by
the relay, so a modified client cannot grant itself Premium. Self-hosted relays
have no storage tiers, and the relay rejects tier changes with a clear error.

From the GUI, open **Relay Admin**, enter the relay URL, set or enter the Admin
password, then paste a UID (or show your own UID as a QR) and enable Premium.
On a self-hosted relay the tier controls are hidden; the Admin screen only
lists accounts.
The equivalent CLI commands are:

```bash
parachat admin status  --relay http://127.0.0.1:8080
parachat admin setup   --relay http://127.0.0.1:8080   # prompts for password
parachat admin login   --relay http://127.0.0.1:8080   # prompts for password
parachat admin accounts
parachat admin set-tier <uid> --tier premium
```

The local operator command remains available for emergency use:
`parachat-server --config <config> set-tier <uid> --tier premium`.

The relay operator's own local profile should be named `admin`: that profile is
exempt from daily PIN rotation and keeps a single permanent PIN, while the relay
Admin password protects tier changes. The **Relay Admin** menu is only shown
for the profile named `admin` (case-insensitive); other profiles never see it.

## Public relay over Tailscale Funnel

The public relay on this machine is published with Tailscale Funnel, which
terminates HTTPS and forwards to the HTTP relay on `127.0.0.1:8080`.

Windows autostart uses a per-user logon task, or a Startup-folder script when
Task Scheduler is blocked (common on managed school/work PCs):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\install-autostart.ps1
```

If the task was installed, start it now with
`schtasks /run /tn ParaChatRelayFunnel`. Otherwise log off/on; the Startup
script `ParaChatRelayFunnel.cmd` runs the same `scripts/relay-funnel.ps1`.

`scripts/relay-funnel.ps1` starts the relay if needed and runs
`tailscale funnel --bg 8080`. The public URL is the node's DNS name,
`https://<machine>.<tailnet>.ts.net/`. Funnel requires HTTPS/MagicDNS to be
enabled in the Tailscale admin console and the `funnel` node attribute in the
tailnet policy. Logs are written to
`%LOCALAPPDATA%\ParaChatRelay\funnel.log`.

On a self-hosted Linux relay, use `deploy/tailscale/funnel.sh [port]` and the
optional `deploy/systemd/parachat-funnel.service`. Funnel is an alternative to
nginx/Caddy when the relay host is already on a tailnet; the relay itself stays
HTTP-only on loopback.

## Quick start (self-hosted, one machine)

```bash
cargo build --release

# terminal 1 — relay
./target/release/parachat-server --config config/server.selfhosted.toml

# terminal 2 — account A
export PARACHAT_PASSPHRASE='correct horse battery staple'
./target/release/parachat --profile alice init --server http://127.0.0.1:8080
./target/release/parachat --profile alice whoami

# terminal 3 — account B
./target/release/parachat --profile bob init --server http://127.0.0.1:8080
```

Without `--server`, the CLI and GUI use the public relay. Self-hosted relays use
one uniform limit set and have no storage tiers. Only the public relay enables
Standard/Premium; there, a new account starts on Standard and the operator can
upgrade it locally or through the relay Admin account:

```bash
./target/release/parachat-server \
    --config config/server.public.toml \
    set-tier <uid> --tier premium

# or, authenticated by the relay:
parachat admin setup --relay https://relay.example.org
parachat admin set-tier <uid> --tier premium
```

Then, on each machine:

```bash
parachat --profile alice contact add <bob-uid>
parachat --profile alice contact verify <bob-uid>     # compare the 16-hex SAS in person
parachat --profile alice contact verify <bob-uid> --confirm <SAS>
parachat --profile alice send <bob-uid> "hello"
parachat --profile bob recv

# Delete a contact and its local 1:1 history/file keys
parachat --profile alice contact remove <bob-uid>
```

Groups:

```bash
parachat --profile alice group create team <bob-uid> <carol-uid>
parachat --profile alice group list
parachat --profile alice group send team "hello team"
parachat --profile bob recv

# Leave a group and delete its local history (creator: delete the group)
parachat --profile bob group leave team
```

Deleting a contact or leaving a group is local-only and never notifies the
other side. The relay copy and the other people's profiles are unchanged. The
GUI shows both actions with an inline confirmation.

## Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

The integration tests start the real relay in-process on ephemeral ports and
cover 1:1, multi-sender groups, locked unverified messages, replay/tamper
rejection, bundle tampering, proxy-aware rate limiting, encrypted attachment
round-trips and limits, recovery restore, PIN rotation/panic wipe,
multi-device linking/fan-out/revocation, account-wide quotas, and
relay-authenticated Admin tier changes.

## Security notes

- The CLI and GUI never print unauthenticated plaintext. Authentication failures
  are hard errors; the client then diagnoses possible clock skew or key
  mismatch.
- The server never parses message bodies or file contents. It stores bounded
  opaque blobs and enforces tier limits, TTLs, quotas, PoW and rate limits.
- Use TLS. The relay speaks HTTP only and expects a reverse proxy (nginx,
  Caddy, or Tailscale Funnel) to terminate TLS. On a trusted LAN, Day-1 E2E
  encryption still protects content, but TLS is required to protect metadata
  from the network. Tailscale Funnel is the supported public path for this
  machine; `deploy/nginx` and `deploy/systemd` cover classic self-hosting.
- The relay Admin password protects tier changes only. It does not decrypt
  messages, files, recovery blobs or user identities.
- There is **no key escrow and no password reset** that can reveal identity.
  Losing the device means losing the identity; that is intentional.

See `SECURITY.md` for reporting and `docs/THREAT-MODEL.md` for residual risks.
