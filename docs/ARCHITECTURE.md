# ParaChat Architecture (Day-1)

Status: implemented core, pre-release. This document describes the shipped
architecture and the parts deliberately deferred.

## 1. Goals and invariants

Primary goal: **anyone who accesses or dumps the relay gets nothing sensitive**.
The relay is a zero-trust, dumb encrypted blob relay, never a key server and
never an identity authority.

Invariants enforced by the code:

| # | Invariant |
|---|---|
| I1 | The relay never possesses a private key and never parses a message body. |
| I2 | Trust is anchored only by out-of-band verification (fingerprint + SAS / QR). |
| I3 | An unverified identity never receives normal chat or group keys. |
| I4 | No custom ciphers or hand-rolled ratchets. Olm/Megolm via `vodozemac`; AEAD via `chacha20poly1305`. |
| I5 | A key change after verification is a hard stop. |
| I6 | Authentication failure is a hard error; unauthenticated plaintext is never displayed. |
| I7 | Every server input is bounded, schema-checked and rate-limited. |

## 2. Component diagram

```
┌────────────────────────┐        HTTP / CBOR         ┌────────────────────────┐
│  parachat-gui / CLI    │  ───────────────────────▶  │  parachat-server       │
│  ├─ identity/epochs    │                            │  ├─ axum routes        │
│  ├─ Olm / Megolm       │  ◀───────────────────────  │  ├─ SQLite metadata    │
│  ├─ sealed sender      │        opaque blobs        │  ├─ blob files         │
│  ├─ encrypted state    │                            │  ├─ TTL / quota / PoW  │
│  └─ QR / SAS           │                            │  └─ rate limiting      │
└────────────────────────┘                            └────────────────────────┘
             │                                                    │
             │  no private key, no plaintext, no sender identity   │
             └──────────── trust anchored on the endpoints ───────┘
```

The relay speaks HTTP only; TLS is terminated by nginx/Caddy in front of it.

## 3. Repository layout

```
crates/parachat-proto    IDs, envelope, bundles, payloads, PoW, tiers, padding
crates/parachat-crypto   master/device keys, epoch chain, bundle signing,
                         sealed sender, SAS, Olm/Megolm helpers
crates/parachat-store    passphrase-encrypted local state (Argon2id + XChaCha20)
crates/parachat-server   relay, storage, limits, sweeper
crates/parachat-client   client library + `parachat` CLI
crates/parachat-gui      desktop GUI + local relay launcher
crates/parachat-testkit  3-node integration harness
```

## 4. Identity and key model

| Key | Algorithm | Lifetime | Purpose |
|---|---|---|---|
| Master identity | Ed25519 (sign) | Account | Fingerprint humans verify; signs devices and epoch attestations |
| Device signing | Ed25519 | Device | Signs device bundle |
| Device seal | X25519 | Device | Sealed-sender encryption to this device |
| Device Olm | Curve25519 | Device | Olm identity key (triple DH) |
| Epoch key | Ed25519 from hash chain | 1 hour | Attests current prekey bundle; clock canary |
| Olm session | Curve25519 + AES-256-CBC/HMAC | Session | 1:1 double ratchet |
| Megolm session | Ed25519 + AES-256-CBC/HMAC | Membership epoch | Group sender key |

**UID** = `hex(BLAKE3("ParaChat-account-v1" ‖ master_pub)[0..16])`, 32 hex
characters. It is self-certifying: there is no `name → key` directory on the
server, so there is no directory to poison or enumerate. Human names are local
aliases.

### 4.1 Hourly epoch chain

```
seed[0]   = HKDF-SHA256(master_secret, "ParaChat-epoch-chain-v1", account_id)
seed[n+1] = BLAKE3(seed[n])                  # one-way
epoch_key = Ed25519::from_bytes(HKDF(seed[n], "ParaChat-epoch-key"))
```

Only the current seed is persisted; advancing to the next epoch hashes and then
overwrites it. A leaked epoch key reveals neither the master nor any other
epoch. A master compromise reveals *future* epochs but not past epochs whose
seeds were erased. Epoch keys do **not** provide message forward secrecy — the
Olm/Megolm ratchets do.

Each device bundle carries `epoch`, `epoch_pub`, an epoch signature and a
master signature. Clients reject bundles outside a ±1 epoch window and report a
clock-skew warning.

### 4.2 Verification

- Fingerprint: 32-hex UID shown by both devices.
- SAS: `BLAKE3("ParaChat-SAS-v1" ‖ sorted(account ‖ master_pub) pairs)`, first
  8 bytes rendered as `XXXX-XXXX-XXXX-XXXX` (64 bits). Both sides must see the
  same code and explicitly confirm.
- QR: `parachat://verify/v1?uid=<uid>&master=<hex>`. QR is **display** and
  **still-image import** only; there is no camera API. Importing a QR pins the
  master key only if the fetched bundle matches it.
- Key change after verification is a red block; the client refuses to send or
  accept until re-verified.

## 5. Message path

### 5.1 Outer envelope (what the relay sees)

```
Envelope { v, mailbox: 16 bytes, msg_id: 16 bytes, body: opaque bytes }
AAD = "ParaChat-envelope-v1" ‖ v ‖ mailbox ‖ msg_id
```

The body is padded to a size bucket. The relay also sees arrival/fetch time,
tier and byte size. It does not see sender identity, message type, group ID, or
filename.

### 5.2 Sealed sender

The sender encrypts a `SealedInner` to the recipient device's X25519 seal key:

```
eph        = random X25519
shared     = X25519(eph, recipient_seal_pub)
key        = HKDF-SHA256(shared, "ParaChat-seal-v1", recipient_seal_pub ‖ eph_pub)
body       = "PCS1" ‖ eph_pub ‖ nonce24 ‖ XChaCha20-Poly1305(key, aad=envelope AAD)
SealedInner{ sender_account, sender_device, sender_olm_curve, sender_olm_ed,
             olm_type, olm_ciphertext }
```

Only the recipient can open this layer. The relay never learns the sender from
the stored bytes. Sender authenticity is established by Olm's triple DH; an
injected blob simply fails to decrypt and is dropped (never acknowledged).

### 5.3 Inner payload

```
Payload { v, sent_at, epoch, kind }
kind = Text{ text }
     | GroupText{ group, megolm }
     | GroupKey{ group, name, session_id, session_key, members }
     | VerifyRequest{ nonce } | VerifyResponse{ nonce, accept }
```

`sent_at` and `epoch` are inside the authenticated ciphertext, so a network
attacker cannot forge them. Clients warn when the peer timestamp differs by more
than two minutes or the epoch differs by more than one hour.

### 5.4 1:1

Olm double ratchet per (sender device, recipient device). A new session uses the
recipient's Olm curve key and a one-time key from the signed bundle. Every
message is AEAD-authenticated; counters reject replay. Sessions are persisted
encrypted at rest.

### 5.5 Groups

A group is a local membership list plus a Megolm sender session. The group ID
never reaches the relay. The sender key is distributed over Olm only to verified
devices of verified members. On membership change a fresh Megolm session is
created and redistributed; removed members receive nothing new.

Unverified members:

- they are not given the group key, so they cannot read or write;
- other members see `unverified` next to their name;
- ciphertext arriving from an unverified sender is buffered and shown as
  `locked`; it is applied only after verification, never displayed before.

## 6. Relay design

- **Storage:** SQLite (WAL) with parameterized queries via `sqlx`; large bodies
  are streamed to files under `blobs/<mailbox>/<msg_id>.bin` with both IDs
  validated as 32-hex (no path traversal).
- **Accounts:** `account_fp`, `master_pub`, `mailbox`, `auth_hash`, `tier`.
  The bearer token is random; only its BLAKE3 hash is stored.
- **Registration:** Ed25519-signed request + proof-of-work. Account fingerprint
  must equal `BLAKE3(master_pub)`.
- **Deposit:** anonymous (sealed sender), proof-of-work, per-mailbox and per-IP
  token buckets, hard size cap from the tier, per-mailbox quota.
- **Retention:** `expires_at` is computed server-side at deposit from the tier;
  a sweeper deletes expired rows and files every 30 seconds.
- **Acknowledgement:** a recipient explicitly acks successfully processed
  message IDs; the row and file are deleted immediately.
- **Attachments:** opaque ciphertext under `attachments/<random-id>.bin`; the
  upload is capped by the tier and owner quota. The relay never receives the
  file key, filename or MIME type.
- **Recovery:** an AEAD-encrypted full-state blob keyed by the public UID.
  Uploading/overwriting requires the account token; fetching is public but
  useless without the recovery key.
- **Relay Admin:** a singleton Argon2id password hash plus hashed 12-hour
  session tokens; only tier changes. It cannot read message bodies, attachments
  or recovery blobs.
- **Logs:** no body/path content; mailbox IDs truncated; client IP logging is
  off by default.

## 7. Local security

- State file: Argon2id (19 MiB, t=2, p=1) → XChaCha20-Poly1305; atomic replace
  with a `.bak`; exclusive file lock; secrets zeroized where practical.
- **PIN gate:** the local PIN decrypts the profile on every launch. A separate
  unencrypted lock file tracks `last_changed_at` and failed attempts. The PIN
  must rotate every 24 hours; after a further 24-hour grace the next launch
  wipes the profile's local files before attempting decryption.
- **Recovery:** a random 32-byte recovery key encrypts a full-state backup
  published to the relay. Restoring needs the saved UID and key; the relay sees
  only an encrypted blob.
- No key escrow. No password reset that reveals identity.
- The CLI and GUI never enable debug logging of secrets.

## 8. Deliberate Day-1 limits

- One device per account in the shipped client UX; the protocol and bundles are
  multi-device ready.
- Group messages are Olm-wrapped per recipient device (O(N) fan-out). Megolm
  provides the group ratchet.
- OTKs are randomized from a 64-key pool and republished after use/epoch change;
  atomic server-side OTK claiming is a documented next step.
- No federation. Public and self-hosted relays are independent.
- No voice/video, microphone, camera, mobile, or billing.
