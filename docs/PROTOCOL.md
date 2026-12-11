# ParaChat Wire Protocol v1

All request/response bodies are canonical CBOR unless marked JSON. All endpoints
enforce method, content-type and a hard body limit. Errors are JSON:
`{"error":"code","message":"human readable"}`.

Base path: `/v1`.

## 1. Identifiers

| Type | Size | Wire form |
|---|---|---|
| AccountId (UID) | 16 bytes | 32 lowercase hex chars |
| MailboxId | 16 bytes | 32 lowercase hex chars |
| DeviceId | 16 bytes | 32 lowercase hex chars |
| MsgId | 16 bytes | 32 lowercase hex chars |
| GroupId | 16 bytes | 32 lowercase hex chars |
| Key32 | 32 bytes | 64 lowercase hex chars |
| Sig64 | 64 bytes | 128 lowercase hex chars |

`AccountId = BLAKE3("ParaChat-account-v1" ‖ master_pub)[0..16]`.
`DeviceId = BLAKE3("ParaChat-device-v1" ‖ device_ed25519_pub)[0..16]`.

## 2. Proof of work

`POST /v1/pow` JSON `{"purpose":"register"|"deposit"}` →

```json
{ "challenge":"<32 hex>", "expires":1730000000, "difficulty":16, "mac":"<32 hex>" }
```

`mac = BLAKE3-keyed(server_secret, "ParaChat-pow-v1" ‖ purpose ‖ challenge ‖ expires ‖ difficulty)[0..16]`.
The client finds `nonce: u64` such that `BLAKE3(challenge ‖ nonce_le)[0..]` has
`difficulty` leading zero bits. Challenges are stateless and expire in 120 s.

## 3. Registration

`POST /v1/register` JSON:

```json
{
  "v":1,
  "account":"<uid>",
  "master_pub":"<hex32>",
  "mailbox":"<hex16>",
  "auth_hash":"<hex32>",
  "tier":"standard",
  "issued_at":1730000000,
  "sig":"<hex64>",
  "pow":{ "challenge":"...", "expires":0, "nonce":0, "mac":"..." }
}
```

TBS = `"ParaChat-register-v1" ‖ account ‖ master_pub ‖ mailbox ‖ auth_hash ‖ tier ‖ issued_at`.
`auth_hash = BLAKE3("ParaChat-auth-v1" ‖ auth_token)`.
Server checks PoW, timestamp (±5 min), `account == fingerprint(master_pub)`, and
the Ed25519 signature. `409` if account/mailbox exists. The `tier` field is
signed for forward compatibility but is not trusted: registration always
creates a Standard account. On the public relay, Premium is activated on the
relay host with `parachat-server set-tier <uid> --tier premium` or through the
authenticated Admin API. Self-hosted relays set `[limits] tiers_enabled =
false` and apply the same uniform limits to every account; their Admin API
rejects tier changes.

## 4. Bundles

`PUT /v1/bundle/:account` with `Authorization: Bearer <auth_token>`, body is
CBOR `AccountBundle` (max 256 KiB). The server checks that the path account
matches the bundle and that the bundle verifies. `GET /v1/bundle/:account`
returns the CBOR bytes.

```text
AccountBundle { v, account, master_pub, devices[], issued_at, sig_master }
DeviceBundle  { device_id, ed25519, curve25519, seal, mailbox, one_time_keys[],
                epoch, epoch_pub, issued_at, sig_device, sig_epoch }
Otk           { id: string, key: hex32 }
```

Clients **always** re-verify signatures and, for verified contacts, the pinned
master key. The relay is not trusted for correctness. A device bundle is only
accepted when `device.epoch` is within `[-1, +1]` of the local current epoch;
a stale or future bundle fails closed instead of silently authorizing
delivery under the wrong key.

## 5. Envelope and deposit

`POST /v1/deposit` with headers:

```
X-ParaChat-Mailbox: <hex16>
X-ParaChat-Msg-Id:  <hex16>
X-ParaChat-Pow-Challenge: <hex16>
X-ParaChat-Pow-Expires:   <unix seconds>
X-ParaChat-Pow-Nonce:     <u64>
X-ParaChat-Pow-Mac:       <hex16>
Content-Type: application/octet-stream
```

Body = padded sealed blob (max tier upload). The server streams it to disk,
aborts if the limit is exceeded, deduplicates on `(mailbox, msg_id)`, and sets
`expires_at` from the mailbox tier. Response JSON `{"stored":true|false}`.

## 6. Inbox and fetch

`GET /v1/inbox` with `Authorization: Bearer <auth_token>` →

```json
{ "items": [ { "msg_id":"<hex16>", "size": 512, "created_at": 1730000000 } ] }
```

`GET /v1/object/:msg_id` returns the raw blob. `POST /v1/ack` JSON
`{"msg_ids":["<hex16>", ...]}` deletes acknowledged blobs immediately.

`Authorization` token is the account's random 32-byte token; the server stores
only its BLAKE3 hash.

## 7. Sealed body

```text
"PCS1" ‖ eph_pub(32) ‖ nonce(24) ‖ XChaCha20-Poly1305 ciphertext
```

Key: `HKDF-SHA256(X25519(eph, recipient_seal), salt="ParaChat-seal-v1",
info=recipient_seal_pub ‖ eph_pub)`.
AAD: `"ParaChat-envelope-v1" ‖ v ‖ mailbox ‖ msg_id`.
Plaintext: CBOR `SealedInner`.

```text
SealedInner {
  v, sender_account, sender_device, sender_curve, sender_ed,
  olm_type: 0|1, olm_ciphertext: base64 string
}
```

## 8. Inner payload

CBOR `Payload { v, sent_at, epoch, kind }`; `kind` is one of:

```text
Text        { text }
File        { file: FileMeta, caption }
GroupText   { group, megolm: bytes }
GroupKey    { group, name, session_id, session_key, members[] }
VerifyRequest  { nonce }
VerifyResponse { nonce, accept }
```

`FileMeta` carries the random attachment ID, filename, MIME type, plaintext
size and a random 32-byte file key plus 24-byte nonce. All of these fields are
inside the E2E payload; the relay sees none of them.

```text
FileMeta { attachment: MsgId, name, mime, size, key: Key32, nonce: hex(24) }
```

The payload is Olm-encrypted (1:1 target) or, for `GroupText`, contains a Megolm
ciphertext and is Olm-wrapped per recipient device.

## 9. Padding

Plaintext is padded before sealing using ISO/IEC 7816-4 (`0x80` then zeros) to
the next bucket: 256, 512, 1 KiB, 2 KiB, 4 KiB, 8 KiB, 16 KiB, 32 KiB, 64 KiB,
then multiples of 64 KiB. The receiver validates and strips padding after AEAD
authentication.

## 10. Errors

| Status | Code | Meaning |
|---|---|---|
| 400 | `bad_request` | malformed schema, ID, or size |
| 401 | `unauthorized` | missing/invalid token |
| 403 | `forbidden` | token does not own the resource |
| 404 | `not_found` | unknown account/object |
| 409 | `conflict` | duplicate registration |
| 413 | `too_large` | tier limit exceeded |
| 429 | `rate_limited` | token bucket empty |
| 500 | `internal` | never contains secrets |

The client treats any non-2xx as a failed operation and never advances local
ratchet state on failure.

## 11. Attachments, recovery and Admin

### 11.1 Attachments

`POST /v1/attachment` with account `Authorization: Bearer <auth_token>`,
`Content-Type: application/octet-stream`, body = XChaCha20-Poly1305 ciphertext
(key and nonce live in `FileMeta`). The server enforces the upload limit and
owner quota while streaming, stores `attachments/<random-id>.bin`, and returns
`{"attachment":"<hex16>"}`. `GET /v1/attachment/:id` returns the ciphertext
(bytes) with the same ownership check; expired attachments return `404`.

### 11.2 Recovery backup

`PUT /v1/recovery/:account` with the account token replaces the caller's
encrypted backup:

```text
"PCRV1" ‖ nonce(24) ‖ XChaCha20-Poly1305(ciphertext)
```

AAD is `"ParaChat-recovery-v1" ‖ account`. The key is derived from a random
32-byte recovery key shown to the user; it never reaches the relay.
`GET /v1/recovery/:account` is public (keyed by the public UID) and returns the
opaque blob. Restore requires the same UID and recovery key locally.

### 11.3 Relay Admin

`GET /v1/admin/status` → `{"initialized":bool}`.
`POST /v1/admin/setup` / `POST /v1/admin/login` JSON `{"password":...}` → a
12-hour bearer token. Setup is accepted only once. An Argon2id password hash and
hashed session tokens are stored server-side.

Authenticated endpoints:

```text
GET  /v1/admin/accounts       -> { accounts: [{ uid, tier, created_at }] }
POST /v1/admin/tier           { uid, tier } -> { updated: bool }
```

Tier changes affect only relay enforcement (retention/upload/quota). The Admin
password cannot decrypt any user content, attachment or recovery blob.
