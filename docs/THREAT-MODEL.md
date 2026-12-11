# ParaChat Threat Model

## 1. Assets

1. Message plaintext and attachments.
2. Private keys (master, device, epoch, Olm/Megolm sessions).
3. Social graph (who talks to whom, group membership).
4. Identity (which human owns which UID).
5. Availability of the relay.

## 2. Adversaries

| Adversary | Capability |
|---|---|
| A1 Network observer | Reads/modifies/drops traffic on the path |
| A2 Malicious relay operator | Full read/write of server DB and disk; can lie, censor, replay, withhold |
| A3 Hostile account | Registers, sends arbitrary bytes, probes endpoints |
| A4 Stolen/unlocked device | Reads local state and live sessions |
| A5 In-person impostor | Substitutes keys during contact exchange |
| A6 Malicious group member | Was trusted, then removed or turned hostile |

## 3. What a full relay dump yields

| Yielded | Not yielded |
|---|---|
| Ciphertext blobs | Plaintext or attachments |
| Opaque mailbox IDs, message IDs | Sender identity (sealed sender) |
| Byte sizes (bucketed edges) | Filenames, MIME types, message types |
| Deposit/fetch timestamps | Group IDs or membership |
| Account fingerprints that registered a bundle | Human names / directory entries |
| Opaque attachment IDs and sizes | Attachment plaintext, filenames, MIME types, keys |
| Encrypted recovery blobs keyed by UID | Recovery keys or recovered plaintext |
| Account tier and registration time | Private keys, session keys |

The relay necessarily knows that *some* client deposited to *some* mailbox, and
when. It cannot link that deposit to an account from the stored bytes. A network
observer with TLS visibility or a global passive adversary can still do timing
correlation; see residual risks.

## 4. Attack-by-attack

### 4.1 Server compromise (A2)

- Confidentiality: ciphertext only. Olm/Megolm keys never leave endpoints.
- Integrity: bundles are master-signed; the relay cannot forge a device or a key
  change. It can withhold or serve stale bundles, which manifests as a
  verification/key-change failure, not silent acceptance.
- Replay: Olm counters plus a local message-ID set; replayed blobs fail or are
  ignored.
- Deletion: the operator can retain ciphertext. Old ciphertext becomes
  undecryptable once ratchet keys are deleted, but retention cannot be *proven*
  by the client. This is a documented residual risk.

### 4.2 MITM / key substitution (A1, A2, A5)

- Discovery is untrusted. Bundles carry a master signature and must hash to the
  UID; a substituted bundle cannot match the UID or the verified fingerprint.
- Normal chat requires explicit verification; an unverified contact is pending
  and cannot receive keys.
- SAS comparison binds both master keys; a one-sided substitution changes the
  code.
- Post-verification key change is a hard block.

### 4.3 Replay and tampering

- Every ciphertext is AEAD-authenticated (Olm/Megolm, plus sealed sender).
- Olm/Megolm counters reject repeated message keys.
- `msg_id` is unique per mailbox; duplicate deposits are idempotent.
- Tampered bodies fail authentication and are **not** acknowledged, so they
  cannot poison state or be displayed.
- Envelope AAD binds version, mailbox and message ID.

### 4.4 Clock skew

- Epoch keys and bundle attestations are time-bucketed.
- The client compares the authenticated `sent_at`/`epoch` with local time and
  warns when skew exceeds 2 minutes / 1 epoch.
- A wall-clock regression across restarts triggers a startup warning.
- Wrong keys cause a hard AEAD failure, never "gibberish" plaintext. The client
  reports a likely clock/key mismatch and quarantines the envelope for retry.

### 4.5 Injection, upload and path attacks

- No SQL string construction; only bound parameters.
- Bodies are opaque; the server validates only IDs, sizes and headers.
- File paths are `blobs/<validated-hex-mailbox>/<validated-hex-msg-id>.bin`.
- Upload limits are enforced while streaming; the transfer is aborted as soon
  as the tier limit is exceeded.
- Per-mailbox quota and per-IP/per-mailbox token buckets limit disk and CPU
  abuse. Registration and deposit require proof-of-work.
- Bundle bodies are size-capped and structurally validated.
- Attachments are stored as `attachments/<random-id>.bin`; the ID is random and
  not derived from the sender, recipient, filename or content. Attachment
  uploads are bounded by the tier limit and owner quota, and downloads are
  capped by the stored size.
- Recovery blobs use the same rule: bounded size, opaque bytes, keyed by the
  public UID only. The relay cannot verify or decrypt them.

### 4.6 Metadata leakage

- Sealed sender: no sender field in the stored envelope.
- No directory: UIDs are key fingerprints, not names.
- No group ID or membership on the relay.
- Size bucketing (256 B … 64 KiB multiples) reduces length fingerprints.
- Optional random client-side send jitter is a next step; timing correlation by
  a global observer remains a residual risk.
- Client IP logging is off by default and never combined with identities.

### 4.7 Device compromise (A4)

- An unlocked device exposes current plaintext and live keys. That is inherent
  to E2E messaging.
- At rest, state is Argon2id-derived and XChaCha20-Poly1305 encrypted; the
  passphrase is never stored. The PIN gate is checked before decryption.
- Daily rotation is enforced locally with a 24-hour grace window. Missing the
  full window wipes the profile's local files on the next launch; it does not
  contact the relay. The relay Admin profile is exempt.
- Recovery backup is an AEAD-encrypted full-state blob published to the relay
  and keyed by UID. The relay cannot decrypt it. Without the saved recovery
  key, it is useless; with it, whoever holds it can restore the identity.
- Ratchet keys are deleted as they advance, so future compromise does not
  retroactively decrypt past messages (forward secrecy), except where an
  application-level transcript is stored in the encrypted state (Day-1 stores
  received plaintext for history; this is a deliberate usability trade-off).
- Post-compromise security for groups is limited by Megolm; MLS is the planned
  upgrade.

### 4.8 Removed / hostile group member (A6)

- Membership change rotates the Megolm session; the removed member receives no
  new key and cannot read new messages.
- They retain keys for messages sent before removal. That is expected.

## 5. Residual risks (explicit)

1. **Traffic analysis / timing correlation** by a global or TLS-terminating
   observer. Mitigations reduce but do not eliminate this.
2. **Retention cannot be proven.** A malicious relay can keep ciphertext.
3. **Endpoint compromise** exposes current content and live keys.
4. **First-contact spam** is possible if the mailbox ID leaks; unverified
   messages are quarantined as requests and never auto-trusted. Rate limits and
   PoW bound abuse but do not eliminate it.
5. **OTK reuse window.** Bundles publish a pool of one-time keys; concurrent
   senders may pick the same one. Olm remains secure, but the one-time property
   is weakened until server-side claiming is added.
6. **DoS / censorship** by the relay is not solvable at this layer; self-hosting
   is the mitigation.
7. **Group post-compromise security** is limited by Megolm; MLS is future work.
8. **Offline PIN guessing.** A stolen encrypted profile can be attacked offline
   against the user's PIN. Argon2id raises the cost; short numeric PINs remain
   weak. A strong passphrase is the mitigation.
9. **Recovery key custody.** The relay backup is encrypted, but anyone with the
   UID and recovery key can restore the identity. There is no escrow and no
   password reset; losing the key means the local wipe is permanent.

## 6. Non-goals (Day-1)

Voice/video, microphone, camera capture, mobile apps, payments, federation,
plaintext account recovery, multi-device UX, and anonymity-network integration.
