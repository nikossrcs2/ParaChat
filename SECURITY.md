# Security Policy

ParaChat is a security product. Please treat vulnerabilities accordingly.

## Reporting

- **Do not open a public issue for a vulnerability.**
- Email: `business.nikossrcs@outlook.com` 
- Include: affected version/commit, platform, steps, impact, and whether the
  issue affects the relay, the client, or the protocol.
- We aim to acknowledge within 72 hours and to publish a coordinated fix.

## Scope

In scope: protocol design, the relay, the client, local storage, verification
flow, key handling, metadata leakage, and denial-of-service boundaries.

Out of scope for Day-1: missing features explicitly listed as non-goals
(voice/video, camera/microphone, mobile, billing), and attacks that require
full control of an unlocked endpoint.

## Design rules (non-negotiable)

1. No private key ever leaves the endpoint, and no key escrow.
2. The relay never decrypts and never parses message bodies.
3. No unauthenticated plaintext is ever displayed.
4. No custom ciphers or hand-rolled ratchets; only vetted primitives.
5. Unverified keys are never trusted for normal chat.
6. Key changes after verification are a hard stop.
7. Server input is bounded, schema-validated, and rate-limited.

## Supported versions

Day-1 is pre-release (`0.1.x`). Only the latest commit is supported.
