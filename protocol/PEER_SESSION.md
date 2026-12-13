# Authenticated peer-session reference v2

Status: shared Kotlin protocol core, native Android handshake manager, durable native replay/clock state, and typed Expo API are implemented and CI compilation is pending/being validated. Nearby connection lifecycle integration and physical-device validation are not complete.

Ed25519 authenticates the handshake transcript. Fresh X25519 ephemeral key pairs derive session traffic keys. The Ed25519 signing key is never used for key agreement.

## Required caller dependencies

Both peers must supply an Ed25519 identity signer/verifier, a fail-closed campus author-trust policy, an atomic replay guard, and a `HandshakeTimePolicy` backed by a caller-owned rollback-aware epoch clock. There is no system-clock default. A valid signature proves control of a key, not campus enrollment.

## Freshness policy

The initiator captures `createdAtEpochMs` when creating its hello. The timestamp is signed and encoded in the hello frame. The responder validates freshness before signature verification, again immediately before replay-state consumption, and the initiator rechecks it before completing the handshake.

- Maximum hello age: 120,000 ms (inclusive).
- Maximum future clock skew: 30,000 ms (inclusive).
- The reference in-memory replay guard defaults to 151,000 ms, covering maximum age plus future skew and a one-second margin. Android uses a durable encrypted replay store with the same retention contract.

Every replay guard exposes its guaranteed `retentionMillis`. The responder rejects a guard whose declared retention is shorter than the active time policy's maximum age plus future skew plus a one-second margin, before consuming replay state. If the freshness window is customized, the replay guard must declare a matching retention period. Implementations must not overstate their guarantee. The JVM reference in-memory guard is process-local and does not survive process death. Android's native guard persists replay claims in an AES-GCM-encrypted AtomicFile protected by an Android Keystore key. It retains claims for the configured freshness window, persists the last observed epoch, rejects clock rollback, and fails closed when its bounded 8,192-entry capacity is full. The native clock persists the greatest observed system epoch across ordinary restarts/reboots. This detects rollback relative to the persisted value; it is not a trusted UTC source, cannot defend against privileged restoration of app data and Keystore state together, and a malicious forward clock jump can cause fail-closed lockout.

## Handshake wire framing

All integers are big-endian. The v2 layout:

| Field | Hello | Response |
|---|---:|---:|
| Magic (VGH2) | 4 bytes | 4 bytes |
| Frame type | 1 | 2 |
| Version | 4 bytes | 4 bytes |
| Creation timestamp | 8 bytes | — |
| Session ID | 16 bytes | 16 bytes |
| Initiator nonce | 32 bytes | 32 bytes |
| Responder nonce | — | 32 bytes |
| X25519 ephemeral SPKI | 44 bytes | 44 bytes |
| Ed25519 identity SPKI | 44 bytes | 44 bytes |
| Ed25519 signature | 64 bytes | 64 bytes |

The v2 wire format and signature domains are incompatible with v1. The codec rejects wrong frame types, unsupported versions, malformed keys, invalid fixed field lengths, and trailing bytes. Frames are bounded by the 24 KiB Nearby payload ceiling.

## Signed transcript and traffic keys

The initiator signature covers length-framed `VANGUARD_PEER_HELLO_V2`, version, creation timestamp, session ID, initiator nonce, initiator ephemeral SPKI, and initiator identity SPKI.

The responder signature covers `VANGUARD_PEER_RESPONSE_V2`, the complete signed initiator hello, version, session ID, both nonces, responder ephemeral SPKI, and responder identity SPKI.

Both peers perform X25519 and derive 104 bytes with HKDF-SHA-256. The transcript hash is the salt and `VANGUARD_PEER_TRAFFIC_KEYS_V2` is the info string. The output contains independent 32-byte directional AES-256 keys, 4-byte nonce prefixes, and a separate 32-byte key-confirmation key.

Encrypted packets contain a 1-byte version, 8-byte sequence, and AES-GCM ciphertext/tag. Nonces combine the direction-specific prefix with the sequence. Associated data binds transcript hash, direction, and sequence. Receivers accept only the exact next sequence; failed authentication does not consume a sequence. Maximum encrypted packet size is 24 KiB.

Before application traffic is enabled, peers complete a three-message transcript-bound HMAC-SHA-256 key-confirmation exchange: initiator proof, responder proof, and initiator acknowledgement. The initiator becomes confirmed after validating the responder proof; the responder becomes confirmed only after validating the final acknowledgement. Encryption and decryption are rejected before local confirmation. Invalid confirmation closes the session.\n\nSecret arrays are cleared best-effort after use and on session close. Provider-owned copies may remain until garbage collection; this is not hardware-isolated secret storage.

## Android provider integration

The shared protocol-core Kotlin sources are compiled into the Android identity module. The handshake API accepts an explicitly supplied JCA Provider for Ed25519/X25519 key parsing, X25519 key generation, and key agreement. Android supplies Bouncy Castle directly; no process-global provider registration is performed. The Android path avoids java.util.Base64 and resolves NamedParameterSpec reflectively only for the JDK-default provider path, keeping the injected-provider path compatible with the module's API 23 floor.

The native identity module exposes byte-oriented Ed25519 signing and verification. JavaScript passes opaque bytes as canonical unpadded base64url; the native signer decodes them and signs the original bytes without UTF-8 conversion. Private key material remains inside the native module.

The Android identity module now also contains native adapters for the shared protocol's `IdentitySigner` and `IdentityVerifier` interfaces. The signer captures the local SPKI public key, returns defensive copies, and refuses to sign if the persisted identity changes between adapter creation and signing. Signing and verification use the module's explicit Bouncy Castle provider. These adapters are internal Kotlin composition components; no JavaScript-controlled trust boolean or private-key export is introduced.

These are compatibility and compilation steps, not proof of Android cryptographic provider compatibility on physical devices. The app does not yet invoke the shared handshake protocol or bind its resulting session to Nearby.

## Implemented

- Ed25519-authenticated v2 transcript and fixed-width binary codec.
- Signed creation timestamp and expiry/future-skew checks on both peers.
- Caller-injected monotonicity-checking time policy.
- Replay-guard retention is an explicit contract and checked against the active freshness window before replay claims.
- Fresh X25519, HKDF-SHA-256, directional AES-256-GCM.\n- Three-message mutual key confirmation before application packet encryption/decryption.
- Strict packet sequencing and bounded process-local replay guard.
- JVM tests for freshness boundaries, clock rollback, timestamp tampering, framing, trust rejection, replay, tampering, and payload limits.

## Not implemented

- Native Android handshake/session manager that composes the identity signer, provider, native author registry, durable replay guard, and clock.\n- Nearby connection lifecycle integration.
- Android provider/device compatibility validation on the minimum and current supported Android versions.
- Nearby connection lifecycle integration.
- Durable handshake replay state or rollback-resistant time anchor across process restarts.
- Handshake cancellation/timeouts and rekey policy.
- Message storage, receipts, direct-message UI, or iOS crypto/transport adapter.

Until native integration and physical-device tests pass, the running app relies only on Google Play services Nearby link encryption. Do not claim Vanguard currently provides end-to-end encrypted peer messaging.
