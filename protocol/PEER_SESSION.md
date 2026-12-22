# Authenticated peer-session reference v2

Status: shared Kotlin protocol core, native Android handshake manager, native durable replay guard, persisted rollback-detecting clock, typed Expo API, raw Android Bluetooth Classic/Wi-Fi Direct transports, and a standalone Rust v2 session-core mirror are implemented. Kotlin and Rust both pass the same deterministic v2 handshake/key-schedule/packet interoperability fixture. The Rust crate is not linked into Android or Expo. The radio transports are not yet wired to the handshake manager; physical-device validation remains incomplete.

Ed25519 authenticates the handshake transcript. Fresh X25519 ephemeral key pairs derive session traffic keys. The Ed25519 signing key is never used for key agreement. A valid signature proves control of a key, not campus enrollment.

## Required trust and time inputs

Both peers require an Ed25519 identity signer/verifier, a fail-closed campus author-trust policy, an atomic replay guard, and a `HandshakeTimePolicy`. The JVM reference protocol requires callers to provide the clock and replay guard explicitly.

The Android manager composes the native identity signer/verifier, build-time pinned campus registry key, native author-trust policy, durable replay guard, and native clock. JavaScript cannot provide a trusted boolean, a signer, private-key bytes, or traffic keys.

## Freshness and replay policy

The initiator captures `createdAtEpochMs` when creating its hello. The timestamp is signed and encoded in the hello frame. The responder validates freshness before signature verification, again immediately before replay-state consumption, and the initiator rechecks it before completing the handshake.

- Maximum hello age: 120,000 ms (inclusive).
- Maximum future clock skew: 30,000 ms (inclusive).
- Minimum replay retention: 151,000 ms, covering maximum age plus future skew and a one-second margin.
- Native replay capacity: 8,192 unexpired claims. Full capacity fails closed.
- Native pending handshake capacity: 64.
- Native active session capacity: 256.
- Native pending handshake timeout: 30 seconds, enforced with Android elapsed realtime and explicit cancellation/teardown cleanup.

Every replay guard exposes its guaranteed `retentionMillis`. The responder rejects a guard whose declared retention is shorter than the active time policy's maximum age plus future skew plus a one-second margin, before consuming replay state.

The JVM reference in-memory guard is process-local. Android persists replay claims in an AES-GCM-encrypted AtomicFile protected by an Android Keystore key. Claims expire against the caller's epoch clock, and the last accepted epoch is persisted so rollback fails closed across ordinary process restarts. The native clock also persists the greatest observed system epoch across ordinary restarts/reboots.

This is rollback detection, not a trusted UTC source. It cannot defend against privileged restoration of app data and Keystore state together. A malicious forward clock jump can cause a fail-closed lockout. There is no hardware-backed trusted time anchor.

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

Before application traffic is enabled, peers complete a three-message transcript-bound HMAC-SHA-256 key-confirmation exchange: initiator proof, responder proof, and initiator acknowledgement. The protocol session rejects encryption/decryption before local confirmation. Invalid confirmation closes the session.

The native manager adds a transport-delivery gate: the initiator manager does not expose an active session until the Nearby transport reports successful delivery of the final acknowledgement and the app calls `markConfirmationSent`. The responder manager becomes active only after verifying that acknowledgement. The eventual transport integration must wire this call exclusively to a verified transport-delivery acknowledgement. A local RFCOMM/TCP write or stream flush is not proof of remote receipt.

Secret arrays are cleared best-effort after use and on session close. Provider-owned copies may remain until garbage collection; this is not hardware-isolated secret storage.

## Rust session-core mirror

The `crates/vanguard-session` Rust library now mirrors the v2 handshake and packet-state-machine contract. It implements the fixed-width `VGH2` hello/response frames, the same domain-separated and length-framed Ed25519 transcript messages, ephemeral X25519 agreement, HKDF-SHA-256 key schedule, directional AES-256-GCM packet protection, three-message HMAC key confirmation, strict sequence handling, and caller-injected trust/time/replay interfaces.

The Rust crate deliberately does not own Android Keystore identity custody, durable replay persistence, a rollback-resistant persisted clock, radio lifecycle, or a transport-delivery acknowledgement. Its included replay guard is process-local and in-memory. The host integration must retain the native manager's separate final-acknowledgement delivery gate: do not expose the initiator's session to application traffic merely because the Rust protocol object has generated the acknowledgement; promote it only after the transport reports verified delivery. A local socket write or flush is not proof of remote receipt.

Both Rust and Kotlin protocol test suites now consume protocol/test-vectors/peer-session-v2.properties. The fixture verifies fixed-width hello/response frames, both Ed25519 transcript signatures, X25519 shared-secret agreement, the complete HKDF output, all three confirmation MACs, and deterministic AES-GCM packets in both directions. Its fixed ephemeral private keys are test-only and must never be reused in a deployed application. The Kotlin/JVM and native Android implementations remain the active production reference until the Rust library is linked and exercised through the real Android transport.

## Android provider and identity integration

The shared protocol-core Kotlin sources are compiled into the Android identity module. The handshake API accepts an explicitly supplied JCA Provider for Ed25519/X25519 key parsing, X25519 key generation, and key agreement. Android supplies Bouncy Castle directly; no process-global provider registration is performed. The Android path avoids `java.util.Base64` and resolves `NamedParameterSpec` reflectively only for the JDK-default provider path, keeping the injected-provider path compatible with the module's API 23 floor.

The native identity module exposes byte-oriented Ed25519 signing and verification. JavaScript passes opaque bytes as canonical unpadded base64url; the native signer decodes them and signs the original bytes without UTF-8 conversion. Private key material remains inside the native module. The signer captures the local SPKI public key, returns defensive copies, and refuses to sign if the persisted identity changes between adapter creation and signing.

## Native manager API and lifecycle

The typed `VanguardPeerSessions` Expo API exposes:

1. Configure a campus ID and maximum registry snapshot age. The server Ed25519 public key is a native build-time pin; an empty pin fails closed.
2. Install a server-signed author registry snapshot. Native code verifies and persists it before it can authorize a peer.
3. Begin an initiator handshake or accept a received hello.
4. Exchange the response and three key-confirmation messages using opaque native handles and base64url wire frames.
5. Promote the initiator session only after final acknowledgement delivery is confirmed; promote the responder after validating the acknowledgement.
6. Encrypt and decrypt bounded binary application packets without exposing traffic keys.
7. Cancel a pending handshake or close all native sessions.

The manager enforces state-specific calls, 30-second pending deadlines, bounded pending/active counts, and cleanup on cancellation, timeout, identity deletion, reconfiguration, and module destruction. It is not yet connected to the Nearby module, so the app must not treat this API's presence as proof that nearby peers are authenticated.

## Implemented

- Ed25519-authenticated v2 transcript and fixed-width binary codec in Kotlin, with a standalone Rust mirror in `crates/vanguard-session`.
- Signed creation timestamp and expiry/future-skew checks on both peers.
- Fresh X25519, HKDF-SHA-256, directional AES-256-GCM.
- Three-message mutual transcript key confirmation.
- Strict per-direction packet sequencing and bounded packet framing.
- Native pinned-key campus registry verification and fail-closed author policy.
- Encrypted monotonic registry sequence/equivocation persistence.
- Encrypted durable replay claims and persisted rollback-detecting epoch clock.
- Native Android handshake manager, timeout/cancel cleanup, and typed Expo API.
- JVM tests for freshness boundaries, clock rollback, timestamp tampering, framing, trust rejection, replay, tampering, and payload limits.
- Android instrumentation tests cover encrypted clock persistence across reconstruction, clock rollback rejection, replay-claim persistence, replay expiry, and fail-closed replay capacity; the CI workflow runs them on an API 35 emulator.

## Not implemented or not yet validated

- Android Nearby, Bluetooth Classic, and Wi-Fi Direct connection lifecycle integration, authenticated-session binding, and verified final-confirmation delivery semantics. The shared deterministic Kotlin/Rust vector now passes. The raw Bluetooth/Wi-Fi Direct transports are documented in [RADIO_TRANSPORTS.md](RADIO_TRANSPORTS.md).
- Android provider/device compatibility validation on API 23 and current physical Android devices; Rust Android ABI linkage is not implemented.
- Two-physical-device handshake, key confirmation, packet exchange, reconnect, and disconnect tests.
- Rekey policy, message storage, receipts, direct-message UI, or iOS crypto/transport adapter.
- Server-side enrollment, registry issuance, key rotation/revocation, and snapshot distribution.

Until the authenticated session manager is integrated with each transport and physical-device tests pass, do not claim Vanguard provides end-to-end encrypted peer messaging. Bluetooth secure RFCOMM pairing is link security only; the Wi-Fi Direct TCP socket is not encrypted by the transport module. The new radio adapter must not carry sensitive application traffic yet.
