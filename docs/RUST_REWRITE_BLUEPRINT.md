# Vanguard Rust re-architecture blueprint

Status: audit and migration plan; implementation is incremental on `feat/rust-core`.
Scope: the current repository at the time of this audit. This document does not claim that the proposed Rust components are already integrated or production-ready.

## 1. Executive architecture decision

Vanguard is an Android-first, local-first mesh identity and communication application. Its critical path is not a single compute-heavy service: it crosses React Native orchestration, Android radio APIs, cryptographic identity, bounded packet framing, local persistence, and eventually an authoritative sync service.

The correct target is a **Rust protocol and security core behind narrow native adapters**, not a wholesale conversion of every file to Rust. Rust should own deterministic, platform-independent protocol logic and bounded binary processing. Android and iOS must retain ownership of their OS APIs, permission flows, lifecycle, and protected key custody. React Native remains the product UI and application composition layer unless measured evidence later justifies a separate Rust-powered interface.

The Rust workspace now contains five deliberately narrow crates. `crates/vanguard-protocol` implements protocol-v1 event encoding, canonical payload JSON, event identifiers, signing and verification. `crates/vanguard-wire` implements the bounded length-prefixed radio frame codec. `crates/vanguard-trust` verifies the signed campus author-registry v1 snapshot and evaluates in-memory monotonic sequence/equivocation state. `crates/vanguard-session` implements the v2 authenticated ephemeral peer-session state machine, including transcript signatures, X25519, HKDF, directional AES-GCM and mutual key confirmation. The four protocol/security crates are standalone Rust libraries; the fifth crate, vanguard-ffi, packages protocol, wire, trust and authenticated peer-session operations behind a versioned C ABI. Its opaque session handles now pass a deterministic two-peer C-ABI integration test, including confirmation-delivery gating and buffer-sequence preservation. The ABI is not yet linked into Expo, the Android identity module, or the live radio transports.

## 2. Existing system map

| Area | Current implementation | Responsibility / constraint |
|---|---|---|
| Product UI and app composition | `App.tsx`, Expo Router, React Native, TypeScript | Native mobile UX, permissions and feature composition. Requires an Expo Development Build; Expo Go cannot load the custom modules. |
| Application protocol adapter | `src/protocol` | TypeScript envelope validation, canonical JSON and relay policy. Must remain byte-compatible with the Kotlin protocol reference and the new Rust implementation. |
| Event ingress and session orchestration | `src/mesh` | Bounded relay-packet ingress, signature verification, author trust, lifecycle and explicit connection approval. |
| Local event persistence | `src/storage`, Expo SQLite with SQLCipher | Encrypted local event/outbox storage and registry snapshot cache. Logical 50 MiB budget is not a physical SQLite file-size ceiling. |
| Android identity | `modules/vanguard-identity` | Ed25519 identity lifecycle and signing. Private key material stays in the native module; encrypted at rest with AES-GCM under an Android Keystore wrapping key. |
| Google Nearby transport | `modules/vanguard-nearby` | Google Play services Nearby Connections and Android-specific radio lifecycle. Nearby link encryption is not Vanguard author authentication. |
| Bluetooth / Wi-Fi Direct | `modules/vanguard-radio` | Secure RFCOMM pairing, SDP UUID filtering, Wi-Fi Direct DNS-SD/group negotiation, TCP sockets and bounded frames. OS APIs and permissions remain native. |
| JVM protocol reference | `protocol-core` | Kotlin/JVM v1 event codec and v2 authenticated peer-session reference. It remains an interoperability reference until Rust and shared vectors pass parity gates. |
| Android storage comparison | `android-runtime` | Room-based storage foundation retained for comparison; not the active Expo SQLCipher repository. |
| Contracts and field manual | `protocol/`, `docs/index.html` | Protocol, trust, handshake, radio and operational constraints. The browser packet lab is a simulation, not a live device or backend path. |
| Backend boundary | Supabase Postgres / Edge Functions (planned authoritative sync boundary) | Registry issuance, server-side validation, per-event acknowledgements and policy. Vanguard backend ingestion is not yet implemented; do not modify another product's live schema. |

### Current data flow

1. The app creates an immutable author-signed event.
2. The Android identity module owns the local signing identity; private key material is not returned to JavaScript.
3. Nearby transports exchange bounded packets. Transport peer IDs and link encryption do not establish Vanguard author identity.
4. Ingress validates packet framing, verifies the event signature, applies fail-closed campus-author trust, then persists accepted events.
5. Events remain pending until an authoritative backend returns explicit per-event acknowledgements.
6. Relays carry mutable hop and delivery metadata outside the immutable signed envelope. Hop count is not authenticated relay provenance and can be reset by a malicious relay.

The authenticated peer-session v2 protocol has a Kotlin/JVM reference and a native Android handshake manager, but the manager is not wired to the radio connection lifecycle. The Bluetooth and Wi-Fi Direct transports have not passed physical-device interoperability tests. No sensitive application traffic should be sent through those raw transports until authenticated-session integration and two-device tests pass.

## 3. Dependency and bottleneck analysis

### Existing runtime dependencies

The app manifest pins Expo SDK 58, React Native 0.88, React 19.3, Expo SQLite, SecureStore, Crypto and Vitest. Android modules add platform APIs, Google Play services Nearby, Room for the comparison storage module, and Bouncy Castle for Ed25519/X25519 provider compatibility. These are not interchangeable dependencies: they sit on different sides of the platform boundary.

The `vanguard-protocol` crate uses Base64URL encoding, `ed25519-dalek`, Serde/Serde JSON, SHA-256, `thiserror`, `zeroize`, and `ryu-js` for ECMAScript-compatible number formatting. `vanguard-wire` uses `thiserror` and the standard library; it deliberately avoids a byte-buffer or async-runtime dependency. `vanguard-trust` uses Base64URL, Ed25519, Serde/Serde JSON, SHA-256 and typed errors. `vanguard-session` uses `ed25519-dalek`, `x25519-dalek`, `hkdf`, `hmac`, `aes-gcm`, `sha2`, `rand_core`, `zeroize`, and typed errors. Criterion is used for microbenchmarks across the workspace.

### Hot paths to measure

No end-to-end profiling or comparable TypeScript/Kotlin/Rust benchmark baseline has been collected yet. Therefore there is no evidence to claim that a Rust rewrite is already faster.

Priority measurement targets:
- Canonical JSON parsing, key sorting, and serialization for payloads up to 16 KiB.
- SHA-256 event-ID generation and Ed25519 verification under realistic ingress batch sizes.
- Bounded frame decode/encode at the 24 KiB transport ceiling.
- X25519/HKDF/AES-GCM handshake and packet operations.
- SQLCipher write/transaction latency, WAL growth, checkpointing and pruning.
- Radio discovery, connection negotiation, permission prompts, and background lifecycle. These are primarily OS/network waits, not CPU-bound Rust candidates.

For this workload, network discovery, Android lifecycle scheduling, storage I/O and user permission decisions may dominate latency. Benchmark the protocol primitives independently and then measure end-to-end behavior before selecting concurrency or allocator strategies.

## 4. Rust target architecture

The current workspace contains `vanguard-protocol`, `vanguard-wire`, `vanguard-trust`, `vanguard-session`, and `vanguard-ffi`; the remaining target boundaries are:

- **`vanguard-protocol`** — versioned event/envelope models, canonical JSON, deterministic unsigned bytes, hashes, Ed25519 verification and strict validation.
- **`vanguard-wire` (implemented, not yet integrated)** — bounded 4-byte big-endian transport frame codecs, length validation, stream reads/writes and zero-copy borrowed prefix decoding. Relay-packet JSON validation remains in the application ingress layer for now.
- **`vanguard-session` (implemented, not yet integrated)** — authenticated peer-session state machine, X25519 ephemeral agreement, HKDF, directional AEAD, three-message key confirmation, in-memory replay guard, sequence rules and explicit close semantics. The host still owns durable replay/time state and must enforce the separate final-acknowledgement transport-delivery gate.
- **`vanguard-trust` (implemented, not yet integrated)** — exact canonical v1 snapshot parsing, pinned-server Ed25519 verification, campus/time/key validation, active-author lookup, and an in-memory monotonic sequence/equivocation state machine. Durable sequence/conflict persistence remains Android-owned.
- **`vanguard-ffi` (ABI v1 implemented; platform integration pending)** — versioned C ABI for event canonicalization/ID/verification, bounded frame encode/decode, and signed registry snapshot verification. It uses caller-owned buffers, two-pass output sizing, stable status codes and offsets instead of Rust-owned pointers. Session handles and JNI/Expo wrappers remain future work.
- **Optional `vanguard-store`** — only if profiling proves a real advantage over Expo SQLite/SQLCipher and the SQLCipher/native integration, migrations, backup behavior and platform support are designed first.

The Rust crates should be pure and deterministic where possible. Platform I/O is injected through adapters. Protocol state transitions should be testable without Android, radios, a database, or a network.

## 5. Platform boundaries and FFI

### Android

Keep Kotlin/Expo modules responsible for Android Keystore, app lifecycle, permissions, Nearby Connections, Bluetooth RFCOMM, Wi-Fi Direct, Android elapsed realtime, and transport callbacks. The Rust core can be linked as an Android native library and called through a thin JNI/C ABI adapter.

Do not export the long-lived Ed25519 private key from the identity module into JavaScript. The current Android identity implementation decrypts the protected key only inside native process memory for signing; the Rust production bridge must preserve this boundary. Preferred initial integration: Rust produces canonical message bytes and verifies signatures; the Kotlin identity adapter performs signing through its existing key-custody boundary. Any later move of signing into Rust must prove that it does not widen key exposure or create unmanaged secret copies.

Avoid crossing JNI for individual fields or every tiny state mutation. Pass one bounded byte buffer per operation, use opaque session handles, and batch where appropriate. Validate pointer/length pairs and protocol limits before allocating. Never allow a Rust panic to unwind across FFI.

### iOS

The repository does not yet contain an iOS radio or crypto adapter. If iOS is added, use a Rust static library with a narrow C ABI and a Swift/Expo native wrapper. Keep CoreBluetooth, Network framework, permissions, lifecycle, and platform key storage in Swift. Do not assume Android Nearby APIs or Android Keystore semantics exist on iOS.

### JavaScript / TypeScript

Keep React Native UI, navigation, product state, and Expo-facing application composition in TypeScript. Replace protocol decisions only after shared vectors and differential tests pass. Do not route private keys, traffic keys, or trust booleans through JS.

### Browser / WASM

The published field manual is a browser-only simulation. A WASM UI framework is not justified for the native mobile application and would not replace Android radio/key APIs. If a future browser client needs to share protocol logic, compile the pure protocol crate to WASM behind a dedicated adapter; do not rewrite the current React Native UI in Leptos/Yew merely to satisfy a language target.

## 6. Optimization choices: apply selectively

| Technique | Decision | Reason |
|---|---|---|
| Borrowed slices, `Cow`, bounded buffers | Adopt where APIs benefit | Avoid needless copies at packet and FFI boundaries without changing wire bytes. |
| `zerocopy` / `rkyv` | Not for signed JSON protocol | The canonical JSON bytes are protocol state. A binary cache format may be evaluated separately, never substituted on the wire without a versioned protocol change. |
| SIMD JSON | Defer | Payloads are small and strict cross-language semantics matter more than peak parser throughput. |
| `mimalloc` / `jemalloc` | Defer | No allocator profile exists; Android native allocator integration and binary size need measurement. |
| `rayon` / lock-free maps | Defer | Existing ingress is deliberately bounded. Parallelism and lock-free structures add complexity and may worsen battery use or contention at campus packet sizes. |
| `tokio` / `monoio` / `io_uring` | Do not add by default | Android radio APIs are callback-driven platform APIs; `io_uring` is not a portable Android strategy. Use the host lifecycle/executor unless an actual async Rust subsystem requires a runtime. |
| `smallvec` / `arrayvec` / arenas | Evaluate after allocation profiles | Useful for fixed-size handshake fields and bounded queues only if they reduce measured allocations. |
| Polars / Arrow | Not applicable now | The repository has no columnar analytics or large batch data pipeline. |
| Leptos / Yew / WASM UI | Not applicable to the mobile UI | React Native is the current native UI and OS integration surface. |
| `wasmtime` plugins | Not applicable now | No untrusted plugin runtime or extension ABI exists. |

The workspace release profile keeps the requested high-optimization settings (`opt-level = 3`, fat LTO, one codegen unit, aborting panics and stripped symbols). These settings optimize release artifacts but do not establish application-level performance or security.

## 7. Migration sequence and acceptance gates

1. **Protocol-v1 parity** — Rust canonical JSON, fixed-field encoding, event IDs and verification must match TypeScript/Kotlin shared vectors byte-for-byte.
2. **Canonical JSON hardening** — add edge vectors for UTF-16 ordering, ECMAScript number boundaries, escaping, duplicate keys, malformed Unicode, and nesting/size limits; run differential tests against the TypeScript reference.
3. **Wire codec extraction** — the Rust frame codec is implemented and unit-tested with the 24 KiB ceiling, fragmented reads, clean EOF versus truncation, invalid-length rejection, consecutive frames, and borrowed prefix decoding. The remaining gate is integration behind the native radio adapter with cross-language framing vectors.
4. **Trust-core extraction** — Rust snapshot verification and sequence/equivocation decisions are implemented and consume a fixed-seed interoperability vector. TypeScript and Kotlin tests now consume that same fixture. Android durable persistence and the native policy remain Kotlin-owned; the Rust crate is not yet linked into the Android runtime.
5. **Peer-session extraction** — the Rust v2 state-machine crate is implemented and has Rust-side handshake, key-confirmation, replay/sequence and bidirectional AEAD tests. The remaining gate is byte-for-byte cross-language handshake vectors and a host wrapper that preserves the native durable replay/time and final-acknowledgement delivery gates.
6. **FFI contract** — ABI v1 now defines versioning, caller-owned byte buffers, two-pass output sizing, stable error mapping and protocol limits for event, wire and registry operations. Opaque session handles, session callbacks and JNI/Expo teardown semantics remain to be designed before mobile integration.
7. **Android adapter integration** — thin Kotlin wrappers call Rust; Android Keystore and all radio APIs remain native.
8. **Storage decision** — benchmark current SQLCipher path before deciding whether Rust should participate in storage. Do not replace the database engine by assumption.
9. **Cross-language verification** — run TypeScript, Kotlin/JVM and Rust against the same event, trust, framing and handshake vectors.
10. **Performance evidence** — Criterion microbenchmarks plus equivalent TS/Kotlin baselines on identical hardware; report throughput, latency, allocations and binary-size impact.
11. **Physical-device integration** — two-device handshake, confirmation-delivery, encrypted packet exchange, reconnect, permission revocation and lifecycle teardown on supported Android versions.
12. **Backend integration** — only after protocol and identity gates: server-side validation, registry issuance/rotation/revocation, idempotent ingestion and per-event acknowledgements.

A migration step is complete only when its parity tests and relevant CI gates pass. Physical-device and backend gates cannot be inferred from JVM/unit tests.

## 8. Current Rust implementation status

Implemented in `crates/vanguard-protocol`:
- Protocol-v1 fixed-order unsigned event encoding.
- Canonical payload JSON with UTF-16 key ordering and ECMAScript number formatting.
- SHA-256/base64url event identifiers.
- Ed25519 signing helper for library/test use and strict signature verification.
- Envelope shape, expiry, key/signature encoding, payload and size validation.
- Criterion benchmarks for 4 KiB/15 KiB payload canonicalization, unsigned-event encoding, SHA-256 event IDs, Ed25519 signing, and full verification.

Implemented in `crates/vanguard-wire`:
- Four-byte unsigned big-endian length-prefixed frame encoding and decoding, with a 24 KiB payload ceiling.
- Borrowed slice-prefix decoding that reports consumed bytes and does not copy payload data.
- Stream read/write helpers that distinguish clean EOF from truncated frames and validate length before allocation.
- Ten unit tests covering framing, fragmented input, maximum size, invalid lengths, truncation, consecutive frames and zero-copy behavior.
- Criterion benchmarks for 1 KiB and 24 KiB encode and borrowed-prefix decode.

Implemented in `crates/vanguard-trust`:
- Strict v1 snapshot schema with duplicate/unknown field rejection, canonical wire JSON enforcement, campus slug and safe-integer checks.
- 8 MiB and 100,000-author bounds, strictly sorted unique Ed25519 SPKI author keys, canonical unpadded base64url signatures.
- Domain-separated Ed25519 verification against the pinned server key, expiry/freshness/future-skew validation, and fail-closed active-author lookup.
- In-memory sequence/equivocation state machine with rollback rejection and conflict recovery only on a strictly newer sequence. Durable persistence remains host-owned.
- Shared fixed-seed registry vector exercised by Rust and TypeScript tests and Android instrumentation.
- Criterion benchmarks for full snapshot verification and active-author lookup.

Implemented in `crates/vanguard-ffi`:
- Versioned C ABI v1 with a stable integer status-code set and ABI version query.
- Caller-owned input/output memory only; no Rust-allocated buffer or borrowed pointer crosses the ABI boundary.
- Two-pass output sizing for canonical payload bytes, event IDs and encoded wire frames.
- Protocol-v1 canonical JSON, event-ID generation and strict event-envelope verification exports.
- Bounded frame encoding and borrowed prefix decoding exported as payload offset/length/consumed metadata.
- Pinned-key campus registry snapshot verification exported with accepted sequence output. Durable sequence/equivocation persistence remains host-owned.
- Handwritten C header in `crates/vanguard-ffi/include/vanguard.h`.
- Rust tests cover two-pass output, canonicalization, pointer validation, invalid UTF-8, input bounds and borrowed frame offsets.
- No signing-key import, private-key API, traffic-key export, session handle API, or Android JNI wrapper is exposed.

Implemented in `crates/vanguard-session`:
- Version-2 fixed-width hello and response codecs with the existing `VGH2` framing and big-endian field layout.
- Ed25519-authenticated initiator and responder transcript signatures, using the existing Vanguard domain strings and length-framed transcript format.
- Fresh X25519 ephemeral agreement, all-zero shared-secret rejection, HKDF-SHA-256 derivation of independent directional AES-256-GCM keys and nonce prefixes, plus a separate key-confirmation key.
- Three-message transcript-bound HMAC-SHA-256 key confirmation; encrypted application packets remain blocked until the local protocol state is confirmed.
- Strict monotonically increasing packet sequences, transcript/direction/sequence-bound AEAD associated data, bounded 24 KiB packet size, and failed-authentication sequence preservation.
- Caller-injected identity signer, author-trust policy, replay guard and rollback-detecting time policy. The included bounded in-memory replay guard is process-local only.
- Zeroization of ephemeral shared secrets and session traffic secrets on close.
- Rust unit tests cover frame round trips, transcript signature tampering, trust rejection, freshness boundaries, rollback, replay, key confirmation, bidirectional traffic, packet order and failed-tag behavior. Rust and Kotlin both consume the same deterministic v2 fixture, checking handshake frames/signatures, X25519 shared secret, HKDF output, confirmation proofs and bidirectional AES-GCM packet bytes.
- Criterion benchmark target compiles in release mode and is included in CI smoke benchmarking. No cross-runtime performance claim is made.

### Preliminary CI benchmark sample

These are smoke measurements from GitHub-hosted Linux runners using 10 Criterion samples and a one-second measurement window. They are useful as a first Rust baseline only; the two benchmark runs may use different runner hardware, and they are not comparable to TypeScript/Kotlin or representative of Android devices.

| Benchmark | Observed interval midpoint |
|---|---:|
| Unsigned event encoding | 655 ns |
| SHA-256 event ID | 219 ns |
| Ed25519 sign | 36.2 µs |
| Full event verification | 57.1 µs |
| Canonicalize 4 KiB payload | 3.39 µs |
| Canonicalize 15 KiB payload | 9.38 µs |
| Encode 1 KiB frame | 11.47 ns |
| Borrowed decode prefix, 1 KiB | 745 ps |
| Encode 24 KiB frame | 169.28 ns |
| Borrowed decode prefix, 24 KiB | 745 ps |
| HKDF-SHA-256 output, 104 bytes | 806.68 ns |
| Full authenticated handshake + three-message confirmation | 300.04 µs |
| AES-256-GCM round trip, 1 KiB plaintext | 2.2155 µs |

The borrowed-prefix benchmark validates the four-byte header and returns a slice; it does not scan or copy the payload and is not a complete socket-read benchmark. Session measurements were collected in a separate run on GitHub-hosted Linux and are indicative microbenchmarks, not Android results. These figures do not establish an application-level speedup. A fair comparison still requires equivalent TypeScript/Kotlin implementations on identical hardware, plus allocation, latency-distribution, battery and binary-size measurements.

Not yet implemented or integrated:
- Complete differential test vectors across TypeScript, Kotlin and Rust for all canonical JSON edge cases and the v2 authenticated-session transcript/traffic flow.
- Rust storage crate; the C ABI exists but is not integrated into Android JNI or Expo. Session opaque handles/callbacks are not yet exported.
- Android/iOS native linkage and live radio adapter integration. The C ABI's host-link and Android ARM64 compile gates are being added to CI.
- Real-device transport/session validation and production backend integration.

No claim of production readiness, end-to-end encrypted messaging, physical-device interoperability, or measured performance improvement is made by this blueprint.
