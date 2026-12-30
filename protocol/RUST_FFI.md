# Vanguard C ABI v1

Status: implemented as a host-buildable Rust cdylib/staticlib with a checked-in C header. Android ARM64 and x86_64 libraries are now built and packaged by the identity module's Gradle pre-build task; an instrumentation smoke test loads the packaged library on the emulator. The peer-session v2 opaque-handle C API is implemented; JNI calls and Expo session wiring are still pending.

## Build artifacts

The crate is `crates/vanguard-ffi`.

Host build:

```sh
cargo build -p vanguard-ffi --release --locked
```

Android build prerequisites: Rust stable, Android SDK/NDK, and `cargo-ndk` (`cargo install cargo-ndk --locked`). The `modules/vanguard-identity/android` Gradle pre-build task compiles `arm64-v8a` and `x86_64` shared libraries and packages them under the module's generated `jniLibs` directory. The Android instrumentation suite verifies that the current device ABI can load `libvanguard_ffi.so`.

The packaging check proves that the library is present and loadable. It does not yet prove that Kotlin can call the C ABI: JNI bindings, callback adapters, and session integration remain the next steps. The Rust CI workflow also performs a direct Android ARM64 compile-only check.

Header: `crates/vanguard-ffi/include/vanguard.h`.

## ABI contract

- ABI version: `vanguard_abi_version() == 1`.
- Status values are stable signed 32-bit integers declared in the header.
- Inputs are pointer/length pairs. The caller must keep the referenced memory readable for the duration of the call.
- Output buffers are caller-owned. Functions report required byte length through an output parameter and return `VG_BUFFER_TOO_SMALL` when capacity is insufficient.
- No NUL terminator is appended to byte outputs.
- No Rust-owned byte buffer, Rust slice, or borrowed pointer is returned to the host. Opaque handles are allocated and freed only through paired ABI lifecycle functions.
- Frame-prefix decode returns offset, payload length and consumed byte count relative to the input buffer.
- The caller owns synchronization and pointer lifetime. Calls on one handle must be serialized and remain on one native thread. Identity callback context is borrowed only for the synchronous `begin` or `accept_hello` call. Host callback context is borrowed for the synchronous `accept_hello` call and, for an initiator pending handle, remains valid until `pending_complete` or `pending_free`. A completed `VgSession` does not retain callback contexts.

The C ABI checks null pointers and protocol-specific size ceilings, but it cannot prove that a non-null pointer actually references accessible memory. Passing an invalid pointer or an undersized output allocation is a caller memory-safety violation.

## Exported operations

| Function | Purpose | Important boundary |
|---|---|---|
| `vanguard_protocol_canonicalize_payload` | Canonicalize one JSON object | ECMAScript-compatible Vanguard canonical JSON; max payload 16 KiB |
| `vanguard_protocol_event_id` | SHA-256/base64url ID from unsigned message bytes | Caller supplies exact canonical protocol-v1 message |
| `vanguard_protocol_verify_event_json` | Parse and verify a strict event envelope | Signature validity does not establish campus trust |
| `vanguard_wire_encode_frame` | Encode a 4-byte big-endian length-prefixed frame | Payload 1..24 KiB |
| `vanguard_wire_decode_frame_prefix` | Decode first frame without copying payload | Returns offsets into caller-owned input |
| `vanguard_trust_verify_snapshot` | Verify pinned-key-signed registry snapshot | Returns sequence; persistence/equivocation state remains host-owned |
| `vanguard_session_begin` / `pending_hello` | Create initiator handshake and retrieve hello frame | Identity signing, clock and entropy are host callbacks |
| `vanguard_session_accept_hello` | Verify hello, claim durable replay state and produce response | Trust and replay policy are host callbacks; replay claim must be atomic and durable |
| `vanguard_session_pending_complete` | Complete initiator handshake and produce first confirmation | Pending handle is consumed exactly once |
| `vanguard_session_accept_*confirmation*` | Execute three-message key confirmation | Initiator traffic remains gated until `mark_confirmation_sent` |
| `vanguard_session_encrypt` / `decrypt` | Authenticated session traffic | Sequence numbers advance only after successful operations and sufficient output capacity |

## Security boundaries

- The ABI does not accept or return Ed25519 private keys.
- Event verification checks the event's self-declared author key and signature. The host must separately apply the verified campus-author registry policy before accepting an author.
- Registry verification requires the server public key to be pinned by the host. Never trust a public key supplied by the snapshot itself.
- Registry monotonic sequence, same-sequence equivocation detection, durable replay claims and rollback-aware time persistence remain platform-owned until an explicit state-storage ABI is designed.
- The ABI exposes opaque peer-session handles, but never traffic keys or identity private keys. Handles must be serialized by the host; concurrent calls on one handle are unsupported.
- An initiator pending handle retains the host callback context for its later clock and trust callbacks. Keep that context alive until `pending_complete` or `pending_free`; completed session handles do not retain callback contexts.
- The identity `sign` callback must use the Android Keystore-backed key. The C ABI only receives the public SPKI and asks the host to sign transcript bytes.
- The host `random` callback must fill the complete 32-byte seed with cryptographically secure random bytes or return failure. Rust expands it with ChaCha20Rng; callback failure is fail-closed.
- The host `clock` callback must return trusted epoch milliseconds. Callback failure aborts the handshake.
- `is_trusted` must check the host's current verified author registry. `claim_replay` must atomically and durably claim `(session_id, initiator_nonce)` for at least the supplied retention period. Returning zero rejects.
- The initiator must not call `vanguard_session_mark_confirmation_sent` until the transport reports delivery of its final confirmation acknowledgement. A local queue/write acceptance is not remote delivery.
- The responder enables traffic only after it verifies that final acknowledgement.
- Calls on one handle must be serialized on the same native thread. Never use a handle after its matching `*_free` call.
- Do not route private keys, traffic keys, trust booleans, or session secrets through JavaScript.

## Native integration sequence

1. Build and package the Rust library for each supported Android ABI. **Implemented for ARM64 and x86_64; emulator load smoke test added.**
2. Add a thin JNI adapter that validates Java byte-array sizes before pinning/copying and maps status codes to typed Kotlin errors.
3. Implement JNI callbacks backed by Android Keystore signing, the persisted clock, verified trust registry, durable replay storage and a CSPRNG. Keep those state stores in Kotlin; Rust owns the cryptographic session state.
4. Add Android instrumentation tests that invoke the actual loaded native library and compare results against the Kotlin/TypeScript fixtures.
5. Only after that, add a typed Expo module facade. JavaScript must receive public results and bounded byte payloads, never native key material.

The C ABI has a deterministic two-peer integration test that exercises the exported handshake, confirmation and packet functions, including output-buffer sequence preservation. It is packaged into the Android app but not yet called from JNI. No physical-device radio/session validation is claimed.
