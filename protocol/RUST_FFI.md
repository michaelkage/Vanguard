# Vanguard C ABI v1

Status: implemented as a host-buildable Rust cdylib/staticlib with a checked-in C header. Android ARM64 target compilation and a native C link smoke test are enforced by the Rust CI workflow. No JNI/Expo wrapper is wired yet.

## Build artifacts

The crate is `crates/vanguard-ffi`.

```sh
cargo build -p vanguard-ffi --release --locked
```

The release build emits `libvanguard_ffi.so` and `libvanguard_ffi.a` on Linux. Android builds should use the same crate with the appropriate Rust target and Android NDK linker configuration. The first CI cross-target gate is compile-only for `aarch64-linux-android`; it does not claim a packaged Android application or device validation.

Header: `crates/vanguard-ffi/include/vanguard.h`.

## ABI contract

- ABI version: `vanguard_abi_version() == 1`.
- Status values are stable signed 32-bit integers declared in the header.
- Inputs are pointer/length pairs. The caller must keep the referenced memory readable for the duration of the call.
- Output buffers are caller-owned. Functions report required byte length through an output parameter and return `VG_BUFFER_TOO_SMALL` when capacity is insufficient.
- No NUL terminator is appended to byte outputs.
- No Rust-owned allocation, Rust slice, or borrowed pointer is returned to the host.
- Frame-prefix decode returns offset, payload length and consumed byte count relative to the input buffer.
- The caller owns synchronization and lifetime of all pointers and context.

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

## Security boundaries

- The ABI does not accept or return Ed25519 private keys.
- Event verification checks the event's self-declared author key and signature. The host must separately apply the verified campus-author registry policy before accepting an author.
- Registry verification requires the server public key to be pinned by the host. Never trust a public key supplied by the snapshot itself.
- Registry monotonic sequence, same-sequence equivocation detection, durable replay claims and rollback-aware time persistence remain platform-owned until an explicit state-storage ABI is designed.
- The ABI does not expose peer-session traffic keys or session handles. The Kotlin native peer-session manager remains the active session boundary and continues to own Android Keystore, durable replay state, persisted clock and transport-delivery promotion.
- Do not route private keys, traffic keys, trust booleans, or session secrets through JavaScript.

## Native integration sequence

1. Build the Rust library for the target Android ABI and package it with the native module.
2. Add a thin JNI adapter that validates Java byte-array sizes before pinning/copying and maps status codes to typed Kotlin errors.
3. Keep Android Keystore signing and persisted trust/replay/time state in Kotlin. Use Rust for bounded protocol operations only.
4. Add Android instrumentation tests that invoke the actual loaded native library and compare results against the Kotlin/TypeScript fixtures.
5. Only after that, add a typed Expo module facade. JavaScript must receive public results and bounded byte payloads, never native key material.

No native Android library has yet been loaded by the app, and no physical-device ABI validation is claimed.
