# Vanguard

Vanguard is a local-first, peer-to-peer identity and communication system for campus environments where mobile internet is unreliable or unavailable.

The product goal is store-carry-forward communication: nearby devices exchange signed events locally, retain them safely, and synchronize with the authoritative backend when connectivity returns.

## Field manual

The interactive engineering field manual is published at [michaelkage.github.io/Vanguard](https://michaelkage.github.io/Vanguard/). It includes a browser-only signed-event packet lab, architecture map, operational constraints, and live GitHub repository/release metadata. The packet lab is a simulation: it does not persist to the app database, use device radios, or contact the backend.

Validate the manual locally with `node --test scripts/site.node.mjs`.

## Application stack

- React Native + TypeScript on Expo Development Builds.
- Expo SDK 58 / React Native 0.88 / React 19.3.
- Expo SQLite with SQLCipher for encrypted local event storage.
- Expo SecureStore for the SQLCipher database key.
- A 50 MiB logical event-store budget; expired events and oldest server-confirmed events are pruned before rejecting new storage. Pending/unconfirmed events are never silently discarded. SQLite page files and WAL overhead mean this is not a hard physical disk-usage ceiling.
- Native Android Ed25519 identity module; private PKCS#8 bytes are AES-GCM encrypted at rest with an Android Keystore-managed wrapping key.
- Native Android radio transports: Google Nearby Connections 19.5.1, Bluetooth Classic secure RFCOMM sockets with SDP UUID filtering, and Wi-Fi Direct DNS-SD service advertisement/discovery, group negotiation, and TCP sockets. The RFCOMM/Wi-Fi Direct module uses explicit inbound approval and bounded length-prefixed byte frames (24 KiB Vanguard packet ceiling). Bluetooth discoverability requires system consent; Wi-Fi Direct requires Android Wi-Fi P2P support.
- Supabase Postgres and Edge Functions as the authoritative synchronization and policy boundary.

## Repository structure

- `src/protocol` — TypeScript transport-envelope validation and relay policy. Kotlin remains the protocol v1 reference until cross-language vectors prove parity.
- `crates/vanguard-protocol` — Rust protocol-v1 event encoding, canonical payload JSON, event IDs and Ed25519 verification; not yet wired into the app.
- `crates/vanguard-wire` — Rust bounded radio frame codec with borrowed prefix decoding and stream helpers; not yet wired into the native radio adapter.
- `crates/vanguard-trust` — Rust author-registry v1 snapshot verification, pinned-server Ed25519 checks, freshness/campus validation, active-author lookup and an in-memory monotonic/equivocation state machine; not yet wired into Android.
- `crates/vanguard-session` — Rust authenticated peer-session v2 state machine with transcript authentication, ephemeral X25519 agreement, directional AES-256-GCM traffic keys and strict sequence enforcement; not yet wired into Android.
- `crates/vanguard-ffi` — Rust C ABI for protocol, trust and peer-session operations. The Android identity module now packages the ARM64 and x86_64 shared libraries and verifies they load; JNI invocation and Expo session wiring remain pending.
- `src/storage` — SQLCipher database bootstrap, verified-event/outbox repository, and monotonic campus registry snapshot cache.
- `src/mesh` — Android transport adapter, lifecycle-managed advertising/discovery and explicit connection approval, bounded relay-packet framing, native Ed25519 verification adapter, and fail-closed verified ingress.
- `src/identity` — native signing composition and fail-closed verification of pinned-server-signed campus author registry snapshots.
- `modules/vanguard-identity` — local Expo module for native Android Ed25519 key generation, signing, verification, and deletion; also packages the Rust C ABI shared library.
- `modules/vanguard-nearby` — local Expo module for Google Play services Nearby Connections.
- `modules/vanguard-radio` — local Expo module for native Bluetooth Classic RFCOMM and Wi-Fi Direct sockets, plus the TypeScript `AndroidRadioTransport` adapter.
- `protocol-core` — Kotlin/JVM event protocol reference plus an authenticated ephemeral peer-session reference (Ed25519 transcript authentication, X25519 agreement, HKDF-SHA-256, directional AES-256-GCM, and strict replay/order counters). The peer-session reference remains the active Android implementation until Rust JNI integration is complete.
- `android-runtime` — existing Room storage foundation, retained during the migration for comparison and parity testing.
- `protocol` — protocol contract and roadmap.
- `docs/ARCHITECTURE_DECISIONS.md` — accepted engineering decisions and explicit security boundaries.
- `docs/RUST_REWRITE_BLUEPRINT.md` — repository audit, Rust target architecture, FFI boundaries, optimization decisions, and migration gates.

## Requirements

- Node.js 22.13 or newer.
- JDK 17 and Android SDK/NDK for Android builds.
- Rust stable and `cargo-ndk` (`cargo install cargo-ndk --locked`) to build the packaged Android Rust library.
- A physical Android device for Bluetooth pairing/discoverability, Wi-Fi Direct group negotiation, radio permissions, background execution, and Keystore validation.

## Commands

```bash
npm install
npx expo install --fix
npm run typecheck
npm test
npm run doctor
npx expo prebuild --platform android
npm run android
```

The app requires a development build. Expo Go is not sufficient for custom native functionality. Android Gradle builds compile the Rust C ABI for `arm64-v8a` and `x86_64` via `cargo-ndk`; the Rust library is currently loaded only by its native packaging smoke test and is not yet the active peer-session implementation. The native campus-snapshot verifier reads its Ed25519 trust root from the Android Gradle property `vanguardRegistryServerPublicKey` (59-character unpadded base64url SPKI). Supply it through a protected build configuration when a registry signing key has actually been provisioned; the default is empty and fails closed. Do not pass the pin from runtime JavaScript. The native verifier is consumed by a native author-trust policy and its accepted snapshot/sequence-conflict state is persisted in an AES-GCM AtomicFile protected by Android Keystore. The new Rust trust crate is not yet wired into that Android policy; Kotlin remains the active runtime implementation. `NearbyMeshSession` owns advertising, discovery, verified ingress, connection approval, and teardown. Incoming connection requests are never accepted automatically; callers must explicitly accept or reject them. The generic Android session factory requires an injected author-trust policy and intentionally does not supply a permissive default. `createAndroidCampusMeshSession` composes native Ed25519 event verification, a campus registry policy, and the SQLCipher-backed snapshot cache; the campus ID, pinned server public key, maximum snapshot age, and rollback-aware clock must be supplied by app configuration. The caller must fetch and install a valid signed snapshot before any author is trusted.

## Security status

The SQLCipher database is encrypted at rest using a random key held by SecureStore. The identity module keeps Ed25519 private-key material out of JavaScript and encrypts it at rest with AES-256-GCM under an Android Keystore key. During signing, the private key is decrypted in native process memory. This is not equivalent to a non-exportable hardware-backed Ed25519 key, and the current module does not yet enforce biometric authentication.

A valid signature proves control of a key, not real-world identity or campus enrollment. Passkeys are reserved for account authentication; they are not treated as general-purpose offline event-signing keys. Relay metadata is mutable and is never included in the author's signed envelope. Offline vouches remain provisional until the backend validates them.

## Not yet production-ready

The native Android identity, Nearby, and Bluetooth/Wi-Fi Direct modules are compiled in the generated Expo Android application CI, but the new Bluetooth and Wi-Fi Direct transports have not yet been validated on physical devices. The session controller coordinates radio startup and cleanup and exposes explicit connection decisions; Android background execution remains opportunistic, not continuous. Google Nearby provides link encryption but not Vanguard author identity. Bluetooth Classic uses Android secure RFCOMM pairing; Wi-Fi Direct uses a raw TCP socket within its negotiated group. Neither Wi-Fi Direct TCP nor a radio peer ID authenticates Vanguard identity. The new radio adapter is not yet connected to the authenticated Rust peer-session engine; do not send private or sensitive application data over it until JNI integration and two-device tests pass. The Kotlin/JVM authenticated peer-session v2 implementation remains the active Android session engine; the Rust C ABI is packaged and load-tested but not yet invoked from Kotlin. Mesh ingress now validates a bounded relay frame, verifies the event signature, applies an injected fail-closed author-trust policy, and only then calls the durable event repository. The receiver enforces its own hop ceiling rather than accepting a peer-supplied maximum. Hop count itself remains unauthenticated relay metadata, so a malicious peer can reset it; authenticated relay provenance is still required for adversarial hop-limit enforcement. Biometric authorization, native integration for the Rust session engine, server-side campus enrollment and key-registry issuance/rotation/revocation, Supabase ingestion and per-event acknowledgements, push notifications, authoritative PlugScore policy, and real-device relay acceptance tests remain to be implemented. Client-side registry snapshot verification is implemented, but it cannot trust any campus key until a real backend issues a valid snapshot under the pinned server key. Android Nearby Connections requires Google Play services; iOS transport is not implemented.

Do not use this foundation for payments, emergency services, or high-value authorization.

See `protocol/PROTOCOL.md`, `protocol/AUTHOR_REGISTRY.md`, `protocol/PEER_SESSION.md`, `protocol/RADIO_TRANSPORTS.md`, `protocol/ROADMAP.md`, `protocol/RUST_FFI.md`, and `docs/ARCHITECTURE_DECISIONS.md`.
