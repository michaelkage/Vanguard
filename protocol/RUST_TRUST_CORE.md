# Rust trust core

The vanguard-trust crate verifies the existing Vanguard author-registry v1
snapshot wire format. It is a cryptographic and policy core, not a network
client or persistence layer.

## Contract

- Exact v1 fields; unknown and duplicate fields are rejected.
- Campus slugs, safe-integer sequence/timestamps, expiry and maximum-age checks.
- 100,000 author and 8 MiB snapshot ceilings.
- Strictly sorted unique author keys.
- Canonical unpadded base64url Ed25519 SPKI keys and signatures.
- Pinned server public key; snapshot contents cannot nominate a trust root.
- Domain-separated Ed25519 signature over the Vanguard registry v1 message.
- Exact canonical wire JSON is required, matching the stricter native Android
  verifier. Unknown, suspended and revoked authors are not trusted.
- In-memory monotonic sequence/equivocation state machine.

## Persistence boundary

RegistrySequenceState is deliberately in-memory. The host must atomically
persist the accepted sequence and snapshot digest, plus any same-sequence
equivocation marker. On Android, the existing encrypted AtomicFile/Keystore
store remains the durable authority until a Rust JNI adapter is designed and
verified. This crate does not replace Android Keystore key custody, trusted
clock limitations, snapshot distribution, enrollment, or server issuance.

## Shared interoperability fixture

protocol/test-vectors/author-registry-v1.json uses fixed test-only Ed25519
seeds and is consumed by Rust tests. The same exact wire string, pinned key,
campus and time values should be used by TypeScript and Kotlin tests. Never use
the fixture seed in a deployed build.
