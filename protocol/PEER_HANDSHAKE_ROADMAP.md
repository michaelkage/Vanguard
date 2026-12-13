# Peer-session implementation status

- [x] Define a four-message Ed25519-authenticated peer handshake state machine.
- [x] Bind both ephemeral X25519 public keys and fresh nonces into a transcript hash.
- [x] Require fail-closed author trust for both peers.
- [x] Require responder FINISH verification and initiator ACK verification before established state.
- [x] Keep session-key derivation behind an opaque native-provider contract.
- [ ] Implement native X25519 ephemeral key custody, all-zero-secret rejection, and HKDF-SHA-256.
- [ ] Implement native directional AEAD frame encryption, counters, and replay rejection.
- [ ] Integrate handshake state with Nearby connection lifecycle and teardown.
- [ ] Add handshake timeout, cancellation, reconnect, and resource-exhaustion controls.
- [ ] Add native crypto known-answer vectors and cross-platform test vectors.
- [ ] Validate authenticated sessions and adversarial cases on two physical Android devices.

## Native protocol-core progress (2026-12-13)

- [x] Native HELLO/RESPONSE framing with Ed25519 transcript authentication.
- [x] X25519 ephemeral agreement, all-zero shared-secret rejection, and HKDF-SHA-256 directional key derivation.
- [x] Native AES-GCM packet encryption, directional counters, and strict replay/out-of-order rejection.
- [x] Separate transcript-bound HMAC-SHA-256 key-confirmation key and mutual proof verification.
- [x] Block native application encryption/decryption until local and peer key confirmation are complete.
- [x] Compose the native protocol, explicit identity/trust dependencies, handshake time policy, and durable Room replay guard without referencing Nearby.
- [x] Add a durable Room-backed author registry sequence/equivocation store with schema migration v2 → v3.

Remaining: shipped-app identity signer/verifier wiring; Room migration/persistence instrumentation tests; timeout, cancellation, reconnect, and resource-exhaustion controls; native crypto known-answer/cross-platform vectors; physical two-device adversarial validation. Nearby remains deliberately disconnected.

Protocol compatibility note: the native handshake/key-confirmation change increments the native session protocol version and all corresponding transcript/packet domains to v3. Existing v2 peers are intentionally incompatible rather than silently accepting a session without mutual key confirmation.
