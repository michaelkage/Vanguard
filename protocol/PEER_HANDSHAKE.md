# Authenticated peer-session handshake

The TypeScript state machine in src/mesh/peer-handshake.ts defines a four-message authenticated exchange. It is not yet wired into Nearby callbacks and is not a production cryptographic transport by itself.

## Exchange

1. HELLO (initiator → responder): session ID from 16 random bytes, Ed25519 identity key, fresh X25519 ephemeral public key, 32-byte nonce, and a domain-separated Ed25519 signature.
2. RESPONSE (responder → initiator): same session ID, hash of the complete HELLO, responder identity key, fresh X25519 ephemeral public key, 32-byte nonce, and a domain-separated Ed25519 signature.
3. FINISH (initiator → responder): Ed25519 signature over the session ID and transcript hash.
4. ACK (responder → initiator): Ed25519 signature over the same session ID and transcript hash.

The transcript binds the signed initiator HELLO and responder RESPONSE fields. The responder becomes established only after verifying FINISH and producing ACK. The initiator becomes established only after verifying ACK. Application data must not be sent before local established state.

## Key derivation contract

The native provider must generate fresh X25519 keys for every handshake, reject an all-zero shared secret, and derive independent directional traffic keys with HKDF-SHA-256. Use the transcript hash as salt and VANGUARD_PEER_SESSION_KEYS_V1 as the info domain. Keep ephemeral private keys and traffic keys native; JavaScript receives only opaque handles. Authenticated encryption must enforce unique directional nonces and strict replay/counter checks. Erase keys on failure, disconnect, timeout, and explicit disposal.

## Trust boundary and limitations

Nearby authentication digits authenticate transport negotiation only. Both Ed25519 identities must pass the active fail-closed campus author-trust policy. A signature proves control of a key, not the human or campus membership.

The current Android identity module does not implement X25519, HKDF, or authenticated session framing. This state machine accepts an explicit crypto-provider contract; it is not integrated into Nearby lifecycle or event ingress. No production security claim is permitted until native derivation, AEAD framing, replay handling, timeout/teardown, and adversarial two-device tests are complete.

## Native protocol-core implementation update

The Kotlin protocol core now has a separate two-frame signed exchange followed by explicit mutual key confirmation:

1. HELLO: signed initiator identity, session ID, timestamp, fresh X25519 ephemeral public key, and 32-byte initiator nonce.
2. RESPONSE: responder identity and ephemeral public key, a fresh 32-byte responder nonce, and a signature binding the complete HELLO.
3. Initiator key confirmation: HMAC-SHA-256 over the transcript hash and the initiator role label.
4. Responder key confirmation: HMAC-SHA-256 over the same transcript hash and the responder role label.

The confirmation key is independently derived from X25519 using HKDF-SHA-256 and is not reused as an AEAD traffic key. Proof comparison is constant-time. SecurePeerSession.encrypt and decrypt reject application traffic until the local proof has been sent and the peer proof has been verified.

The Android composition root accepts an explicit identity signer, identity verifier, fail-closed author trust policy, and rollback-aware epoch clock. It creates the durable Room replay guard and native handshake time policy. It deliberately has no Nearby dependency or callback wiring.

The Android Room registry/replay stores provide transactional persistence but are not SQLCipher-encrypted by this Room database. The separate Expo client registry cache uses SQLCipher. Neither storage path protects against a device owner who can replace or roll back application storage.

Remaining limitations: native signer/verifier composition must be exercised in the shipped app; timeout/cancellation/teardown and resource-exhaustion controls remain; native crypto vectors and adversarial two-device tests remain outstanding. No production end-to-end security claim is permitted yet.

The native key-confirmation key schedule and packet framing are versioned as protocol v3 (including distinct HELLO, RESPONSE, key-derivation, packet domains, and handshake magic). Peers that only implement v2 cannot silently interoperate with v3.
