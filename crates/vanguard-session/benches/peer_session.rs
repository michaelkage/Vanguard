use criterion::{black_box, criterion_group, criterion_main, Criterion};
use ed25519_dalek::{Signer, SigningKey};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use std::collections::HashSet;
use vanguard_session::{
    accept, begin, hkdf_sha256, HandshakeTimePolicy, IdentitySigner, ReplayGuard, SecurePeerSession,
    SessionError, MIN_REPLAY_RETENTION_MILLIS,
};

const ED25519_SPKI_PREFIX: [u8; 12] =
    [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];

struct BenchIdentity {
    signing_key: SigningKey,
    public_key_spki: [u8; 44],
}

impl BenchIdentity {
    fn from_seed(seed: u8) -> Self {
        let signing_key = SigningKey::from_bytes(&[seed; 32]);
        let mut public_key_spki = [0_u8; 44];
        public_key_spki[..12].copy_from_slice(&ED25519_SPKI_PREFIX);
        public_key_spki[12..].copy_from_slice(signing_key.verifying_key().as_bytes());
        Self {
            signing_key,
            public_key_spki,
        }
    }
}

impl IdentitySigner for BenchIdentity {
    fn public_key_spki(&self) -> [u8; 44] {
        self.public_key_spki
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; 64], SessionError> {
        Ok(self.signing_key.sign(message).to_bytes())
    }
}

struct BenchReplayGuard {
    retention: u64,
    claims: HashSet<([u8; 16], [u8; 32])>,
}

impl BenchReplayGuard {
    fn new() -> Self {
        Self {
            retention: MIN_REPLAY_RETENTION_MILLIS,
            claims: HashSet::new(),
        }
    }
}

impl ReplayGuard for BenchReplayGuard {
    fn retention_millis(&self) -> u64 {
        self.retention
    }

    fn claim(&mut self, session_id: &[u8; 16], nonce: &[u8; 32]) -> bool {
        self.claims.insert((*session_id, *nonce))
    }
}

fn confirmed_pair() -> (SecurePeerSession, SecurePeerSession) {
    let initiator = BenchIdentity::from_seed(7);
    let responder = BenchIdentity::from_seed(9);
    let trusted = |_key: &[u8; 44]| true;
    let mut initiator_clock = HandshakeTimePolicy::with_defaults(|| 1_000_000);
    let mut responder_clock = HandshakeTimePolicy::with_defaults(|| 1_000_000);
    let mut rng = ChaCha20Rng::from_seed([3; 32]);

    let pending = begin(&initiator, &mut initiator_clock, &mut rng).unwrap();
    let mut replay_guard = BenchReplayGuard::new();
    let accepted = accept(
        pending.hello(),
        &responder,
        &trusted,
        &mut replay_guard,
        &mut responder_clock,
        &mut rng,
    )
    .unwrap();
    let mut initiator_session = pending
        .complete(&accepted.response, &trusted, &mut initiator_clock)
        .unwrap();
    let mut responder_session = accepted.session;

    let initiator_proof = initiator_session
        .create_initiator_key_confirmation()
        .unwrap();
    let responder_proof = responder_session
        .accept_initiator_key_confirmation(&initiator_proof)
        .unwrap();
    let initiator_ack = initiator_session
        .accept_responder_key_confirmation(&responder_proof)
        .unwrap();
    responder_session
        .accept_initiator_key_confirmation_ack(&initiator_ack)
        .unwrap();

    (initiator_session, responder_session)
}

fn session_benchmarks(criterion: &mut Criterion) {
    let ikm = [0x5a; 32];
    let salt = [0xa5; 32];
    let info = b"VANGUARD_PEER_TRAFFIC_KEYS_V2";
    criterion.bench_function("session/hkdf_sha256_104", |b| {
        b.iter(|| {
            hkdf_sha256(
                black_box(&ikm),
                black_box(&salt),
                black_box(info),
                104,
            )
            .unwrap()
        })
    });

    criterion.bench_function("session/handshake_and_three_message_confirmation", |b| {
        b.iter(|| black_box(confirmed_pair()))
    });

    let (mut initiator, mut responder) = confirmed_pair();
    let plaintext = [0x6b; 1024];
    criterion.bench_function("session/aes_gcm_round_trip_1k", |b| {
        b.iter(|| {
            let packet = initiator.encrypt(black_box(&plaintext)).unwrap();
            let received = responder.decrypt(black_box(&packet)).unwrap();
            black_box(received);
        })
    });
}

criterion_group!(benches, session_benchmarks);
criterion_main!(benches);
