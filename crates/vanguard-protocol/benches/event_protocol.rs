use criterion::{black_box, criterion_group, criterion_main, Criterion};
use ed25519_dalek::{Signer, SigningKey};
use vanguard_protocol::{
    canonical_unsigned_event, event_id, verify_event, EventEnvelope, UnsignedEvent,
    PROTOCOL_VERSION,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;

const SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

fn fixture() -> (SigningKey, EventEnvelope) {
    let key = SigningKey::from_bytes(&[11_u8; 32]);
    let mut spki = SPKI_PREFIX.to_vec();
    spki.extend_from_slice(key.verifying_key().as_bytes());
    let author = URL_SAFE_NO_PAD.encode(spki);
    let unsigned = UnsignedEvent {
        version: PROTOCOL_VERSION,
        event_type: "message.created",
        author_public_key: &author,
        created_at_epoch_ms: 1_800_000_000_000,
        expires_at_epoch_ms: None,
        payload_canonical_json: r#"{"body":"benchmark payload","sequence":42}"#,
    };
    let message = canonical_unsigned_event(&unsigned).expect("valid fixture");
    let signature = key.sign(message.as_bytes());
    let event = EventEnvelope {
        version: PROTOCOL_VERSION,
        id: event_id(message.as_bytes()),
        event_type: unsigned.event_type.to_owned(),
        author_public_key: author,
        created_at_epoch_ms: unsigned.created_at_epoch_ms,
        expires_at_epoch_ms: None,
        payload_canonical_json: unsigned.payload_canonical_json.to_owned(),
        signature: URL_SAFE_NO_PAD.encode(signature.to_bytes()),
    };
    (key, event)
}

fn event_benchmarks(criterion: &mut Criterion) {
    let (_, event) = fixture();
    let unsigned = UnsignedEvent {
        version: event.version,
        event_type: &event.event_type,
        author_public_key: &event.author_public_key,
        created_at_epoch_ms: event.created_at_epoch_ms,
        expires_at_epoch_ms: event.expires_at_epoch_ms,
        payload_canonical_json: &event.payload_canonical_json,
    };
    let message = canonical_unsigned_event(&unsigned).expect("valid message");

    criterion.bench_function("event/canonical_encode", |b| {
        b.iter(|| canonical_unsigned_event(black_box(&unsigned)).expect("encode"))
    });
    criterion.bench_function("event/sha256_id", |b| {
        b.iter(|| event_id(black_box(message.as_bytes())))
    });
    criterion.bench_function("event/ed25519_verify_full", |b| {
        b.iter(|| verify_event(black_box(&event), None).expect("verify"))
    });
}

criterion_group!(benches, event_benchmarks);
criterion_main!(benches);
