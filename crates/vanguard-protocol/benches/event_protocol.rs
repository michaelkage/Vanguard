use criterion::{black_box, criterion_group, criterion_main, Criterion};
use ed25519_dalek::SigningKey;
use vanguard_protocol::{
    canonical_unsigned_event, canonicalize_payload_json, event_id, sign_event, verify_event,
    EventEnvelope, UnsignedEvent,
};

fn fixture() -> (SigningKey, EventEnvelope) {
    let key = SigningKey::from_bytes(&[11_u8; 32]);
    let event = sign_event(
        &key,
        "message.created",
        1_800_000_000_000,
        None,
        r#"{"body":"benchmark payload","sequence":42}"#,
    )
    .expect("sign fixture");
    (key, event)
}

fn event_benchmarks(criterion: &mut Criterion) {
    let (key, event) = fixture();

    let unsigned = UnsignedEvent {
        version: event.version,
        event_type: &event.event_type,
        author_public_key: &event.author_public_key,
        created_at_epoch_ms: event.created_at_epoch_ms,
        expires_at_epoch_ms: event.expires_at_epoch_ms,
        payload_canonical_json: &event.payload_canonical_json,
    };
    let canonical_message = canonical_unsigned_event(&unsigned).expect("encode fixture");

    criterion.bench_function("event/encode_unsigned", |b| {
        b.iter(|| canonical_unsigned_event(black_box(&unsigned)).expect("encode"))
    });
    criterion.bench_function("event/sha256_id", |b| {
        b.iter(|| event_id(black_box(canonical_message.as_bytes())))
    });
    criterion.bench_function("event/ed25519_sign", |b| {
        b.iter(|| {
            sign_event(
                black_box(&key),
                "message.created",
                1_800_000_000_000,
                None,
                r#"{"body":"benchmark payload","sequence":42}"#,
            )
            .expect("sign")
        })
    });
    criterion.bench_function("event/ed25519_verify_full", |b| {
        b.iter(|| verify_event(black_box(&event), None).expect("verify"))
    });
}

fn payload_benchmarks(criterion: &mut Criterion) {
    let payload_4k = format!(r#"{{"data":"{}","sequence":42}}"#, "x".repeat(4 * 1024));
    let payload_15k = format!(r#"{{"data":"{}","sequence":42}}"#, "x".repeat(15 * 1024));

    criterion.bench_function("payload/canonicalize_4k", |b| {
        b.iter(|| canonicalize_payload_json(black_box(&payload_4k)).expect("canonicalize"))
    });
    criterion.bench_function("payload/canonicalize_15k", |b| {
        b.iter(|| canonicalize_payload_json(black_box(&payload_15k)).expect("canonicalize"))
    });
}

criterion_group!(benches, event_benchmarks, payload_benchmarks);
criterion_main!(benches);
