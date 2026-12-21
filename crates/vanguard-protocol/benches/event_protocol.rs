use criterion::{black_box, criterion_group, criterion_main, Criterion};
use ed25519_dalek::SigningKey;
use vanguard_protocol::{sign_event, verify_event, EventEnvelope};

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

criterion_group!(benches, event_benchmarks);
criterion_main!(benches);
