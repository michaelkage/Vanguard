use criterion::{black_box, criterion_group, criterion_main, Criterion};
use vanguard_session::hkdf_sha256;

fn session_benchmarks(criterion: &mut Criterion) {
    let ikm = [0x5a; 32];
    let salt = [0xa5; 32];
    let info = b"VANGUARD_PEER_TRAFFIC_KEYS_V2";
    criterion.bench_function("session/hkdf_sha256_104", |b| {
        b.iter(|| hkdf_sha256(black_box(&ikm), black_box(&salt), black_box(info), 104).unwrap())
    });
}

criterion_group!(benches, session_benchmarks);
criterion_main!(benches);
