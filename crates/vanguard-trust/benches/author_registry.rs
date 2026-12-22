use criterion::{black_box, criterion_group, criterion_main, Criterion};
use serde_json::Value;
use vanguard_trust::verify_snapshot;

const FIXTURE: &str = include_str!("../../../protocol/test-vectors/author-registry-v1.json");
const SERVER_KEY: &str = "MCowBQYDK2VwAyEAIVL40Zt5HSRFMkLhXy6rbLfP-ntqXtMAl5YOBpiB2xI";
const CAMPUS: &str = "vanguard-test-campus";
const NOW: u64 = 1_800_000_000_000;

fn registry_benchmarks(criterion: &mut Criterion) {
    let fixture: Value = serde_json::from_str(FIXTURE).expect("valid fixture");
    let wire = fixture["snapshotCanonicalJson"]
        .as_str()
        .expect("wire fixture");
    let verified =
        verify_snapshot(wire, SERVER_KEY, CAMPUS, NOW, 120_000, 300_000).expect("verify fixture");

    criterion.bench_function("trust/verify_signed_snapshot", |b| {
        b.iter(|| {
            verify_snapshot(black_box(wire), SERVER_KEY, CAMPUS, NOW, 120_000, 300_000)
                .expect("verify")
        })
    });
    criterion.bench_function("trust/active_author_lookup", |b| {
        b.iter(|| {
            verified.is_active(black_box(
                "MCowBQYDK2VwAyEA0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc",
            ))
        })
    });
}

criterion_group!(benches, registry_benchmarks);
criterion_main!(benches);
