use criterion::{black_box, criterion_group, criterion_main, Criterion};
use vanguard_wire::{decode_frame_prefix, encode_frame, MAX_FRAME_BYTES};

fn frame_benchmarks(criterion: &mut Criterion) {
    let payload_1k = vec![0x5a; 1024];
    let encoded_1k = encode_frame(&payload_1k).expect("encode 1 KiB fixture");
    let payload_max = vec![0xa5; MAX_FRAME_BYTES];
    let encoded_max = encode_frame(&payload_max).expect("encode max fixture");

    criterion.bench_function("wire/encode_1k", |b| {
        b.iter(|| encode_frame(black_box(&payload_1k)).expect("encode"))
    });
    criterion.bench_function("wire/decode_prefix_1k", |b| {
        b.iter(|| decode_frame_prefix(black_box(&encoded_1k)).expect("decode"))
    });
    criterion.bench_function("wire/encode_24k", |b| {
        b.iter(|| encode_frame(black_box(&payload_max)).expect("encode"))
    });
    criterion.bench_function("wire/decode_prefix_24k", |b| {
        b.iter(|| decode_frame_prefix(black_box(&encoded_max)).expect("decode"))
    });
}

criterion_group!(benches, frame_benchmarks);
criterion_main!(benches);
