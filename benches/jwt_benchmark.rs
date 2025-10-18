use criterion::{black_box, criterion_group, criterion_main, Criterion};

fn benchmark_jwt_generation(c: &mut Criterion) {
    c.bench_function("jwt_generation_placeholder", |b| {
        b.iter(|| {
            // Placeholder for now
            black_box(42);
        });
    });
}

criterion_group!(benches, benchmark_jwt_generation);
criterion_main!(benches);
