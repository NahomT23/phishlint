//! Time to run every check on one link.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};

fn bench(c: &mut Criterion) {
    let mut group = c.benchmark_group("one_link");
    for (name, link) in [
        (
            "ordinary",
            "https://www.example.com/articles/2026/12/some-title?page=2",
        ),
        ("official_brand", "https://www.paypal.com/signin"),
        ("fake_subdomain", "https://paypal.com.secure-login.xyz/verify"),
        ("lookalike", "https://paypa1-login.com/account"),
        ("foreign_letters", "https://p\u{430}ypal.com/"),
        (
            "everything",
            "https://user:pw@paypal.com.a.b.c.paypa1-login.xyz:4444/%6c%6f%67?u=https://other.test",
        ),
    ] {
        group.bench_function(name, |b| b.iter(|| phishlint::analyze(black_box(link))));
    }
    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
