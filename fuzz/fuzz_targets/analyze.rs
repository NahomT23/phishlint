#![no_main]

libfuzzer_sys::fuzz_target!(|text: &str| {
    if let Ok(report) = phishlint::analyze(text) {
        assert!(report.score <= 100);
        assert_eq!(report.score == 0, report.reasons.is_empty());
    }
});
