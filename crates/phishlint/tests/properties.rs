//! Properties that must hold for any input at all.

use phishlint::{Verdict, analyze, analyze_text};
use proptest::prelude::*;

proptest! {
    #[test]
    fn never_panics_on_any_text(text in any::<String>()) {
        if let Ok(r) = analyze(&text) {
            prop_assert!(r.score <= 100);
        }
    }

    #[test]
    fn handles_link_shaped_text(text in "(hxxp|http|https|)(:|\\[:\\])?[/\\\\]{0,3}([a-z0-9.%@:\\[\\]а-я-]{0,40})([/?#][ -~]{0,30})?") {
        let _ = analyze(&text);
    }

    #[test]
    fn found_links_match_the_text(text in "([a-zአ領а。.,:;/?#@()\\[\\]*_ -]|https://|paypa1\\.com|hxxp|\\[\\.\\]|\u{200b}){0,40}") {
        let report = analyze_text(&text);
        let mut last = 0;
        for link in &report.links {
            prop_assert!(link.start >= last && link.end > link.start);
            prop_assert_eq!(&text[link.start..link.end], &link.text);
            last = link.end;
        }
    }

    #[test]
    fn a_link_is_found_between_any_words(before in "[a-z ,(]{0,12} ", after in "[ ,.!?)]{0,3}( [a-z ]{0,12})?") {
        let text = format!("{before}https://paypa1.com/x{after}");
        prop_assert_eq!(analyze_text(&text).verdict, Verdict::HighRisk);
    }

    #[test]
    fn a_brand_domain_in_front_is_always_high_risk(evil in "zq[a-z]{4,12}") {
        let r = analyze(&format!("https://paypal.com.{evil}.net/")).unwrap();
        prop_assert_eq!(r.verdict, Verdict::HighRisk);
    }
}
