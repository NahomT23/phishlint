//! Properties that must hold for any input at all.

use phishlint::{Verdict, analyze};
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
    fn a_brand_domain_in_front_is_always_high_risk(evil in "zq[a-z]{4,12}") {
        let r = analyze(&format!("https://paypal.com.{evil}.net/")).unwrap();
        prop_assert_eq!(r.verdict, Verdict::HighRisk);
    }
}
