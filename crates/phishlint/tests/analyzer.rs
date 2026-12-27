//! Your own brands, trusted sites and blocklist.

use phishlint::{Analyzer, Check, Report, SetupError, Verdict};

fn acme() -> Analyzer {
    Analyzer::new()
        .brand("Acme Bank", ["acmebank.example", "https://www.acme.co/"])
        .unwrap()
}

fn report(analyzer: &Analyzer, link: &str) -> Report {
    analyzer.analyze(link).unwrap_or_else(|e| panic!("{link}: {e}"))
}

#[test]
fn protects_your_own_brand() {
    let a = acme();
    for (link, check) in [
        ("https://acmebank-login.com", Check::BrandMisplaced),
        ("https://acmebank.example.verify-me.xyz", Check::BrandMisplaced),
        ("https://acmebank.evil.net", Check::BrandMisplaced),
        ("https://acrnebank.com", Check::BrandLookalike),
        ("https://acmebnk.com", Check::BrandLookalike),
        ("https://\u{430}cmebank.com", Check::Homoglyph),
        (
            "https://sites.google.com/view/acmebank-login",
            Check::BrandMisplaced,
        ),
        (
            "https://google.com/url?q=https://acmebank-login.com",
            Check::BrandMisplaced,
        ),
        // Built-in brands still work.
        ("https://paypa1.com", Check::BrandLookalike),
    ] {
        let r = report(&a, link);
        assert!(r.has(check) && r.verdict >= Verdict::Suspicious, "{link}: {r:?}");
    }
    for link in [
        "https://acmebank.example",
        "https://login.acmebank.example/account",
        "https://acme.co",
        "https://shop.acme.co",
    ] {
        assert_eq!(report(&a, link).score, 0, "{link}");
    }
    // Without the setting, nothing knows the name.
    assert!(
        !phishlint::analyze("https://acmebnk.com")
            .unwrap()
            .has(Check::BrandLookalike)
    );
}

#[test]
fn everyday_names_need_stronger_evidence() {
    let a = Analyzer::new()
        .common_word_brand("Signal", ["signal.org"])
        .unwrap();
    for link in [
        "https://signal.com",
        "https://signal-processing.com",
        "https://signals.com",
    ] {
        assert_eq!(report(&a, link).verdict, Verdict::NoSignals, "{link}");
    }
    assert_eq!(report(&a, "https://signal-login.com").verdict, Verdict::HighRisk);
}

#[test]
fn an_ordinary_word_can_be_your_brand() {
    let a = Analyzer::new().brand("Revolt", ["revolt.example"]).unwrap();
    assert!(report(&a, "https://revolt.com").has(Check::BrandMisplaced));
}

#[test]
fn trusted_sites_are_not_flagged_for_their_name() {
    let a = Analyzer::new()
        .trust("paypal-partner.xyz")
        .and_then(|a| a.trust("our-app.vercel.app"))
        .and_then(|a| a.trust("bit.ly"))
        .and_then(|a| a.trust("localhost"))
        .unwrap();
    for link in [
        "https://paypal-partner.xyz",
        "https://a.b.c.d.paypal-partner.xyz",
        "https://our-app.vercel.app",
        "https://bit.ly/abc",
        "http://localhost:3000",
    ] {
        assert_eq!(report(&a, link).verdict, Verdict::NoSignals, "{link}");
    }
    // Only that site, and only its name.
    for link in [
        "https://notpaypal-partner.xyz",
        "https://paypal-partner.xyz@evil.example",
        "https://paypal-partner.xyz.evil.top/paypal.com",
        "https://paypal-login.vercel.app",
    ] {
        assert!(report(&a, link).verdict >= Verdict::Suspicious, "{link}");
    }
}

#[test]
fn blocked_sites_and_pages_are_high_risk() {
    let a = [
        "Bad.example",
        "https://sites.google.com/view/bad-page/",
        "docs.example/forms?id=7",
        "zip",
    ]
    .into_iter()
    .try_fold(Analyzer::new().trust("bad.example").unwrap(), Analyzer::block)
    .unwrap();
    for link in [
        "https://bad.example/anything",
        "https://www.bad.example",
        "http://sites.google.com/view/bad-page",
        "https://sites.google.com/view/bad-page?utm=1#x",
        "https://docs.example/forms?id=7",
        "https://anything.zip",
        "https://google.com/url?q=https://bad.example",
        "https://example.com/?next=https://bad.example",
    ] {
        let r = report(&a, link);
        assert!(
            r.has(Check::Blocked) && r.verdict == Verdict::HighRisk,
            "{link}: {r:?}"
        );
    }
    for link in [
        "https://sites.google.com/view/bad-page-2",
        "https://sites.google.com/view",
        "https://docs.example/forms?id=8",
        "https://notbad.example",
    ] {
        assert!(!report(&a, link).has(Check::Blocked), "{link}");
    }
}

#[test]
fn refuses_settings_that_would_not_work() {
    let new = Analyzer::new;
    let err = |r: Result<Analyzer, SetupError>| r.unwrap_err();
    assert!(matches!(
        err(new().brand("ab", ["ab.com"])),
        SetupError::InvalidName(_)
    ));
    assert!(matches!(
        err(new().brand("ቴሌብር", ["a.et"])),
        SetupError::InvalidName(_)
    ));
    assert!(matches!(
        err(new().brand("Acme", Vec::<String>::new())),
        SetupError::NoDomains(_)
    ));
    assert!(matches!(
        err(new().trust("not a domain")),
        SetupError::InvalidDomain(_)
    ));
    assert!(matches!(
        err(new().trust("a.com/page")),
        SetupError::InvalidDomain(_)
    ));
    for shared in ["com", "co.uk", "github.io", "vercel.app"] {
        assert!(
            matches!(err(new().trust(shared)), SetupError::SharedDomain(_)),
            "{shared}"
        );
        assert!(
            matches!(err(new().brand("Acme", [shared])), SetupError::SharedDomain(_)),
            "{shared}"
        );
    }
}
