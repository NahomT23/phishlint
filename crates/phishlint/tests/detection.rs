//! What users see: phishing links are flagged and ordinary links are not.

use phishlint::{AnalyzeError, Check, Report, Verdict, analyze};

fn report(link: &str) -> Report {
    analyze(link).unwrap_or_else(|e| panic!("{link}: {e}"))
}

// One table of examples is easier to read than several short tests.
#[allow(clippy::too_many_lines)]
#[test]
fn flags_phishing_links_for_the_right_reason() {
    use Check::*;
    for (link, check, at_least) in [
        (
            "https://paypal.com.secure-login.xyz/verify",
            BrandMisplaced,
            Verdict::HighRisk,
        ),
        (
            "https://www.paypal.com-verify.top",
            BrandMisplaced,
            Verdict::HighRisk,
        ),
        (
            "https://usps.com-track.top/pay",
            BrandMisplaced,
            Verdict::HighRisk,
        ),
        ("paypal-login.com", BrandMisplaced, Verdict::HighRisk),
        (
            "https://appleid-verify.support",
            BrandMisplaced,
            Verdict::HighRisk,
        ),
        ("https://usps-redelivery.com", BrandMisplaced, Verdict::HighRisk),
        (
            "https://metamask-wallet.vercel.app",
            BrandMisplaced,
            Verdict::HighRisk,
        ),
        (
            "https://microsoft.account-check.com",
            BrandMisplaced,
            Verdict::Suspicious,
        ),
        ("https://netflix.shop", BrandMisplaced, Verdict::Suspicious),
        ("https://telebirr-bonus.com", BrandMisplaced, Verdict::HighRisk),
        ("https://paypa1.com", BrandLookalike, Verdict::HighRisk),
        ("https://rnicrosoft.com", BrandLookalike, Verdict::HighRisk),
        ("https://arnazon.com", BrandLookalike, Verdict::HighRisk),
        ("https://faceboook.com", BrandLookalike, Verdict::Suspicious),
        ("https://pay-pal.com", BrandLookalike, Verdict::Suspicious),
        ("https://p\u{430}ypal.com", Homoglyph, Verdict::HighRisk),
        ("https://xn--80ak6aa92e.com", Homoglyph, Verdict::HighRisk), // Cyrillic "apple"
        ("https://kl\u{430}rna.com", Homoglyph, Verdict::HighRisk),
        ("https://p\u{e0}ypal.com", Homoglyph, Verdict::HighRisk),
        (
            "https://\u{43c}y\u{455}hop.com",
            MixedScripts,
            Verdict::Suspicious,
        ),
        ("https://paypal.com@evil.example", UserInfo, Verdict::HighRisk),
        ("https://user@example.com", UserInfo, Verdict::Suspicious),
        ("https://mybank%2ecom@evil.example", UserInfo, Verdict::HighRisk),
        ("http:3405803785/", ObfuscatedIp, Verdict::HighRisk),
        ("javascript:1/alert(1)", DangerousScheme, Verdict::HighRisk),
        ("\u{feff}https://paypa1.com", BrandLookalike, Verdict::HighRisk),
        ("hxxps[://]paypa1[.]com", BrandLookalike, Verdict::HighRisk),
        (
            "https://\u{43c}y\u{448}\u{43e}\u{43f}.p\u{430}ypal.evil.net",
            Homoglyph,
            Verdict::HighRisk,
        ),
        (
            "https://paypal.com\u{30ce}login.evil.net",
            MixedScripts,
            Verdict::Suspicious,
        ),
        (
            "https://pay\u{ad}pal.b\u{fc}cher.com",
            Encoding,
            Verdict::HighRisk,
        ),
        ("https://okta.acme-login.com", BrandMisplaced, Verdict::Suspicious),
        (
            "https://gitlab.something.pages.dev",
            BrandMisplaced,
            Verdict::Suspicious,
        ),
        (
            "https://example.com/?a=https://example.com&u=https://evil.net",
            EmbeddedUrl,
            Verdict::NoSignals,
        ),
        (
            "https://example.com/?u=//evil.net",
            EmbeddedUrl,
            Verdict::NoSignals,
        ),
        ("http://203.0.113.9/login", IpHost, Verdict::Suspicious),
        ("http://[2001:db8::1]/", IpHost, Verdict::Suspicious),
        ("http://3405803785/", ObfuscatedIp, Verdict::HighRisk),
        ("http://0xcb.0x0.0x71.0x9/", ObfuscatedIp, Verdict::HighRisk),
        ("https://ex%61mple.com", Encoding, Verdict::Suspicious),
        ("https://\u{ff45}xample.com", Encoding, Verdict::Suspicious),
        (
            "https://example.com/%6c%6f%67%69%6e",
            Encoding,
            Verdict::NoSignals,
        ),
        ("javascript:alert(1)", DangerousScheme, Verdict::HighRisk),
        ("data:text/html,hi", DangerousScheme, Verdict::HighRisk),
        ("https://secure-login.xyz", RiskyTld, Verdict::Suspicious),
        ("https://secure-login.xyz", LureWords, Verdict::Suspicious),
        ("https://bit.ly/3abc", Shortener, Verdict::Suspicious),
        ("https://a.b.c.d.example.com", ManySubdomains, Verdict::NoSignals),
        ("https://my-new-cheap-shoes.com", ManyHyphens, Verdict::NoSignals),
        ("https://4wpv-l5h-93tr.pages.dev", RandomName, Verdict::Suspicious),
        (
            "https://binancelivetrade.blogspot.com",
            BrandMisplaced,
            Verdict::Suspicious,
        ),
        ("https://something.pages.dev", SharedHosting, Verdict::NoSignals),
        (
            "https://example.com/go?u=https%3A%2F%2Fother.test%2F",
            EmbeddedUrl,
            Verdict::NoSignals,
        ),
        ("https://example.com:4444", UnusualPort, Verdict::NoSignals),
        ("hxxps://paypa1[.]com", BrandLookalike, Verdict::HighRisk),
    ] {
        let r = report(link);
        assert!(r.has(check), "{link}: expected {check}, got {r:?}");
        assert!(r.verdict >= at_least, "{link}: expected {at_least}, got {r:?}");
    }
}

#[test]
fn leaves_ordinary_links_alone() {
    for link in [
        "https://www.paypal.com/signin",
        "https://accounts.google.com/v3/signin",
        "https://www.google.de",
        "https://www.amazon.co.uk/gp/help",
        "https://login.microsoftonline.com/common/oauth2",
        "https://www.hsbc.co.uk",
        "https://github.com/rust-lang/rust",
        "https://en.wikipedia.org/wiki/PayPal",
        "https://www.bbc.com/news",
        "https://www.combanketh.et",
        "https://www.tax.service.gov.uk",
        "https://m\u{fc}nchen.de",
        "https://\u{43f}\u{440}\u{438}\u{43c}\u{435}\u{440}.\u{440}\u{444}",
        "https://\u{4f8b}\u{3048}.jp",
        "https://medium.com/@someone/post",
        "https://pineapple.com",
        "https://cloud.gov",
        "https://www.switch.ch",
        "https://my-app-v2.vercel.app",
        "https://login.example.com",
        "https://example.com/search?q=100%25+cotton",
        "http://localhost:3000",
        "http://192.168.1.1",
        "http://169.254.1.1/",
        "http://[fd00::1]/",
        "http://[fe80::1]/",
        "http://[::ffff:127.0.0.1]/",
        "https://tokyo\u{6771}\u{4eac}.jp",
        "https://qq\u{97f3}\u{4e50}.com",
        "https://kbs\u{bc29}\u{c1a1}.kr",
        "https://trust.com",
        "https://www.revolution.com",
        "https://helpwise.io",
        "https://zoominfo.com",
        "https://gitlab.gnome.org",
        "https://pagseguro.uol.com.br",
        "https://docs.rs/url/latest/url/",
        "https://example.com/login?next=https%3A%2F%2Fwww.example.com%2Fhome",
    ] {
        let r = report(link);
        assert_eq!(r.verdict, Verdict::NoSignals, "{link}: {r:?}");
    }
}

#[test]
fn shared_hosting_is_never_treated_as_the_brand() {
    assert_eq!(
        report("https://paypal-login.github.io").verdict,
        Verdict::HighRisk
    );
    assert!(report("https://anything.github.io").has(Check::SharedHosting));
}

#[test]
fn reasons_only_say_what_is_true() {
    let r = report("http://203.0.113.9/login?next=http://203.0.113.9/home");
    assert!(!r.has(Check::EmbeddedUrl), "{r:?}");
    let r = report("https://paypal24.com");
    assert!(r.reasons[0].message.contains("a number"), "{r:?}");
}

#[test]
fn reports_are_consistent() {
    let r = report("https://user:pw@paypal.com.a.b.c.paypa1-login.xyz:4444/%6c%6f%67?u=https://other.test");
    assert_eq!(r.score, 100);
    assert!(r.reasons.is_sorted_by_key(|r| std::cmp::Reverse(r.weight)));
    assert_eq!(r.host.as_deref(), Some("paypal.com.a.b.c.paypa1-login.xyz"));
    assert_eq!(r.domain.as_deref(), Some("paypa1-login.xyz"));
}

#[test]
fn explains_errors() {
    assert_eq!(analyze(""), Err(AnalyzeError::Empty));
    assert_eq!(analyze("mailto:a@b.com"), Err(AnalyzeError::UnsupportedScheme));
    assert_eq!(
        analyze("not a link").unwrap_err().to_string(),
        "this is not a valid link"
    );
}

#[cfg(feature = "serde")]
#[test]
fn json_names_match_as_str() {
    let r = report("https://paypal.com.secure-login.xyz");
    let json = serde_json::to_value(&r).unwrap();
    assert_eq!(json["verdict"], r.verdict.as_str());
    assert_eq!(json["reasons"][0]["check"], r.reasons[0].check.as_str());
}
