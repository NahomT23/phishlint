//! Links inside messages, and links with visible text.

use phishlint::{Analyzer, Check, MAX_LINK_LEN, Verdict, analyze_text};

#[test]
fn scores_a_message_by_its_riskiest_link() {
    let text = "ሰላም! See https://example.com or log in at paypa1.com/login today.";
    let r = analyze_text(text);
    assert_eq!(r.links.len(), 2);
    assert_eq!((r.score, r.verdict), (r.links[1].report.score, Verdict::HighRisk));
    for link in &r.links {
        assert_eq!(&text[link.start..link.end], link.text);
    }
    let r = analyze_text("No links here, only someone@paypa1.com");
    assert_eq!((r.score, r.verdict, r.links.len()), (0, Verdict::NoSignals, 0));
}

#[test]
fn doubtful_links_are_reported_only_when_risky() {
    assert!(analyze_text("open src/main.rs and notes.zip").links.is_empty());
    assert_eq!(analyze_text("done.It is").links.len(), 0);
    assert_eq!(analyze_text("Paypal-Login.Top").verdict, Verdict::HighRisk);
}

#[test]
fn compares_visible_text_with_the_link() {
    let a = Analyzer::new().trust("click.partner.example").unwrap();
    let misleading = |link: &str, text: &str| {
        let r = a.analyze_with_text(link, text).unwrap();
        r.has(Check::MisleadingText).then_some(r.verdict)
    };
    assert_eq!(
        misleading("https://evil.net", "https://www.paypal.com/signin"),
        Some(Verdict::HighRisk)
    );
    assert_eq!(
        misleading("https://evil.net", "example.com"),
        Some(Verdict::Suspicious)
    );
    assert_eq!(
        misleading("https://google.com/url?q=https://evil.net", "paypal.com"),
        Some(Verdict::HighRisk)
    );
    for (link, text) in [
        ("https://www.paypal.com/a", "paypal.com"),
        ("https://paypal.me/a", "paypal.com"),
        ("https://evil.net", "Click here"),
        ("https://evil.net", ""),
        (
            "https://www.google.com/url?q=https://example.com/a",
            "example.com",
        ),
        ("https://click.partner.example/1", "paypal.com"),
    ] {
        assert_eq!(misleading(link, text), None, "{link} {text}");
    }
    let r = analyze_text("Hi! [https://paypal.com](https://evil.net/a) thanks");
    assert!(r.links[1].report.has(Check::MisleadingText), "{r:?}");
}

#[test]
fn padding_does_not_hide_a_link() {
    let long = format!("https://paypa1.com/{}", "a".repeat(MAX_LINK_LEN));
    let r = analyze_text(&long);
    assert_eq!(r.verdict, Verdict::HighRisk);
    assert!(r.links[0].report.has(Check::LongLink));
    let hidden = format!("https://{}@evil.net", "a".repeat(MAX_LINK_LEN));
    assert!(analyze_text(&hidden).verdict >= Verdict::Suspicious);
}

#[test]
fn stays_fast_on_hostile_text() {
    // Slow growth here would let one message hang a bot.
    for piece in [
        "a.co,",
        "https://a.co,",
        "https://a?",
        ")",
        "[",
        "](",
        "a@",
        "http",
        "a.",
        "በ",
        "[.]",
        "https://a/https://b;",
    ] {
        let text = piece.repeat(200_000 / piece.len());
        let start = std::time::Instant::now();
        let _ = analyze_text(&text);
        assert!(start.elapsed().as_secs() < 20, "{piece}: {:?}", start.elapsed());
    }
}
