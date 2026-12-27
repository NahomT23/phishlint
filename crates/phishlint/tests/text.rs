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
    assert_eq!(analyze_text("open src/main.rs and notes.zip").links.len(), 0);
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
fn finds_badly_written_links_in_messages() {
    for (text, link, url) in [
        (
            "go to htp://smallshop.com now",
            "htp://smallshop.com",
            "http://smallshop.com/",
        ),
        (
            "go to https//smallshop.com/a, ok",
            "https//smallshop.com/a",
            "https://smallshop.com/a",
        ),
        (
            "go to https:/smallshop.com.",
            "https:/smallshop.com",
            "https://smallshop.com/",
        ),
        (
            "(https:smallshop.com)",
            "https:smallshop.com",
            "https://smallshop.com/",
        ),
        (
            "go to smallshop .com now",
            "smallshop .com",
            "https://smallshop.com/",
        ),
        ("smallshop . com", "smallshop . com", "https://smallshop.com/"),
        ("smallshop dot com", "smallshop dot com", "https://smallshop.com/"),
        (
            "smallshop (dot) shop!",
            "smallshop (dot) shop",
            "https://smallshop.shop/",
        ),
        (
            "smallshop .shop/pay today",
            "smallshop .shop/pay",
            "https://smallshop.shop/pay",
        ),
        (
            "https://smallshop .com/x",
            "https://smallshop .com/x",
            "https://smallshop.com/x",
        ),
        ("በsmallshop .com ይግቡ", "smallshop .com", "https://smallshop.com/"),
        (
            "https://smallshop.c0m",
            "https://smallshop.c0m",
            "https://smallshop.c0m/",
        ),
    ] {
        let r = analyze_text(text);
        assert_eq!(r.links.len(), 1, "{text}: {r:?}");
        let found = &r.links[0];
        assert_eq!(
            (found.text.as_str(), &text[found.start..found.end]),
            (link, link),
            "{text}"
        );
        assert_eq!(found.report.url.as_deref(), Some(url), "{text}");
        assert!(found.report.has(Check::Malformed), "{text}: {r:?}");
        assert!(r.verdict >= Verdict::Suspicious, "{text}: {r:?}");
    }
    assert_eq!(
        analyze_text("type paypa1 .top in your browser").verdict,
        Verdict::HighRisk
    );
}

#[test]
fn ordinary_sentences_are_not_split_links() {
    for text in [
        "I bought the .com domain and a .org too",
        "our .com is down",
        "the dot com bubble, early dot com era",
        "Amazon dot com company history",
        "I use .net and Microsoft .NET and asp .net core",
        "Thanks. info below. online now. shop later . site is up",
        "I like it .so do you",
        "connect the dot in this picture",
        "polka dot shoes and a red dot on top",
        "edit the .env and .me files, or config .rs",
        "It works on http/2 and HTTP/1.1.",
        "http and https/tls are different",
        "See https://example.com...and https://example.com,then https://example.com.Then",
        "either/or.this and/or.that",
        "cp -r .next/static out",
        "https://example.com .com",
        "wait . . . what",
    ] {
        let r = analyze_text(text);
        assert_eq!(r.verdict, Verdict::NoSignals, "{text}: {r:?}");
    }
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
        "a .com ",
        "ab .com ",
        " . ",
        " dot com",
        "http//a.co/",
        "https:/",
        "https://a.co,x",
        "https://a/https://b;",
    ] {
        let text = piece.repeat(100_000 / piece.len());
        let start = std::time::Instant::now();
        let _ = analyze_text(&text);
        assert!(start.elapsed().as_secs() < 10, "{piece}: {:?}", start.elapsed());
    }
}
