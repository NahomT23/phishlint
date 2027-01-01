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
        ("https://teiegram.com", BrandLookalike, Verdict::HighRisk),
        ("https://telegrem.com", BrandLookalike, Verdict::Suspicious),
        (
            "https://apple-account-check.com",
            BrandMisplaced,
            Verdict::Suspicious,
        ),
        (
            "https://ledzer-live.square.site",
            BrandLookalike,
            Verdict::Suspicious,
        ),
        (
            "https://trezoorr--thego.gitbook.io",
            BrandLookalike,
            Verdict::Suspicious,
        ),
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
        // "PayPal official" and "Amazon Japan login"
        (
            "https://paypal\u{516c}\u{5f0f}.com",
            BrandMisplaced,
            Verdict::Suspicious,
        ),
        (
            "https://amazon\u{65e5}\u{672c}-login.net",
            BrandMisplaced,
            Verdict::Suspicious,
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
        ("https://t.co/3abc", Shortener, Verdict::Suspicious),
        ("https://lnkd.in/3abc", Shortener, Verdict::Suspicious),
        ("https://a.b.c.d.example.com", ManySubdomains, Verdict::NoSignals),
        ("https://my-new-cheap-shoes.com", ManyHyphens, Verdict::NoSignals),
        ("https://4wpv-l5h-93tr.pages.dev", RandomName, Verdict::Suspicious),
        (
            "https://binancelivetrade.blogspot.com",
            BrandMisplaced,
            Verdict::Suspicious,
        ),
        (
            "https://roblox.com.gr/users/1/profile",
            BrandMisplaced,
            Verdict::Suspicious,
        ),
        ("https://support-appleld.info", BrandLookalike, Verdict::HighRisk),
        (
            "https://outlook.webaccess-alert.com",
            BrandMisplaced,
            Verdict::Suspicious,
        ),
        (
            "https://something.workers.dev/facebook.com-10245.html",
            BrandMisplaced,
            Verdict::Suspicious,
        ),
        (
            "https://someone.github.io/paypal-login/",
            BrandMisplaced,
            Verdict::Suspicious,
        ),
        ("https://1z42z41aa.pages.dev", RandomName, Verdict::Suspicious),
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
        "https://telegrams.com",
        "https://telegraf.rs",
        "https://cooking-app.vercel.app",
        "https://apple-pie-recipes.com",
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
        "https://outlook.example.com",
        "https://someone.github.io/netflix-clone/",
        "https://wojciech-szczepanski.github.io",
        "https://ivanticloud.com",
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
fn flags_programs_and_app_links() {
    for (link, check, verdict) in [
        (
            "https://smallshop.com/invoice.pdf.exe",
            Check::RiskyDownload,
            Verdict::Suspicious,
        ),
        (
            "https://smallshop.com/a.pdf%20%20%20.SCR?x=1",
            Check::RiskyDownload,
            Verdict::Suspicious,
        ),
        (
            "https://something.pages.dev/update.apk",
            Check::RiskyDownload,
            Verdict::Suspicious,
        ),
        (
            "https://smallshop.com/setup.exe",
            Check::RiskyDownload,
            Verdict::NoSignals,
        ),
        (
            "ms-word:ofe|u|https://evil.net/x.docm",
            Check::AppLink,
            Verdict::Suspicious,
        ),
        (
            "MS-Excel:ofv|u|https://paypa1.com/x",
            Check::BrandLookalike,
            Verdict::HighRisk,
        ),
        (
            "search-ms:query=x&crumb=location:\\\\evil.net",
            Check::AppLink,
            Verdict::HighRisk,
        ),
        (
            "ms-appinstaller:?source=https://evil.net/a.appx",
            Check::AppLink,
            Verdict::HighRisk,
        ),
        (
            "intent://evil.net/a#Intent;scheme=https;end",
            Check::AppLink,
            Verdict::Suspicious,
        ),
        (
            "ms-word:ofe|u|https://contoso.sharepoint.com/a.docx",
            Check::AppLink,
            Verdict::NoSignals,
        ),
    ] {
        let r = report(link);
        assert!(r.has(check), "{link}: {r:?}");
        assert_eq!(r.verdict, verdict, "{link}: {r:?}");
    }
    let r = report("ms-word:ofe|u|https://evil.net/x.docm");
    assert_eq!(
        (r.url, r.destination.as_deref()),
        (None, Some("https://evil.net/x.docm"))
    );
    for link in [
        "https://smallshop.com/invoice.pdf",
        "https://smallshop.com/.exe",
        "https://github.com/a/b/releases/download/v1/setup.exe",
        "https://smallshop.com/exe",
    ] {
        assert!(!report(link).has(Check::RiskyDownload), "{link}");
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
fn looks_inside_known_redirects() {
    let nested = |link: &str| {
        let link: String = url::form_urlencoded::byte_serialize(link.as_bytes()).collect();
        format!("https://www.google.com/url?q={link}")
    };
    for link in [
        "https://google.com/url?q=https://paypa1.com",
        "https://www.google.co.uk/url?sa=t&url=https%3A%2F%2Fpaypa1.com%2F",
        "https://www.google.com/url?q=paypa1.com",
        "https://www.google.com/amp/s/paypa1.com/login",
        "https://www.youtube.com/redirect?q=https%3A%2F%2Fpaypa1.com",
        "https://l.facebook.com/l.php?u=https%3A%2F%2Fpaypa1.com",
        "https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fpaypa1.com",
        "https://www.bing.com/ck/a?!&&p=1&u=a1aHR0cHM6Ly9wYXlwYTEuY29t&ntb=1",
        "https://www.googleadservices.com/pagead/aclk?sa=L&adurl=https://paypa1.com",
        "https://translate.google.com/translate?sl=auto&u=https://paypa1.com",
        &nested("https://google.com/url?q=https://paypa1.com"),
    ] {
        let r = report(link);
        assert!(r.has(Check::BrandLookalike), "{link}: {r:?}");
        assert_eq!(r.verdict, Verdict::HighRisk, "{link}: {r:?}");
    }
    for link in [
        "https://www.google.com/url?q=https://www.nytimes.com/section/world&sa=D",
        "https://www.google.com/url?q=https://accounts.google.com/",
        "https://www.google.de/url?q=https://something.pages.dev",
        "https://www.google.com/search?q=paypa1.com",
        "https://l.facebook.com/l.php?u=https%3A%2F%2Fwww.paypal.com%2Fsignin",
        "https://www.google.com/url?q=",
        "https://www.bing.com/ck/a?u=a1L2ltYWdlcw",
        "https://www.bing.com/ck/a?u=a1!!",
        "https://googleads.g.doubleclick.net/pcs/click?adurl=https://www.nytimes.com",
        "https://www.google.com/url?q=not+a+link.",
    ] {
        let r = report(link);
        assert_eq!(r.verdict, Verdict::NoSignals, "{link}: {r:?}");
    }
    // Deep nesting stops instead of looping.
    let deep = (0..6).fold("https://paypa1.com".to_owned(), |link, _| nested(&link));
    assert!(!report(&deep).has(Check::BrandLookalike));
}

#[test]
fn spots_brands_on_trusted_hosts_where_anyone_can_publish() {
    for link in [
        "https://sites.google.com/view/paypal-login",
        "https://sites.google.com/view/PayPal_Login/home",
        "https://sites.google.com/view/my-page/paypa1",
        "https://storage.googleapis.com/paypal-login/index.html",
        "https://s3.us-east-1.amazonaws.com/netflix-billing/a.html",
        "https://telegra.ph/PayPal-login-12-01",
        "https://paypal-login.sharepoint.com",
    ] {
        let r = report(link);
        assert!(r.has(Check::BrandMisplaced), "{link}: {r:?}");
        assert!(r.verdict >= Verdict::Suspicious, "{link}: {r:?}");
    }
    for link in [
        "https://sites.google.com/view/our-school-garden/home",
        "https://sites.google.com/view/google-classroom-login",
        "https://sites.google.com/view/why-paypal-grew",
        "https://sites.google.com/view/amazon-river-study",
        "https://docs.google.com/document/d/1a2b3c/edit",
        "https://telegra.ph/How-Netflix-started-05-12",
        "https://contoso.sharepoint.com/sites/paypal",
        "https://contoso.atlassian.net/wiki/spaces/paypal-login",
    ] {
        let r = report(link);
        assert_eq!(r.verdict, Verdict::NoSignals, "{link}: {r:?}");
    }
}

#[test]
fn notes_a_brand_on_a_country_ending_without_changing_the_verdict() {
    for link in [
        "https://paypal.io",
        "https://netflix.co",
        "https://google.de",
        "https://www.amazon.co.uk",
        // 25 points from other checks: one more real point would be Suspicious.
        "https://www.google.de/search?u=//example.net&q=%6c%6f%67",
    ] {
        let r = report(link);
        assert!(r.has(Check::UnconfirmedBrand), "{link}: {r:?}");
        assert_eq!(r.verdict, Verdict::NoSignals, "{link}: {r:?}");
    }
    for link in [
        "https://paypal.co",
        "https://www.paypal.co/signin",
        "https://wise.io",
    ] {
        assert_eq!(report(link).score, 0, "{link}");
    }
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
fn gives_what_a_link_card_needs() {
    let url = |link: &str| report(link).url;
    assert_eq!(
        url("example.com/a b").as_deref(),
        Some("https://example.com/a%20b")
    );
    assert_eq!(
        url("hxxp://example[.]com").as_deref(),
        Some("http://example.com/")
    );
    // Never offered as something to click.
    assert_eq!(url("javascript:alert(1)"), None);

    let r = report(
        "https://www.google.com/url?q=https%3A%2F%2Fl.facebook.com%2Fl.php%3Fu%3Dhttps%253A%252F%252Fpaypa1.com%252Fx",
    );
    assert_eq!(r.destination.as_deref(), Some("https://paypa1.com/x"));
    assert_eq!(r.host.as_deref(), Some("www.google.com"));
    assert_eq!(report("https://example.com/?u=https://a.com").destination, None);

    for link in [
        "https://paypa1.com",
        "https://paypal.io",
        "https://paypal-login.com",
        "https://paypal.com.evil.net",
        "https://paypal.evil.net",
        "https://p\u{430}ypal.com",
        "https://evil.net/paypal.com",
        "https://telegra.ph/PayPal-login-12-01",
    ] {
        assert_eq!(report(link).reasons[0].brand.as_deref(), Some("PayPal"), "{link}");
    }
    assert_eq!(report("https://bit.ly/a").reasons[0].brand, None);
}

#[test]
fn flags_badly_written_links_whatever_the_name() {
    for (link, host) in [
        ("htp://smallshop.com", "smallshop.com"),
        ("ttps://smallshop.com/a", "smallshop.com"),
        ("htttps://smallshop.com", "smallshop.com"),
        ("https//smallshop.com", "smallshop.com"),
        ("https/smallshop.com", "smallshop.com"),
        ("https:/smallshop.com", "smallshop.com"),
        ("https:smallshop.com", "smallshop.com"),
        ("https:///smallshop.com", "smallshop.com"),
        ("https::/smallshop.com", "smallshop.com"),
        ("https;//smallshop.com", "smallshop.com"),
        ("https:\\\\smallshop.com", "smallshop.com"),
        ("hxxps://smallshop[.]com", "smallshop.com"),
        ("https://smallshop..com", "smallshop..com"),
        ("https://smallshop,com", "smallshop,com"),
        ("https://smallshop.c0m", "smallshop.c0m"),
        ("smallshop.con", "smallshop.con"),
        ("https://https://smallshop.com", "smallshop.com"),
        ("https://http//smallshop.com", "smallshop.com"),
        ("https://smallshop.com\\@evil.net", "smallshop.com"),
        ("smallshop.com\\a", "smallshop.com"),
        ("https://-smallshop.com", "-smallshop.com"),
    ] {
        let r = report(link);
        assert!(r.has(Check::Malformed), "{link}: {r:?}");
        assert_eq!(r.verdict, Verdict::Suspicious, "{link}: {r:?}");
        assert_eq!(r.host.as_deref(), Some(host), "{link}");
    }
    let r = report("https://www.smallshop.com.other.net");
    assert!(
        r.has(Check::DisguisedHost) && r.verdict == Verdict::Suspicious,
        "{r:?}"
    );
    // Other warning signs still count.
    assert_eq!(report("https//paypa1.com").verdict, Verdict::HighRisk);

    for link in [
        "smallshop.com",
        "//smallshop.com",
        "HTTPS://smallshop.com",
        "http://smallshop.com:8080/a//b",
        "https://httpbin.org",
        "http.cat/404",
        "http://http:8080/",
        "https://web.archive.org/web/2024/https://smallshop.com",
        "https://www.google.com.hk",
        "https://shop.example.com.et",
        "https://com.example.org",
        "http://printer.local",
        "http://intranet/",
        "https://my_page.example.com",
        "https://xn--e1afmkfd.xn--p1ai",
    ] {
        let r = report(link);
        assert!(
            !r.has(Check::Malformed) && !r.has(Check::DisguisedHost),
            "{link}: {r:?}"
        );
    }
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
