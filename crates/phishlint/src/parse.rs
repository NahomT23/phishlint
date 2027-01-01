//! Turns pasted text into a link, following browser rules (WHATWG URL).

use std::{borrow::Cow, net::IpAddr};

use url::{Host, Url};

use crate::{
    AnalyzeError,
    matching::one_edit_apart,
    suffix::{self, Kind},
};

/// Longest accepted input, in bytes.
pub const MAX_LINK_LEN: usize = 8192;
/// Schemes that browsers open or run even when only digits follow the colon.
const DANGEROUS_SCHEMES: [&str; 3] = ["javascript", "data", "vbscript"];
/// Schemes that open an app, which can then load a file from the link, with what
/// they open and whether attackers are their main users.
const APP_SCHEMES: [(&str, &str, bool); 7] = [
    ("ms-word", "Word", false),
    ("ms-excel", "Excel", false),
    ("ms-powerpoint", "PowerPoint", false),
    ("intent", "an Android app", false),
    ("ms-appinstaller", "the Windows app installer", true),
    ("ms-msdt", "a Windows repair tool", true),
    ("search-ms", "Windows file search", true),
];
/// DNS cannot resolve longer names, so no real page has one.
const MAX_HOST_LEN: usize = 253;

pub(crate) enum Link {
    /// `javascript:` and similar, with the scheme name.
    Dangerous(&'static str),
    App(AppLink),
    Web(Box<WebLink>),
}

/// A link that opens an app instead of a browser.
pub(crate) struct AppLink {
    /// What it opens, in plain language.
    pub app: &'static str,
    pub often_abused: bool,
    /// The address it gives to the app.
    pub target: Option<Box<WebLink>>,
}

pub(crate) struct WebLink {
    pub url: Url,
    /// The host exactly as written, before a browser tidies it.
    pub raw_host: String,
    pub host: HostInfo,
    /// What is wrong with the way the link is written, in plain language.
    pub mistake: Option<String>,
}

pub(crate) enum HostInfo {
    Ip(IpAddr),
    Name(Name),
}

pub(crate) struct Name {
    /// Lowercase ASCII form, without a trailing dot.
    pub ascii: String,
    /// Same name with `xn--` labels decoded.
    pub unicode: String,
    /// Where the registrable domain starts in `ascii`.
    domain_start: usize,
    /// Where the public suffix starts in `ascii`.
    suffix_start: usize,
    /// The suffix belongs to a company that hosts other people's pages.
    pub shared_hosting: bool,
    /// The whole name is a public suffix, such as `com` or `github.io`.
    pub bare_suffix: bool,
    /// The ending really exists.
    pub known_suffix: bool,
}

impl Name {
    fn new(ascii: &str) -> Self {
        let ascii = ascii.trim_end_matches('.').to_owned();
        let (unicode, _) = idna::domain_to_unicode(&ascii);
        let (suffix_len, kind) = suffix::find(&ascii);
        // A bare suffix or a single label, such as `github.io` or `localhost`, has
        // nothing in front that somebody registered.
        // Neither has an empty label, as in `.com`.
        let bare = ascii[..ascii.len() - suffix_len]
            .strip_suffix('.')
            .is_none_or(|name| name.is_empty() || name.ends_with('.'));
        let (domain_len, suffix_len) = if bare {
            (ascii.len(), ascii.rfind('.').map_or(0, |i| ascii.len() - i - 1))
        } else {
            let name = &ascii[..ascii.len() - suffix_len - 1];
            let label = name.len() - name.rfind('.').map_or(0, |i| i + 1);
            (label + 1 + suffix_len, suffix_len)
        };
        Self {
            domain_start: ascii.len() - domain_len,
            suffix_start: ascii.len() - suffix_len,
            ascii,
            unicode,
            shared_hosting: !bare && kind == Kind::Hosting,
            bare_suffix: bare && kind != Kind::Unknown,
            known_suffix: kind != Kind::Unknown,
        }
    }

    /// `secure-login.xyz` in `paypal.com.secure-login.xyz`.
    pub fn domain(&self) -> &str {
        &self.ascii[self.domain_start..]
    }

    /// `secure-login` in `paypal.com.secure-login.xyz`.
    pub fn label(&self) -> &str {
        self.ascii[self.domain_start..self.suffix_start].trim_end_matches('.')
    }

    /// `xyz` in `paypal.com.secure-login.xyz`.
    pub fn suffix(&self) -> &str {
        &self.ascii[self.suffix_start..]
    }

    /// `paypal.com` in `paypal.com.secure-login.xyz`.
    pub fn subdomain(&self) -> &str {
        self.ascii[..self.domain_start].trim_end_matches('.')
    }
}

pub(crate) fn parse(input: &str) -> Result<Link, AnalyzeError> {
    if input.len() > MAX_LINK_LEN {
        return Err(AnalyzeError::TooLong);
    }
    let input = input.trim_matches(is_invisible);
    if input.is_empty() {
        return Err(AnalyzeError::Empty);
    }
    // Browsers drop these anywhere in a link, so `java\nscript:` still runs.
    let mut text = Cow::Borrowed(input);
    if text.contains(['\t', '\n', '\r']) {
        text = Cow::Owned(text.replace(['\t', '\n', '\r'], ""));
    }
    let refanged = refang(&text);
    let mut mistake = (refanged != text).then(|| {
        "Written in a disabled form, such as \"hxxp\" or \"[.]\", so it does not look like a link".to_owned()
    });
    let mut text = refanged;
    if let Some((len, start)) = wrong_start(&text) {
        mistake = Some(format!("Starts with \"{}\" instead of \"{start}\"", &text[..len]));
        text = Cow::Owned(format!("{start}{}", &text[len..]));
    }
    while let Some(once) = without_repeated_start(&text) {
        mistake = Some("Has \"https://\" in front twice".to_owned());
        text = Cow::Owned(once);
    }
    let end = authority(&text).end;
    if mistake.is_none() && text[end..].starts_with('\\') && text.len() > end + 1 {
        mistake = Some(
            "Has a backslash after the website name, so apps can disagree about where it goes".to_owned(),
        );
    }

    let text = match scheme(&text) {
        Some(s) if s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https") => text,
        Some(s) => {
            if let Some(app) = app_link(s, &text[s.len() + 1..]) {
                return Ok(Link::App(app));
            }
            return DANGEROUS_SCHEMES
                .into_iter()
                .find(|d| s.eq_ignore_ascii_case(d))
                .map(Link::Dangerous)
                .ok_or(AnalyzeError::UnsupportedScheme);
        }
        None => Cow::Owned(format!("https://{}", text.trim_start_matches(['/', '\\']))),
    };

    let url = Url::parse(&text).map_err(|_| AnalyzeError::InvalidUrl)?;
    let host = match url.host().ok_or(AnalyzeError::InvalidUrl)? {
        Host::Ipv4(ip) => HostInfo::Ip(ip.into()),
        Host::Ipv6(ip) => HostInfo::Ip(ip.into()),
        Host::Domain(d) => {
            let name = Name::new(d);
            if name.ascii.is_empty() || name.ascii.len() > MAX_HOST_LEN {
                return Err(AnalyzeError::InvalidUrl);
            }
            HostInfo::Name(name)
        }
    };
    let raw_host = raw_host(&text).to_owned();
    Ok(Link::Web(Box::new(WebLink {
        url,
        raw_host,
        host,
        mistake,
    })))
}

/// Characters that chat apps and documents add around a link without showing them.
pub(crate) fn is_invisible(c: char) -> bool {
    c.is_whitespace()
        || c.is_control()
        || matches!(c, '\u{ad}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
}

/// Undoes "defanging", which security teams use to make links unclickable.
fn refang(text: &str) -> Cow<'_, str> {
    let hxxp = text.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("hxxp"));
    let mut out = if hxxp {
        Cow::Owned(format!("http{}", &text[4..]))
    } else {
        Cow::Borrowed(text)
    };
    if let Some((scheme, rest)) = out.split_once("[://]")
        && scheme.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        out = Cow::Owned(format!("{scheme}://{rest}"));
    }
    if out.contains("[:]") {
        out = Cow::Owned(out.replacen("[:]", ":", 1));
    }
    for dot in ["[.]", "(.)", "[dot]", "(dot)", "[DOT]", "(DOT)"] {
        // Each replacement shortens the text, so find the end again every time.
        let (head, tail) = out.split_at(authority(&out).end);
        if head.contains(dot) {
            out = Cow::Owned(format!("{}{tail}", head.replace(dot, ".")));
        }
    }
    out
}

/// Recognises a badly written `https://`, such as `htp://` or `https//`. Returns
/// its length and what it should have been.
pub(crate) fn wrong_start(text: &str) -> Option<(usize, &'static str)> {
    let word_len = text.bytes().take(8).take_while(u8::is_ascii_alphabetic).count();
    let word = text[..word_len].to_ascii_lowercase();
    let mark = text[word_len..]
        .bytes()
        .take_while(|b| b":;/\\".contains(b))
        .count();
    let (mark, rest) = text[word_len..].split_at(mark);
    let correct = word == "http" || word == "https";
    let slashes = mark.bytes().filter(|b| matches!(b, b'/' | b'\\')).count();
    if (correct && mark == "://") || !(correct || is_almost_http(&word)) {
        return None;
    }
    // `https:example.com` is clear. Without a colon this could be a path, such as
    // `http/2`, so what follows must look like a website name.
    let clear = correct && mark.starts_with(':');
    let host = rest.split(['/', '\\', '?', '#', ':']).next().unwrap_or_default();
    let named = host
        .rsplit_once('.')
        .is_some_and(|(name, end)| !name.is_empty() && end.contains(char::is_alphabetic));
    if rest.is_empty() || !(clear || (named && (correct || slashes >= 2) && slashes > 0)) {
        return None;
    }
    let start = if word.contains('s') { "https://" } else { "http://" };
    Some((word_len + mark.len(), start))
}

/// The link without its first `https://`, if another one follows, as in
/// `https://https://example.com` or `https://https//example.com`.
fn without_repeated_start(text: &str) -> Option<String> {
    let after = |text: &str, start: &str| {
        let has = text.get(..start.len())?.eq_ignore_ascii_case(start);
        has.then_some(start.len())
    };
    let correct = |text: &str| after(text, "https://").or_else(|| after(text, "http://"));
    let rest = &text[correct(text)?..];
    if correct(rest).is_some() {
        return Some(rest.to_owned());
    }
    let (len, start) = wrong_start(rest)?;
    // `https://http:8080` is a device called "http".
    rest[..len]
        .ends_with(['/', '\\'])
        .then(|| format!("{start}{}", &rest[len..]))
}

fn app_link(scheme: &str, rest: &str) -> Option<AppLink> {
    let (name, app, often_abused) = APP_SCHEMES
        .into_iter()
        .find(|(name, ..)| scheme.eq_ignore_ascii_case(name))?;
    let target = if name == "intent" {
        rest.split('#').next()
    } else {
        // As in `ms-word:ofe|u|https://example.com/a.docx`.
        let at = rest.to_ascii_lowercase().find("http");
        at.and_then(|at| rest[at..].split('|').next())
    };
    let target = target.and_then(|t| match parse(t) {
        Ok(Link::Web(link)) => Some(link),
        _ => None,
    });
    Some(AppLink {
        app,
        often_abused,
        target,
    })
}

fn is_almost_http(word: &str) -> bool {
    one_edit_apart(word, "http") || one_edit_apart(word, "https")
}

/// The scheme, unless the "scheme" is really a host, as in `example.com:8080`.
fn scheme(text: &str) -> Option<&str> {
    let (s, rest) = text.split_once(':')?;
    let valid = s.starts_with(|c: char| c.is_ascii_alphabetic())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b));
    let known = ["http", "https"]
        .iter()
        .chain(&DANGEROUS_SCHEMES)
        .any(|k| s.eq_ignore_ascii_case(k));
    let port = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let is_port = !known && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
    (valid && !s.contains('.') && !is_port).then_some(s)
}

/// Byte range of the `user@host:port` part.
fn authority(text: &str) -> std::ops::Range<usize> {
    let start = scheme(text).map_or(0, |s| s.len() + 1);
    let slashes = text[start..]
        .bytes()
        .take_while(|b| matches!(b, b'/' | b'\\'))
        .count();
    let start = start + slashes;
    let len = text[start..]
        .find(['/', '\\', '?', '#'])
        .unwrap_or(text.len() - start);
    start..start + len
}

fn raw_host(text: &str) -> &str {
    let authority = &text[authority(text)];
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if host.starts_with('[') {
        return host;
    }
    host.split_once(':').map_or(host, |(h, _)| h)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(input: &str) -> Name {
        match parse(input) {
            Ok(Link::Web(w)) => match w.host {
                HostInfo::Name(n) => n,
                HostInfo::Ip(ip) => panic!("{input}: ip {ip}"),
            },
            Ok(Link::Dangerous(s)) => panic!("{input}: {s}"),
            Ok(Link::App(a)) => panic!("{input}: {}", a.app),
            Err(e) => panic!("{input}: {e}"),
        }
    }

    #[test]
    fn finds_the_real_domain() {
        let n = name("https://paypal.com.secure-login.xyz/verify");
        assert_eq!(
            (n.subdomain(), n.domain(), n.label(), n.suffix()),
            ("paypal.com", "secure-login.xyz", "secure-login", "xyz")
        );
        let n = name("https://www.hsbc.co.uk");
        assert_eq!(
            (n.subdomain(), n.domain(), n.label(), n.suffix()),
            ("www", "hsbc.co.uk", "hsbc", "co.uk")
        );
        let n = name("https://shop.github.io");
        assert!(n.shared_hosting);
        assert_eq!(n.domain(), "shop.github.io");
        assert_eq!(name("https://пример.рф").suffix(), "xn--p1ai");
        assert_eq!(name("http://localhost:3000").label(), "localhost");
        assert_eq!(name("github.io").label(), "github");
    }

    #[test]
    fn accepts_links_as_people_paste_them() {
        for link in [
            "example.com",
            " example.com/a ",
            "EXAMPLE.com:8080/x",
            "//example.com",
            "https:example.com",
            "https:\\\\example.com\\x",
            "hxxps://example[.]com/a",
            "hxxp[:]//example(.)com",
            "example[dot]com",
            "example[DOT]com",
            "hxxps[://]example[.]com",
            "\u{feff}https://example.com\u{200b}",
            "ht\ntps://example.com",
            "https://example.com.",
            "https://ex%61mple.com",
            "https://https://example.com",
            "HTTP://https//example.com",
            "https://https://https://example.com/a",
            "https://example.com\\@evil.net",
        ] {
            assert_eq!(name(link).ascii, "example.com", "{link}");
        }
        assert_eq!(name("https://a.com/x[.]y").ascii, "a.com");
        assert_eq!(name("https://http:8080/").ascii, "http");
        assert_eq!(name("https://https.example.com").ascii, "https.example.com");
    }

    #[test]
    fn rejects_what_is_not_a_web_link() {
        let err = |s: &str| parse(s).err();
        assert_eq!(err("  "), Some(AnalyzeError::Empty));
        assert_eq!(err("mailto:a@b.com"), Some(AnalyzeError::UnsupportedScheme));
        assert_eq!(err("hello world"), Some(AnalyzeError::InvalidUrl));
        assert_eq!(err("https://"), Some(AnalyzeError::InvalidUrl));
        assert_eq!(err(&"a".repeat(MAX_LINK_LEN + 1)), Some(AnalyzeError::TooLong));
        assert!(matches!(
            parse("java\nscript:alert(1)"),
            Ok(Link::Dangerous("javascript"))
        ));
        // Digits after the colon are not a port here; browsers run this.
        assert!(matches!(
            parse("javascript:1/alert(1)"),
            Ok(Link::Dangerous("javascript"))
        ));
    }
}
