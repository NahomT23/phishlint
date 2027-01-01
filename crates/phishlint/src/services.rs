//! Well-known sites that send people on to another address, or that let anyone
//! publish under the company's own domain. The host alone looks trustworthy, so
//! the interesting part of the link is elsewhere.

use url::Url;

use crate::{
    lists::STRONG_LURES,
    matching::{Brands, Kind},
    parse::Name,
};

/// Company domains where each customer gets a subdomain of their choice.
const RENTED_SUBDOMAINS: [&str; 3] = ["atlassian.net", "force.com", "sharepoint.com"];
/// Real page names are short; this keeps very long links fast.
const MAX_PARTS: usize = 8;
const MAX_PART_LEN: usize = 100;

/// Where a known redirect link leads, such as `https://google.com/url?q=...`.
pub(crate) fn redirect_target(name: &Name, url: &Url) -> Option<String> {
    let path = url.path();
    let google = is_google_search(name);
    if google && let Some(page) = path.strip_prefix("/amp/s/") {
        return Some(format!("https://{page}"));
    }
    if matches!(name.ascii.as_str(), "bing.com" | "www.bing.com") && path == "/ck/a" {
        // `a1` and then the address in base64.
        let (_, value) = url.query_pairs().find(|(k, _)| k == "u")?;
        return base64(value.strip_prefix("a1")?).filter(|target| target.starts_with("http"));
    }
    let keys: &[&str] = match (name.ascii.as_str(), path) {
        (_, "/url") if google => &["q", "url"],
        (_, "/aclk") if google => &["adurl"],
        ("googleads.g.doubleclick.net" | "www.googleadservices.com", _) => &["adurl"],
        ("translate.google.com", "/translate") => &["u"],
        ("youtube.com" | "www.youtube.com" | "m.youtube.com", "/redirect") => &["q"],
        ("l.facebook.com" | "lm.facebook.com" | "www.facebook.com", "/l.php") | ("l.instagram.com", _) => {
            &["u"]
        }
        ("www.linkedin.com", "/redir/redirect" | "/safety/go")
        | ("slack-redir.net", "/link")
        | ("out.reddit.com", _) => &["url"],
        ("steamcommunity.com", "/linkfilter/") => &["url", "u"],
        ("duckduckgo.com", "/l/") => &["uddg"],
        ("vk.com" | "m.vk.com", "/away.php") => &["to"],
        // Microsoft wraps links in Outlook mail like this.
        (host, _) if host.ends_with(".safelinks.protection.outlook.com") => &["url"],
        _ => return None,
    };
    keys.iter().find_map(|key| {
        url.query_pairs()
            .find(|(k, v)| k == key && (v.contains('.') || v.contains("//")))
            .map(|(_, v)| v.into_owned())
    })
}

/// Decodes base64 in its normal or URL form.
fn base64(text: &str) -> Option<String> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut bits, mut count) = (0u32, 0);
    for byte in text.trim_end_matches('=').bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        bits = bits << 6 | u32::from(value);
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count).to_le_bytes()[0]);
            bits &= (1 << count) - 1;
        }
    }
    String::from_utf8(out).ok()
}

/// `google.com` and country sites such as `google.de` and `google.co.uk`.
fn is_google_search(name: &Name) -> bool {
    let country = name.suffix().rsplit('.').next().is_some_and(|s| s.len() == 2);
    name.label() == "google"
        && matches!(name.subdomain(), "" | "www")
        && !name.shared_hosting
        && (country || name.suffix() == "com")
}

/// A brand that somebody other than its owner is using on a trusted host, as in
/// `sites.google.com/view/paypal-login`.
///
/// Many honest pages mention a brand, so this needs a misspelled brand, or a
/// brand next to a word such as "login".
pub(crate) fn imitated_brand<'b>(name: &Name, url: &Url, brands: &'b Brands) -> Option<&'b str> {
    if RENTED_SUBDOMAINS.contains(&name.domain()) {
        return find_imitation(name.subdomain().split('.'), name, brands);
    }
    (publishes_by_path(&name.ascii) || name.shared_hosting)
        .then(|| find_imitation(url.path().split('/').filter(|p| !p.is_empty()), name, brands))
        .flatten()
}

/// Hosts where the path, not the host, says who published the page.
fn publishes_by_path(host: &str) -> bool {
    matches!(host, "sites.google.com" | "storage.googleapis.com" | "telegra.ph")
        || (host.starts_with("s3.") || host.starts_with("s3-")) && host.ends_with(".amazonaws.com")
}

fn find_imitation<'a, 'b>(
    parts: impl Iterator<Item = &'a str>,
    name: &Name,
    brands: &'b Brands,
) -> Option<&'b str> {
    parts.take(MAX_PARTS).find_map(|part| {
        let part = &part[..part.len().min(MAX_PART_LEN)];
        let part = part.to_ascii_lowercase().replace(['_', '.', '+'], "-");
        let (brand, kind) = brands.find(&part)?;
        let imitates = match kind {
            Kind::Swapped => true,
            Kind::WithLure => STRONG_LURES.iter().any(|w| part.contains(w)),
            _ => false,
        };
        // A page about Google on Google's own service proves nothing.
        let own_service = brand.domains.iter().any(|d| d == name.domain());
        (imitates && !own_service).then_some(&*brand.name)
    })
}
