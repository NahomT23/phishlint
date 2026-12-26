//! The checks. Each looks at one parsed link and adds any reasons it finds.

use std::net::IpAddr;

use percent::looks_over_encoded;
use unicode_security::MixedScript;

use crate::{
    Check, Reason,
    lists::{self, RISKY_TLDS, SHORTENERS, STRONG_LURES},
    matching::{self, Kind},
    parse::{HostInfo, Name, WebLink},
};

const MANY_SUBDOMAINS: usize = 4;
const MANY_HYPHENS: usize = 3;

#[derive(Default)]
pub(crate) struct Findings(pub Vec<Reason>);

impl Findings {
    fn add(&mut self, check: Check, weight: u8, message: impl Into<String>) {
        self.0.push(Reason {
            check,
            weight,
            message: message.into(),
        });
    }
}

pub(crate) fn dangerous_scheme(scheme: &str) -> Findings {
    let mut out = Findings::default();
    out.add(
        Check::DangerousScheme,
        80,
        format!("This is a \"{scheme}:\" link, which can run code or show a fake page instead of opening a website"),
    );
    out
}

pub(crate) fn run(link: &WebLink) -> Findings {
    let mut out = Findings::default();
    user_info(link, &mut out);
    port(link, &mut out);
    path_and_query(link, &mut out);
    match &link.host {
        HostInfo::Ip(ip) => ip_host(*ip, &link.raw_host, &mut out),
        HostInfo::Name(name) => {
            host_encoding(&link.raw_host, name, &mut out);
            if !is_official(name) {
                brands(name, &mut out);
                domain_shape(name, &mut out);
            }
            if lists::contains(SHORTENERS, name.domain()) || lists::contains(SHORTENERS, &name.ascii) {
                out.add(
                    Check::Shortener,
                    30,
                    format!(
                        "{} is a link shortener, so the real destination is hidden",
                        name.domain()
                    ),
                );
            }
        }
    }
    out
}

/// Whether a listed brand owns this host.
fn is_official(name: &Name) -> bool {
    if matching::official(name.domain()).is_some() {
        return true;
    }
    // Suffixes such as `gov.uk` are listed whole. This must not apply to
    // `github.io`, where anyone can have a subdomain.
    !name.shared_hosting
        && name
            .ascii
            .match_indices('.')
            .any(|(i, _)| matching::official(&name.ascii[i + 1..]).is_some())
}

fn brands(name: &Name, out: &mut Findings) {
    let domain = name.domain();
    let before = out.0.len();

    if let Some((brand, kind)) = matching::find(name.label()) {
        let brand_name = brand.name;
        match kind {
            Kind::Exact => {
                let tld = last_label(name.suffix());
                let risky = lists::contains(RISKY_TLDS, tld);
                // Brands run many country sites, such as `google.de`.
                let country_site = tld.len() == 2 && !risky && !name.shared_hosting;
                if (risky || !brand.everyday) && !country_site {
                    out.add(Check::BrandMisplaced, 35, format!("Uses the name {brand_name}, but {domain} is not a known {brand_name} domain"));
                }
            }
            Kind::WithLure => out.add(
                Check::BrandMisplaced,
                60,
                format!("Combines {brand_name} with words like \"login\" or \"support\", but {domain} is not a known {brand_name} domain"),
            ),
            Kind::Word | Kind::Inside => out.add(Check::BrandMisplaced, 40, format!("Contains the name {brand_name}, but {domain} is not a known {brand_name} domain")),
            Kind::Hyphenated => out.add(Check::BrandLookalike, 45, format!("{domain} is {brand_name} with hyphens added")),
            Kind::Swapped => out.add(Check::BrandLookalike, 65, format!("{domain} swaps characters to look like {brand_name}")),
            Kind::Typo => out.add(Check::BrandLookalike, 45, format!("{domain} is one letter away from {brand_name}")),
        }
    }

    if !name.subdomain().is_empty() {
        subdomain_brand(name, out);
    }

    if name.ascii.contains("xn--") {
        foreign_letters(name, out);
    }

    if out.0.len() == before && name.label().split('-').any(|w| lists::contains(STRONG_LURES, w)) {
        let weight = if name.shared_hosting { 20 } else { 15 };
        out.add(
            Check::LureWords,
            weight,
            format!("{domain} uses words like \"login\" or \"verify\" that phishing sites rely on"),
        );
    }
}

fn subdomain_brand(name: &Name, out: &mut Findings) {
    let (sub, domain) = (name.subdomain(), name.domain());
    // Every run of whole labels: `www.paypal.com` contains `paypal.com`.
    // Only two- and three-label runs can be listed domains.
    let labels: Vec<&str> = sub.split('.').collect();
    let mut start = 0;
    for (i, label) in labels.iter().enumerate() {
        let mut end = start + label.len();
        for next in labels[i + 1..].iter().take(2) {
            end += 1 + next.len();
            if let Some(brand) = matching::official(&sub[start..end]) {
                out.add(
                    Check::BrandMisplaced,
                    65,
                    format!(
                        "Starts with {}, but the real domain is {domain}, which {} does not own",
                        &sub[start..end],
                        brand.name
                    ),
                );
                return;
            }
        }
        start += label.len() + 1;
    }
    // `usps.com-track.top` reads as `usps.com`, but belongs to `com-track.top`.
    if let (Some(last), Some((ending, _))) = (labels.last(), name.label().split_once('-')) {
        let shown = format!("{last}.{ending}");
        if let Some(brand) = matching::official(&shown) {
            out.add(
                Check::BrandMisplaced,
                65,
                format!(
                    "Looks like {shown}, but the real domain is {domain}, which {} does not own",
                    brand.name
                ),
            );
            return;
        }
    }
    let found = labels.iter().find_map(|l| {
        matching::find(l).filter(|(b, k)| *k != Kind::Typo && !(b.everyday && *k == Kind::Exact))
    });
    if let Some((brand, kind)) = found {
        let brand = brand.name;
        if kind == Kind::Swapped {
            out.add(
                Check::BrandLookalike,
                50,
                format!("The subdomain imitates {brand}, but the real domain is {domain}"),
            );
        } else {
            let weight = if kind == Kind::WithLure { 45 } else { 35 };
            out.add(
                Check::BrandMisplaced,
                weight,
                format!("Mentions {brand} in the subdomain, but the real domain is {domain}"),
            );
        }
    }
}

/// Accents drawn on top of a letter, as in `pàypal`.
fn is_accent(c: char) -> bool {
    matches!(c, '\u{300}'..='\u{36f}')
}

fn foreign_letters(name: &Name, out: &mut Findings) {
    for label in name.unicode.split('.').filter(|l| !l.is_ascii()) {
        // Replaces each letter with the plain one it looks like (UTS #39). That
        // standard also turns `m` into `rn`, so try the name both ways.
        let plain: String = unicode_security::skeleton(label)
            .filter(|c| !is_accent(*c))
            .collect();
        let plain = plain.to_lowercase();
        let brand =
            matching::find_spelled(&plain.replace("rn", "m")).or_else(|| matching::find_spelled(&plain));
        if let Some((brand, _)) = brand {
            out.add(
                Check::Homoglyph,
                75,
                format!(
                    "Uses look-alike letters from another alphabet to imitate {}",
                    brand.name
                ),
            );
            return;
        }
        if !label.is_single_script() {
            out.add(
                Check::MixedScripts,
                45,
                format!("\"{label}\" mixes letters from different alphabets, a common way to fake a name"),
            );
            return;
        }
    }
}

fn domain_shape(name: &Name, out: &mut Findings) {
    let domain = name.domain();
    let tld = last_label(name.suffix());
    if lists::contains(RISKY_TLDS, tld) {
        out.add(
            Check::RiskyTld,
            15,
            format!("Ends in .{tld}, which is often used for scams"),
        );
    }
    if name.shared_hosting {
        out.add(
            Check::SharedHosting,
            10,
            format!("Hosted on {}, where anyone can publish a page", name.suffix()),
        );
        if looks_random(name.label()) {
            out.add(
                Check::RandomName,
                20,
                "The name looks randomly generated, which is common for throwaway pages",
            );
        }
    }
    let sub = name.subdomain();
    let depth = sub
        .strip_prefix("www.")
        .unwrap_or(sub)
        .split('.')
        .filter(|l| !l.is_empty())
        .count();
    if depth >= MANY_SUBDOMAINS {
        out.add(
            Check::ManySubdomains,
            15,
            format!("Has {depth} subdomains, which can hide the real domain, {domain}"),
        );
    }
    let label = name.label();
    if !label.starts_with("xn--") && label.matches('-').count() >= MANY_HYPHENS {
        out.add(Check::ManyHyphens, 10, format!("{domain} contains many hyphens"));
    }
}

/// Two or more parts that mix letters with digits or are long numbers, as in
/// `4wpv-l5h-93tr`.
fn looks_random(label: &str) -> bool {
    let odd = label.split('-').filter(|part| {
        let digits = part.bytes().filter(u8::is_ascii_digit).count();
        let mixed = part.len() >= 3 && digits > 0 && digits < part.len();
        mixed || (digits == part.len() && digits >= 6)
    });
    !label.starts_with("xn--") && odd.count() >= 2
}

fn last_label(suffix: &str) -> &str {
    suffix.rsplit('.').next().unwrap_or(suffix)
}

fn ip_host(ip: IpAddr, raw: &str, out: &mut Findings) {
    let disguised = ip.is_ipv4() && raw.trim_end_matches('.') != ip.to_string();
    let local = match ip {
        IpAddr::V4(ip) => ip.is_private() || ip.is_loopback(),
        IpAddr::V6(ip) => ip.is_loopback(),
    };
    if disguised {
        out.add(
            Check::ObfuscatedIp,
            60,
            format!("Hides the IP address {ip} by writing it in an unusual way"),
        );
    } else if local {
        out.add(
            Check::IpHost,
            10,
            format!("Points to {ip}, a device on your own network"),
        );
    } else {
        out.add(
            Check::IpHost,
            35,
            format!("Uses the IP address {ip} instead of a website name"),
        );
    }
}

fn host_encoding(raw: &str, name: &Name, out: &mut Findings) {
    let swapped_for_ascii = !raw.is_ascii() && !name.ascii.contains("xn--");
    if raw.contains('%') || swapped_for_ascii {
        out.add(
            Check::Encoding,
            40,
            format!(
                "The website name is written in a disguised form; it really opens {}",
                name.ascii
            ),
        );
    }
}

fn user_info(link: &WebLink, out: &mut Findings) {
    let user = link.url.username();
    if user.is_empty() && link.url.password().is_none() {
        return;
    }
    let host = link.url.host_str().unwrap_or_default();
    if user.contains('.') || user.contains("%2E") || matching::find(&user.to_ascii_lowercase()).is_some() {
        out.add(
            Check::UserInfo,
            60,
            format!("The text before the @ is a decoy; this link really opens {host}"),
        );
    } else {
        out.add(
            Check::UserInfo,
            30,
            format!("Contains an @ sign, which can hide where a link goes; this one opens {host}"),
        );
    }
}

fn port(link: &WebLink, out: &mut Findings) {
    if let Some(port) = link.url.port().filter(|p| !matches!(p, 80 | 443 | 8080 | 8443)) {
        out.add(Check::UnusualPort, 10, format!("Uses the unusual port {port}"));
    }
}

fn path_and_query(link: &WebLink, out: &mut Findings) {
    let path = link.url.path();
    if looks_over_encoded(path) || link.url.query().is_some_and(looks_over_encoded) {
        out.add(Check::Encoding, 15, "Hides ordinary letters behind % codes");
    }
    if let HostInfo::Name(name) = &link.host {
        let fake = path
            .split('/')
            .find(|s| s.contains('.') && matching::official(&s.to_ascii_lowercase()).is_some());
        if let Some(segment) = fake.filter(|_| !is_official(name)) {
            out.add(
                Check::BrandMisplaced,
                15,
                format!(
                    "Shows {segment} later in the link, but the real domain is {}",
                    name.domain()
                ),
            );
        }
    }
    // Decoding costs time, so only do it when a link could be inside.
    let query = link.url.query().unwrap_or_default();
    if query.contains("//") || query.contains("%2F") || query.contains("%2f") {
        let target = link.url.query_pairs().find_map(|(_, v)| {
            let url = url::Url::parse(&v)
                .ok()
                .filter(|u| matches!(u.scheme(), "http" | "https"))?;
            url.host_str().map(str::to_owned)
        });
        let own = match &link.host {
            HostInfo::Name(n) => n.domain(),
            HostInfo::Ip(_) => "",
        };
        if let Some(target) =
            target.filter(|t| own.is_empty() || !(t == own || t.ends_with(&format!(".{own}"))))
        {
            out.add(
                Check::EmbeddedUrl,
                10,
                format!("Contains a second address, {target}, and may send you there"),
            );
        }
    }
}

mod percent {
    const LIMIT: usize = 3;

    /// Letters and digits never need encoding, so several encoded ones suggest
    /// that somebody is hiding text.
    pub(super) fn looks_over_encoded(text: &str) -> bool {
        let encoded = text.as_bytes().windows(3).filter(|w| {
            w[0] == b'%'
                && match (w[1], w[2]) {
                    (b'3', d) => d.is_ascii_digit(),
                    (b'4' | b'6', d) => d.is_ascii_hexdigit() && d != b'0',
                    (b'5' | b'7', d) => d.is_ascii_digit() || matches!(d, b'a' | b'A'),
                    _ => false,
                }
        });
        encoded.take(LIMIT).count() == LIMIT
    }
}
