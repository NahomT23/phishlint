//! The checks. Each looks at one parsed link and adds any reasons it finds.

use std::net::{IpAddr, Ipv4Addr};

use percent::looks_over_encoded;
use unicode_security::MixedScript;

use crate::{
    Check, Reason, Verdict,
    analyzer::{Rules, host},
    brands::Brand,
    lists::{self, DOCUMENTS, PRIVATE_ENDINGS, PROGRAMS, RISKY_TLDS, SELF_HOSTED, SHORTENERS, STRONG_LURES},
    matching::Kind,
    parse::{self, AppLink, HostInfo, Link, Name, WebLink},
    random, report, services,
};

const MANY_SUBDOMAINS: usize = 4;
const MANY_HYPHENS: usize = 3;
/// Every other weight is a multiple of 5, and so are the verdict limits. Adding
/// 4 can therefore never move a link into a higher verdict.
const NOTE_ONLY: u8 = 4;
/// How many redirect links inside each other are followed.
const MAX_REDIRECTS: usize = 3;

#[derive(Default)]
pub(crate) struct Findings(pub Vec<Reason>);

impl Findings {
    fn add(&mut self, check: Check, weight: u8, message: impl Into<String>) {
        self.0.push(Reason {
            check,
            weight,
            message: message.into(),
            brand: None,
        });
    }

    fn add_brand(&mut self, check: Check, weight: u8, brand: &str, message: impl Into<String>) {
        self.add(check, weight, message);
        if let Some(reason) = self.0.last_mut() {
            reason.brand = Some(brand.to_owned());
        }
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

pub(crate) fn app_link(link: &AppLink, rules: &Rules) -> Findings {
    let mut out = Findings::default();
    let from = link
        .target
        .as_ref()
        .map(|t| format!(" and gives it an address on {}", host(t)))
        .unwrap_or_default();
    // SharePoint opens its own documents in Word like this.
    let known = link.target.as_ref().is_some_and(|t| match &t.host {
        HostInfo::Name(name) => rules.is_trusted(&name.ascii) || is_official(name, rules),
        HostInfo::Ip(_) => false,
    });
    let weight = match (link.often_abused, known) {
        (true, _) => 60,
        (false, true) => 10,
        (false, false) => 35,
    };
    out.add(
        Check::AppLink,
        weight,
        format!("Opens {} instead of a website{from}", link.app),
    );
    if let Some(target) = &link.target {
        out.0.extend(run(target, rules, 0).0);
    }
    out
}

/// `depth` counts the redirect links this one was found inside.
pub(crate) fn run(link: &WebLink, rules: &Rules, depth: usize) -> Findings {
    let mut out = Findings::default();
    if rules.is_blocked(link) {
        out.add(
            Check::Blocked,
            100,
            "This link is on a list of known harmful links",
        );
    }
    user_info(link, rules, &mut out);
    port(link, &mut out);
    path_and_query(link, rules, &mut out);
    download(link, rules, &mut out);
    if !redirect(link, rules, depth, &mut out) {
        second_address(link, rules, &mut out);
    }
    match &link.host {
        HostInfo::Ip(ip) => ip_host(*ip, &link.raw_host, &mut out),
        HostInfo::Name(name) => {
            host_encoding(&link.raw_host, name, &mut out);
            if rules.is_trusted(&name.ascii) {
                return out;
            }
            if !is_official(name, rules) {
                brands(name, rules, &mut out);
                domain_shape(name, &mut out);
            }
            if let Some(brand) = services::imitated_brand(name, &link.url, &rules.brands) {
                out.add_brand(
                    Check::BrandMisplaced,
                    45,
                    brand,
                    format!(
                        "Uses the name {brand} on {}, where anyone can publish a page",
                        name.ascii
                    ),
                );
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

/// Compares the address people see with the one the link opens.
pub(crate) fn visible_text(link: &WebLink, shown: &WebLink, rules: &Rules, out: &mut Findings) {
    let real_host = host(link);
    let target = destination_link(link);
    let same = |a: &WebLink| is_own(a, host(shown)) || same_owner(a, shown, rules);
    // A trusted site may count clicks before sending people on.
    if same(link) || target.as_deref().is_some_and(same) || rules.is_trusted(real_host) {
        return;
    }
    let shown_host = host(shown);
    let message = format!("The text shows {shown_host}, but the link opens {real_host}");
    match owner(shown, rules) {
        Some(brand) => out.add_brand(Check::MisleadingText, 65, &brand.name, message),
        None => out.add(Check::MisleadingText, 40, message),
    }
}

fn owner<'a>(link: &WebLink, rules: &'a Rules) -> Option<&'a Brand> {
    match &link.host {
        HostInfo::Name(name) => rules.brands.official(name.domain()),
        HostInfo::Ip(_) => None,
    }
}

/// Whether one brand owns both, as with `paypal.com` and `paypal.me`.
fn same_owner(a: &WebLink, b: &WebLink, rules: &Rules) -> bool {
    matches!((owner(a, rules), owner(b, rules)), (Some(a), Some(b)) if a.name == b.name)
}

/// Reports a link that is written incorrectly, whatever name is in it.
pub(crate) fn malformed(link: &WebLink, rules: &Rules, out: &mut Findings) {
    let in_host = || match &link.host {
        HostInfo::Name(name) if !rules.is_trusted(&name.ascii) && !is_official(name, rules) => {
            wrong_name(name)
        }
        _ => None,
    };
    if let Some(message) = link.mistake.clone().or_else(in_host) {
        // Honest people make typing mistakes too, so this alone is not high risk.
        out.add(Check::Malformed, 30, message);
    }
}

fn wrong_name(name: &Name) -> Option<String> {
    let host = &name.ascii;
    if host.contains("..") || host.starts_with('.') {
        return Some(format!("The website name, {host}, has dots in the wrong place"));
    }
    if let Some(c) = host
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || "-._".contains(*c)))
    {
        return Some(format!(
            "The website name, {host}, contains \"{c}\", which no website name can"
        ));
    }
    if host.split('.').any(|l| l.starts_with('-') || l.ends_with('-')) {
        return Some(format!(
            "The website name, {host}, has a hyphen in the wrong place"
        ));
    }
    let ending = last_label(host);
    // One word alone, such as `localhost`, can be a device on your own network.
    let private = !host.contains('.') || lists::contains(PRIVATE_ENDINGS, ending);
    (!name.known_suffix && !private).then(|| {
        format!(
            "Ends in .{}, which is not a known website ending",
            last_label(&name.unicode)
        )
    })
}

/// Another website's name in front of the real one, as in `example.com.other.net`.
fn disguised_host(name: &Name, out: &mut Findings) {
    let sub = name.subdomain().strip_prefix("www.").unwrap_or(name.subdomain());
    let labels: Vec<&str> = sub.split('.').collect();
    let ending = |l: &&str| matches!(*l, "com" | "net" | "org" | "gov" | "edu");
    if let Some(end) = labels.iter().skip(1).position(ending) {
        let shown = labels[..=end + 1].join(".");
        out.add(
            Check::DisguisedHost,
            30,
            format!("Starts with {shown}, but the real domain is {}", name.domain()),
        );
    }
}

/// Whether a listed brand owns this host.
fn is_official(name: &Name, rules: &Rules) -> bool {
    if rules.brands.official(name.domain()).is_some() {
        return true;
    }
    // Suffixes such as `gov.uk`, and names below another company's domain such as
    // `pagseguro.uol.com.br`, are listed whole. This must not apply to
    // `github.io`, where anyone can have a subdomain.
    !name.shared_hosting
        && (rules.brands.official(&name.ascii).is_some()
            || name
                .ascii
                .match_indices('.')
                .any(|(i, _)| rules.brands.official(&name.ascii[i + 1..]).is_some()))
}

fn brands(name: &Name, rules: &Rules, out: &mut Findings) {
    let domain = name.domain();
    let before = out.0.len();

    if let Some((brand, kind)) = rules.brands.find(name.label()) {
        let brand_name = &brand.name;
        match kind {
            Kind::Exact => {
                let tld = last_label(name.suffix());
                let risky = lists::contains(RISKY_TLDS, tld);
                // Brands run many country sites, such as `google.de`, so a
                // two-letter ending is only worth a note.
                let country_site = tld.len() == 2 && !risky && !name.shared_hosting && !brand.one_site;
                if country_site && !brand.everyday {
                    out.add_brand(
                        Check::UnconfirmedBrand,
                        NOTE_ONLY,
                        brand_name,
                        format!("Uses the name {brand_name} on an ending we don't recognise, .{}", name.suffix()),
                    );
                } else if (risky || !brand.everyday) && !country_site {
                    out.add_brand(Check::BrandMisplaced, 35, brand_name, format!("Uses the name {brand_name}, but {domain} is not a known {brand_name} domain"));
                }
            }
            Kind::WithLure => out.add_brand(
                Check::BrandMisplaced,
                60,
                brand_name,
                format!("Adds a number or words like \"login\" to the name {brand_name}, but {domain} is not a known {brand_name} domain"),
            ),
            Kind::Word | Kind::Inside => out.add_brand(Check::BrandMisplaced, 40, brand_name, format!("Contains the name {brand_name}, but {domain} is not a known {brand_name} domain")),
            Kind::Hyphenated => out.add_brand(Check::BrandLookalike, 45, brand_name, format!("{domain} is {brand_name} with hyphens added")),
            Kind::Swapped => out.add_brand(Check::BrandLookalike, 65, brand_name, format!("{domain} swaps characters to look like {brand_name}")),
            Kind::Typo => out.add_brand(Check::BrandLookalike, 45, brand_name, format!("{domain} looks like a misspelling of {brand_name}")),
        }
    }

    if name.shared_hosting
        && out.0.len() == before
        && let Some(brand) = rules.brands.find_hosted_typo(name.label())
    {
        out.add_brand(
            Check::BrandLookalike,
            35,
            &brand.name,
            format!("{domain} looks like a misspelling of {}", brand.name),
        );
    }

    if !name.subdomain().is_empty() {
        subdomain_brand(name, rules, out);
        if !out.0.iter().any(|r| r.check == Check::BrandMisplaced) {
            disguised_host(name, out);
        }
    }

    if name.ascii.contains("xn--") {
        foreign_letters(name, rules, out);
    }

    if out.0.len() == before && has_strong_lure(name.label()) {
        let weight = if name.shared_hosting { 20 } else { 15 };
        out.add(
            Check::LureWords,
            weight,
            format!("{domain} uses words like \"login\" or \"verify\" that phishing sites rely on"),
        );
    }
}

fn has_strong_lure(label: &str) -> bool {
    label.split('-').any(|w| lists::contains(STRONG_LURES, w))
}

fn subdomain_brand(name: &Name, rules: &Rules, out: &mut Findings) {
    let (sub, domain) = (name.subdomain(), name.domain());
    // Every run of whole labels: `www.paypal.com` contains `paypal.com`.
    // Only two- and three-label runs can be listed domains.
    let labels: Vec<&str> = sub.split('.').collect();
    let mut start = 0;
    for (i, label) in labels.iter().enumerate() {
        let mut end = start + label.len();
        for next in labels[i + 1..].iter().take(2) {
            end += 1 + next.len();
            if let Some(brand) = rules.brands.official(&sub[start..end]) {
                out.add_brand(
                    Check::BrandMisplaced,
                    65,
                    &brand.name,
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
        if let Some(brand) = rules.brands.official(&shown) {
            out.add_brand(
                Check::BrandMisplaced,
                65,
                &brand.name,
                format!(
                    "Looks like {shown}, but the real domain is {domain}, which {} does not own",
                    brand.name
                ),
            );
            return;
        }
    }
    // `gitlab.gnome.org` is normal; `okta.acme-login.com` is not.
    let ordinary_site = !name.shared_hosting
        && !lists::contains(RISKY_TLDS, last_label(name.suffix()))
        && !has_strong_lure(name.label());
    // `outlook.example.com` is normal; `outlook.access-alert.com` is not.
    let alarming = name.label().split('-').any(|w| {
        lists::contains(STRONG_LURES, w) || matches!(w, "alert" | "alerts" | "security" | "support")
    });
    let found = labels.iter().find_map(|l| {
        rules.brands.find(l).filter(|(b, k)| {
            let expected =
                (b.everyday && !alarming) || (ordinary_site && lists::contains(SELF_HOSTED, &b.keyword));
            *k != Kind::Typo && !(expected && *k == Kind::Exact)
        })
    });
    if let Some((brand, kind)) = found {
        let brand = &brand.name;
        if kind == Kind::Swapped {
            out.add_brand(
                Check::BrandLookalike,
                50,
                brand,
                format!("The subdomain imitates {brand}, but the real domain is {domain}"),
            );
        } else {
            let weight = if kind == Kind::WithLure { 45 } else { 35 };
            out.add_brand(
                Check::BrandMisplaced,
                weight,
                brand,
                format!("Mentions {brand} in the subdomain, but the real domain is {domain}"),
            );
        }
    }
}

/// Accents drawn on top of a letter, as in `pàypal`.
fn is_accent(c: char) -> bool {
    matches!(c, '\u{300}'..='\u{36f}')
}

fn foreign_letters(name: &Name, rules: &Rules, out: &mut Findings) {
    let labels = || name.unicode.split('.').filter(|l| !l.is_ascii());
    let brand = labels().find_map(|label| {
        // Replaces each letter with the plain one it looks like (UTS #39). That
        // standard also turns `m` into `rn`, so try the name both ways.
        let plain: String = unicode_security::skeleton(label)
            .filter(|c| !is_accent(*c))
            .collect();
        let plain = plain.to_lowercase();
        rules
            .brands
            .find_spelled(&plain.replace("rn", "m"))
            .or_else(|| rules.brands.find_spelled(&plain))
    });
    // Look at every label for a brand first: an odd label in front must not hide it.
    if let Some((brand, _)) = brand {
        out.add_brand(
            Check::Homoglyph,
            75,
            &brand.name,
            format!(
                "Uses look-alike letters from another alphabet to imitate {}",
                brand.name
            ),
        );
    } else if let Some(label) = labels().find(|l| mixes_scripts(l)) {
        out.add(
            Check::MixedScripts,
            45,
            format!("\"{label}\" mixes letters from different alphabets, a common way to fake a name"),
        );
    } else if let Some(brand) = labels().find_map(|l| brand_beside_other_script(l, rules)) {
        out.add_brand(
            Check::BrandMisplaced,
            40,
            brand,
            format!(
                "Contains the name {brand}, but {} is not a known {brand} domain",
                name.domain()
            ),
        );
    }
}

/// A plainly written brand next to another script, as in `paypal公式`.
fn brand_beside_other_script<'a>(label: &str, rules: &'a Rules) -> Option<&'a str> {
    if label.is_single_script() {
        return None;
    }
    let latin = label.replace(|c: char| !c.is_ascii(), "-");
    rules
        .brands
        .find_spelled(latin.trim_matches('-'))
        .map(|(brand, _)| &*brand.name)
}

/// Whether a label combines alphabets that are not normally used together.
///
/// Plain Latin letters next to Chinese, Japanese or Korean are normal, as in
/// `tokyo東京`, and browsers show such names as written.
fn mixes_scripts(label: &str) -> bool {
    if label.is_single_script() {
        return false;
    }
    let foreign: String = label.chars().filter(|c| !c.is_ascii()).collect();
    let scripts = foreign.resolve_script_set();
    let east_asian = scripts.hanb || scripts.jpan || scripts.kore;
    !east_asian || has_fake_punctuation(label)
}

/// East Asian characters that pass for a slash or dash between Latin letters, as
/// in `comノlogin`. Browsers refuse to show these names too.
fn has_fake_punctuation(label: &str) -> bool {
    let chars: Vec<char> = label.chars().collect();
    chars
        .windows(3)
        .any(|w| w[0].is_ascii() && w[2].is_ascii() && "ノンソゾー一丶丿〳".contains(w[1]))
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
        if random::looks_random(name.label()) {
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

fn last_label(suffix: &str) -> &str {
    suffix.rsplit('.').next().unwrap_or(suffix)
}

fn ip_host(ip: IpAddr, raw: &str, out: &mut Findings) {
    let disguised = ip.is_ipv4() && raw.trim_end_matches('.') != ip.to_string();
    let local_v4 =
        |ip: Ipv4Addr| ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified();
    let local = match ip {
        IpAddr::V4(ip) => local_v4(ip),
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || ip.to_ipv4_mapped().is_some_and(local_v4)
        }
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
    // Compare part by part, so a real foreign name cannot hide a disguised one.
    let raw_labels = raw.split(['.', '\u{3002}', '\u{ff0e}', '\u{ff61}']);
    let swapped_for_ascii = !raw.is_ascii()
        && (!name.ascii.contains("xn--")
            || raw_labels
                .zip(name.ascii.split('.'))
                .any(|(raw, ascii)| !raw.is_ascii() && !ascii.starts_with("xn--")));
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

fn user_info(link: &WebLink, rules: &Rules, out: &mut Findings) {
    let user = link.url.username();
    if user.is_empty() && link.url.password().is_none() {
        return;
    }
    let host = link.url.host_str().unwrap_or_default();
    let user = user.to_ascii_lowercase();
    if user.contains('.') || user.contains("%2e") || rules.brands.find(&user).is_some() {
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

/// Whether a host belongs to the same site as the link.
fn is_own(link: &WebLink, host: &str) -> bool {
    match &link.host {
        HostInfo::Name(n) => host
            .strip_suffix(n.domain())
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.')),
        HostInfo::Ip(_) => link.url.host_str() == Some(host),
    }
}

fn path_and_query(link: &WebLink, rules: &Rules, out: &mut Findings) {
    let path = link.url.path();
    if looks_over_encoded(path) || link.url.query().is_some_and(looks_over_encoded) {
        out.add(Check::Encoding, 15, "Hides ordinary letters behind % codes");
    }
    if let HostInfo::Name(name) = &link.host {
        let fake = path
            .split('/')
            .filter(|s| s.contains('.'))
            // `facebook.com-1024.html` is made to look like `facebook.com`.
            .map(|s| s.split_once('-').map_or(s, |(s, _)| s))
            .find_map(|s| Some((s, rules.brands.official(&s.to_ascii_lowercase())?)));
        if let Some((segment, brand)) =
            fake.filter(|_| !is_official(name, rules) && !rules.is_trusted(&name.ascii))
        {
            let weight = if name.shared_hosting { 30 } else { 15 };
            out.add_brand(
                Check::BrandMisplaced,
                weight,
                &brand.name,
                format!(
                    "Shows {segment} later in the link, but the real domain is {}",
                    name.domain()
                ),
            );
        }
    }
}

/// A program to download, such as `update.apk` or `invoice.pdf.exe`.
fn download(link: &WebLink, rules: &Rules, out: &mut Findings) {
    if let HostInfo::Name(name) = &link.host
        && (rules.is_trusted(&name.ascii) || is_official(name, rules))
    {
        return;
    }
    let file = link.url.path().rsplit('/').next().unwrap_or_default();
    let Some((name, ending)) = file.rsplit_once('.') else {
        return;
    };
    let ending = ending.to_ascii_lowercase();
    if name.is_empty() || !lists::contains(PROGRAMS, &ending) {
        return;
    }
    // Spaces can push the real ending out of sight.
    let name = name.to_ascii_lowercase().replace("%20", "");
    let shown = name.rsplit_once('.').map(|(_, e)| e);
    if let Some(shown) = shown.filter(|e| lists::contains(DOCUMENTS, e)) {
        out.add(
            Check::RiskyDownload,
            45,
            format!("Looks like a .{shown} file, but it is a .{ending} program"),
        );
    } else {
        out.add(
            Check::RiskyDownload,
            20,
            format!("Downloads a program (.{ending}), which can harm your device"),
        );
    }
}

/// The link inside a known redirect link.
fn redirect_target(link: &WebLink) -> Option<Box<WebLink>> {
    let HostInfo::Name(name) = &link.host else {
        return None;
    };
    match parse::parse(&services::redirect_target(name, &link.url)?) {
        Ok(Link::Web(target)) => Some(target),
        _ => None,
    }
}

/// Where a known redirect link finally leads.
pub(crate) fn destination(link: &WebLink) -> Option<String> {
    destination_link(link).map(|l| l.url.into())
}

fn destination_link(link: &WebLink) -> Option<Box<WebLink>> {
    let mut last = redirect_target(link)?;
    for _ in 0..MAX_REDIRECTS {
        match redirect_target(&last) {
            Some(next) => last = next,
            None => break,
        }
    }
    Some(last)
}

/// Handles links such as `google.com/url?q=...`, whose real destination is a
/// known part of the link. Returns whether this is one.
fn redirect(link: &WebLink, rules: &Rules, depth: usize, out: &mut Findings) -> bool {
    let Some(target) = redirect_target(link) else {
        return false;
    };
    let host = target.url.host_str().unwrap_or_default();
    if !is_own(link, host) {
        out.add(Check::EmbeddedUrl, 10, format!("Sends you on to {host}"));
    }
    if depth < MAX_REDIRECTS {
        let found = run(&target, rules, depth + 1).0;
        // Ordinary destinations add nothing, so ordinary redirects stay unflagged.
        if report::verdict(&found) != Verdict::NoSignals {
            let found = found.into_iter().filter(|r| r.check != Check::EmbeddedUrl);
            out.0.extend(found);
        }
    }
    true
}

fn second_address(link: &WebLink, rules: &Rules, out: &mut Findings) {
    // Decoding costs time, so only do it when a link could be inside.
    let query = link.url.query().unwrap_or_default();
    if query.contains("//") || query.contains("%2F") || query.contains("%2f") {
        let mut foreign = None;
        for (_, value) in link.url.query_pairs() {
            // `//evil.example` keeps the scheme of the page it is on.
            if !(value.starts_with("//") || value.contains("://")) {
                continue;
            }
            let Ok(Link::Web(target)) = parse::parse(&value) else {
                continue;
            };
            if rules.is_blocked(&target) {
                out.add(
                    Check::Blocked,
                    100,
                    "Contains an address that is on a list of known harmful links",
                );
                return;
            }
            let host = target.url.host_str().unwrap_or_default();
            if foreign.is_none() && !is_own(link, host) {
                foreign = Some(host.to_owned());
            }
        }
        if let Some(target) = foreign {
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
