use std::{borrow::Cow, collections::HashSet, error::Error, fmt};

use crate::{
    AnalyzeError, Check, FoundLink, MAX_LINK_LEN, Reason, Report, TextReport, Verdict,
    brands::Brand,
    checks,
    matching::Brands,
    parse::{self, HostInfo, Link, WebLink},
    text,
};

/// Shorter names turn up by chance in too many domains.
const MIN_NAME_LEN: usize = 3;

/// Analyzes links using your own brands, trusted sites and blocklist, on top of
/// the built-in checks.
///
/// Set it up once and reuse it. It can be shared between threads.
///
/// # Examples
///
/// ```
/// use phishlint::{Analyzer, Check, Verdict};
///
/// let analyzer = Analyzer::new()
///     .brand("Acme Bank", ["acmebank.example"])?
///     .trust("partner.example")?
///     .block("known-bad.example")?;
///
/// let report = analyzer.analyze("https://acmebank-login.com")?;
/// assert_eq!(report.verdict, Verdict::HighRisk);
/// assert!(report.has(Check::BrandMisplaced));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone, Default)]
pub struct Analyzer {
    rules: Rules,
}

impl Analyzer {
    /// An analyzer with only the built-in checks, the same as
    /// [`analyze`](crate::analyze).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Protects a brand: links that imitate `name` are flagged, except on its own
    /// `domains` and their subdomains.
    ///
    /// Call it again for other names of the same brand. To add official domains to
    /// a built-in brand, use [`trust`](Self::trust).
    ///
    /// # Errors
    ///
    /// Returns a [`SetupError`] if the name has fewer than three Latin letters or
    /// digits, or if a domain is not valid.
    pub fn brand<D: AsRef<str>>(
        self,
        name: &str,
        domains: impl IntoIterator<Item = D>,
    ) -> Result<Self, SetupError> {
        self.add_brand(name, domains, false)
    }

    /// Like [`brand`](Self::brand), for a name that is also an everyday word, such
    /// as "Signal". It is only flagged with stronger evidence, for example next to
    /// a word like "login".
    ///
    /// # Errors
    ///
    /// The same as [`brand`](Self::brand).
    pub fn common_word_brand<D: AsRef<str>>(
        self,
        name: &str,
        domains: impl IntoIterator<Item = D>,
    ) -> Result<Self, SetupError> {
        self.add_brand(name, domains, true)
    }

    fn add_brand<D: AsRef<str>>(
        mut self,
        name: &str,
        domains: impl IntoIterator<Item = D>,
        everyday: bool,
    ) -> Result<Self, SetupError> {
        let keyword: String = name
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .map(|c| c.to_ascii_lowercase())
            .collect();
        // Leaving out letters such as `é` would protect a name nobody uses.
        if keyword.len() < MIN_NAME_LEN || name.chars().any(|c| !c.is_ascii() && c.is_alphanumeric()) {
            return Err(SetupError::InvalidName(name.to_owned()));
        }
        let mut own = Vec::new();
        for domain in domains {
            let domain = site(domain.as_ref())?;
            self.rules.trusted.insert(domain.clone());
            own.push(Cow::Owned(domain));
        }
        if own.is_empty() {
            return Err(SetupError::NoDomains(name.to_owned()));
        }
        self.rules.brands.custom.push(Brand {
            keyword: keyword.into(),
            name: name.trim().to_owned().into(),
            domains: own.into(),
            everyday,
            distinctive: !everyday,
            // The caller lists every domain it owns.
            one_site: !everyday,
        });
        Ok(self)
    }

    /// Trusts a site and its subdomains: its name, ending and hosting are no longer
    /// warning signs. Tricks elsewhere in the link are still reported.
    ///
    /// # Errors
    ///
    /// Returns a [`SetupError`] if this is not a valid domain, or is one that many
    /// people share, such as `com` or `github.io`.
    pub fn trust(mut self, domain: &str) -> Result<Self, SetupError> {
        self.rules.trusted.insert(site(domain)?);
        Ok(self)
    }

    /// Flags a site as [`HighRisk`](crate::Verdict::HighRisk). Useful for lists of
    /// known phishing links.
    ///
    /// A domain also blocks its subdomains. A link with a path, such as
    /// `sites.google.com/view/bad-page`, blocks only that page. This wins over
    /// [`trust`](Self::trust).
    ///
    /// # Errors
    ///
    /// Returns a [`SetupError`] if this is not a valid domain or link.
    pub fn block(mut self, site_or_link: &str) -> Result<Self, SetupError> {
        let link = web_link(site_or_link)?;
        let entry = page(&link).unwrap_or_else(|| host(&link).to_owned());
        self.rules.blocked.insert(entry);
        Ok(self)
    }

    /// Analyzes one link. See [`analyze`](crate::analyze).
    ///
    /// # Errors
    ///
    /// Returns an [`AnalyzeError`] if the text is not a link to a web page. This
    /// does not mean it is harmless.
    pub fn analyze(&self, link: &str) -> Result<Report, AnalyzeError> {
        self.check(link, None)
    }

    /// Analyzes a link whose visible text differs from its address, such as an
    /// HTML link, a button or a Telegram text link.
    ///
    /// Text that shows one website while the link opens another is flagged.
    ///
    /// # Errors
    ///
    /// The same as [`analyze`](Self::analyze).
    ///
    /// # Examples
    ///
    /// ```
    /// use phishlint::{Analyzer, Check};
    ///
    /// let report = Analyzer::new().analyze_with_text("https://evil.example", "www.paypal.com")?;
    /// assert!(report.has(Check::MisleadingText));
    /// # Ok::<(), phishlint::AnalyzeError>(())
    /// ```
    pub fn analyze_with_text(&self, link: &str, visible_text: &str) -> Result<Report, AnalyzeError> {
        self.check(link, Some(visible_text))
    }

    /// Finds and analyzes every link in a message.
    ///
    /// Links are found with or without `https://`, next to punctuation, in
    /// Markdown, and in text without spaces. E-mail addresses are skipped. The
    /// result takes the score of the riskiest link; the words around the links are
    /// not judged.
    ///
    /// There is no length limit, so limit untrusted text yourself.
    #[must_use]
    pub fn analyze_text(&self, text: &str) -> TextReport {
        let links = text::find_links(text).into_iter().filter_map(|found| {
            let link = &text[found.range.clone()];
            let label = found.label.map(|l| &text[l]);
            let report = if let Some(joined) = &found.joined {
                self.check_split(joined, found.loose)?
            } else if link.len() > MAX_LINK_LEN {
                self.check_long(link)
            } else {
                self.check(link, label).ok()?
            };
            (!found.loose || report.verdict != Verdict::NoSignals).then(|| FoundLink {
                text: link.to_owned(),
                start: found.range.start,
                end: found.range.end,
                report,
            })
        });
        TextReport::new(links.collect())
    }

    /// Checks a link that was split up in the message, as in `example .com`.
    fn check_split(&self, joined: &str, loose: bool) -> Option<Report> {
        let mut report = self.check(joined, None).ok()?;
        if loose && report.verdict == Verdict::NoSignals {
            return None;
        }
        report.add(Reason {
            check: Check::Malformed,
            weight: 30,
            message: format!("Split up so it does not look like a link; put together it is {joined}"),
            brand: None,
        });
        Some(report)
    }

    /// Padding a link must not be a way to avoid being checked.
    fn check_long(&self, link: &str) -> Report {
        let mut end = MAX_LINK_LEN;
        while !link.is_char_boundary(end) {
            end -= 1;
        }
        let mut report = self
            .check(&link[..end], None)
            .unwrap_or_else(|_| Report::new(Vec::new()));
        report.add(Reason {
            check: Check::LongLink,
            weight: 30,
            message: "The link is extremely long, so only its first part was checked".to_owned(),
            brand: None,
        });
        // The shortened address would open something else.
        report.url = None;
        report
    }

    fn check(&self, link: &str, visible_text: Option<&str>) -> Result<Report, AnalyzeError> {
        let link = match parse::parse(link)? {
            Link::Dangerous(scheme) => {
                return Ok(Report::new(checks::dangerous_scheme(scheme).0));
            }
            Link::App(app) => {
                let mut report = Report::new(checks::app_link(&app, &self.rules).0);
                report.destination = app.target.map(|t| t.url.into());
                return Ok(report);
            }
            Link::Web(link) => link,
        };
        let mut findings = checks::run(&link, &self.rules, 0);
        checks::malformed(&link, &self.rules, &mut findings);
        if let Some(shown) = visible_text.and_then(text::shown_link) {
            checks::visible_text(&link, &shown, &self.rules, &mut findings);
        }
        let mut report = Report::new(findings.0);
        report.destination = checks::destination(&link);
        report.url = Some(link.url.into());
        match link.host {
            HostInfo::Ip(ip) => report.host = Some(ip.to_string()),
            HostInfo::Name(name) => {
                report.domain = Some(name.domain().to_owned());
                report.host = Some(name.ascii);
            }
        }
        Ok(report)
    }
}

/// What the caller added to the built-in lists.
#[derive(Debug, Clone, Default)]
pub(crate) struct Rules {
    pub brands: Brands,
    trusted: HashSet<String>,
    /// Hosts, and pages written as `host/path` or `host/path?query`.
    blocked: HashSet<String>,
}

impl Rules {
    pub fn is_trusted(&self, host: &str) -> bool {
        contains_host(&self.trusted, host)
    }

    pub fn is_blocked(&self, link: &WebLink) -> bool {
        if self.blocked.is_empty() {
            return false;
        }
        contains_host(&self.blocked, host(link))
            || page(link).is_some_and(|page| {
                let without_query = page.split('?').next().unwrap_or_default().trim_end_matches('/');
                self.blocked.contains(without_query) || self.blocked.contains(&page)
            })
    }
}

/// Whether the list has this host or a domain above it.
fn contains_host(list: &HashSet<String>, host: &str) -> bool {
    !list.is_empty()
        && (list.contains(host)
            || host
                .match_indices('.')
                .any(|(i, _)| list.contains(&host[i + 1..])))
}

pub(crate) fn host(link: &WebLink) -> &str {
    match &link.host {
        HostInfo::Name(name) => &name.ascii,
        HostInfo::Ip(_) => link.url.host_str().unwrap_or_default(),
    }
}

/// `host/path?query`, or nothing for a home page.
fn page(link: &WebLink) -> Option<String> {
    let path = link.url.path().trim_end_matches('/');
    let query = link.url.query().filter(|q| !q.is_empty());
    if path.is_empty() && query.is_none() {
        return None;
    }
    let query = query.map(|q| format!("?{q}")).unwrap_or_default();
    Some(format!("{}{path}{query}", host(link)))
}

fn web_link(text: &str) -> Result<Box<WebLink>, SetupError> {
    match parse::parse(text) {
        Ok(Link::Web(link)) => Ok(link),
        _ => Err(SetupError::InvalidDomain(text.to_owned())),
    }
}

/// Reads a domain that belongs to one owner.
fn site(text: &str) -> Result<String, SetupError> {
    let link = web_link(text)?;
    if page(&link).is_some() {
        return Err(SetupError::InvalidDomain(text.to_owned()));
    }
    if matches!(&link.host, HostInfo::Name(name) if name.bare_suffix) {
        return Err(SetupError::SharedDomain(text.to_owned()));
    }
    let host = host(&link);
    Ok(host.strip_prefix("www.").unwrap_or(host).to_owned())
}

/// Why an [`Analyzer`] could not be set up. Holds the text that was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SetupError {
    /// The brand name is too short, or not written in plain Latin letters.
    InvalidName(String),
    /// The brand has no domains of its own.
    NoDomains(String),
    /// Not a domain, or a trusted site was given with a path.
    InvalidDomain(String),
    /// Many people can register names under this one, such as `com`.
    SharedDomain(String),
}

impl fmt::Display for SetupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidName(name) => write!(
                f,
                "brand name \"{name}\" needs at least 3 letters or digits, all from a to z or 0 to 9, as it would appear in a domain"
            ),
            Self::NoDomains(name) => write!(f, "brand \"{name}\" needs at least one official domain"),
            Self::InvalidDomain(text) => write!(f, "\"{text}\" is not a valid domain"),
            Self::SharedDomain(text) => {
                write!(
                    f,
                    "\"{text}\" is shared by many owners, so it cannot be trusted as a whole"
                )
            }
        }
    }
}

impl Error for SetupError {}
