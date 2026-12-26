#![doc = include_str!("../README.md")]

mod brands;
mod checks;
mod lists;
mod matching;
mod parse;
mod report;
mod services;

pub use parse::MAX_LINK_LEN;
pub use report::{AnalyzeError, Check, Reason, Report, Verdict};

use parse::{HostInfo, Link};

/// Analyzes one link and explains any warning signs.
///
/// The text is read the way a browser would read it. A missing `https://` is
/// fine, and so are "defanged" links such as `hxxp://example[.]com`. Nothing is
/// opened or looked up, so this is fine to call on live phishing links.
///
/// # Errors
///
/// Returns an [`AnalyzeError`] if the text is empty, too long, not a valid
/// link, or not a link to a web page. This does not mean it is harmless.
///
/// # Examples
///
/// ```
/// use phishlint::{Check, Verdict, analyze};
///
/// let report = analyze("https://paypal.com.secure-login.xyz/verify")?;
/// assert_eq!(report.verdict, Verdict::HighRisk);
/// assert!(report.has(Check::BrandMisplaced));
/// assert_eq!(report.domain.as_deref(), Some("secure-login.xyz"));
/// # Ok::<(), phishlint::AnalyzeError>(())
/// ```
pub fn analyze(link: &str) -> Result<Report, AnalyzeError> {
    let link = match parse::parse(link)? {
        Link::Dangerous(scheme) => {
            return Ok(Report::new(checks::dangerous_scheme(scheme).0, None, None));
        }
        Link::Web(link) => link,
    };
    let findings = checks::run(&link, 0).0;
    let (host, domain) = match link.host {
        HostInfo::Ip(ip) => (ip.to_string(), None),
        HostInfo::Name(name) => {
            let domain = name.domain().to_owned();
            (name.ascii, Some(domain))
        }
    };
    Ok(Report::new(findings, Some(host), domain))
}
