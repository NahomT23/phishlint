#![doc = include_str!("../README.md")]

mod analyzer;
mod brands;
mod checks;
mod lists;
mod matching;
mod parse;
mod random;
mod report;
mod services;
mod suffix;
mod text;

use std::sync::LazyLock;

pub use analyzer::{Analyzer, SetupError};
pub use parse::MAX_LINK_LEN;
pub use report::{AnalyzeError, Check, FoundLink, Reason, Report, TextReport, Verdict};

static BUILT_IN: LazyLock<Analyzer> = LazyLock::new(Analyzer::new);

/// Analyzes one link and explains any warning signs.
///
/// The text is read the way a browser would read it. A missing `https://` is
/// fine. "Defanged" links such as `hxxp://example[.]com` are understood, but count
/// as badly written. Nothing is
/// opened or looked up, so this is fine to call on live phishing links.
///
/// Use an [`Analyzer`] to add your own brands, trusted sites or blocklist.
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
    BUILT_IN.analyze(link)
}

/// Finds and analyzes every link in a message.
///
/// See [`Analyzer::analyze_text`].
///
/// # Examples
///
/// ```
/// use phishlint::{Verdict, analyze_text};
///
/// let report = analyze_text("Your parcel is waiting: usps.com-track.top/pay. Thank you!");
/// assert_eq!(report.verdict, Verdict::HighRisk);
/// assert_eq!(report.links[0].text, "usps.com-track.top/pay");
/// ```
#[must_use]
pub fn analyze_text(text: &str) -> TextReport {
    BUILT_IN.analyze_text(text)
}
