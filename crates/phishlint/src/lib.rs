#![doc = include_str!("../README.md")]

mod analyzer;
mod brands;
mod checks;
mod lists;
mod matching;
mod parse;
mod report;
mod services;

use std::sync::LazyLock;

pub use analyzer::{Analyzer, SetupError};
pub use parse::MAX_LINK_LEN;
pub use report::{AnalyzeError, Check, Reason, Report, Verdict};

/// Analyzes one link and explains any warning signs.
///
/// The text is read the way a browser would read it. A missing `https://` is
/// fine, and so are "defanged" links such as `hxxp://example[.]com`. Nothing is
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
    static BUILT_IN: LazyLock<Analyzer> = LazyLock::new(Analyzer::new);
    BUILT_IN.analyze(link)
}
