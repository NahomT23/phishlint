use std::{error::Error, fmt};

/// Overall result for a link.
///
/// There is deliberately no "safe" verdict: an offline check can find warning
/// signs, but it cannot prove that a link is harmless.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize), serde(rename_all = "snake_case"))]
#[non_exhaustive]
pub enum Verdict {
    /// Score below 30: nothing notable was found.
    NoSignals,
    /// Score 30 to 59: treat with care.
    Suspicious,
    /// Score 60 or more: strong signs of phishing.
    HighRisk,
}

impl Verdict {
    pub(crate) const fn from_score(score: u8) -> Self {
        match score {
            0..=29 => Self::NoSignals,
            30..=59 => Self::Suspicious,
            _ => Self::HighRisk,
        }
    }

    /// Stable machine-readable name, such as `high_risk`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoSignals => "no_signals",
            Self::Suspicious => "suspicious",
            Self::HighRisk => "high_risk",
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

macro_rules! checks {
    ($($(#[$doc:meta])* $name:ident => $id:literal,)*) => {
        /// The check that produced a [`Reason`].
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[cfg_attr(feature = "serde", derive(serde::Serialize), serde(rename_all = "snake_case"))]
        #[non_exhaustive]
        pub enum Check { $($(#[$doc])* $name,)* }

        impl Check {
            /// Stable machine-readable name, such as `brand_misplaced`.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$name => $id,)* }
            }
        }
    };
}

checks! {
    /// The link or its site is on the blocklist given to the [`Analyzer`](crate::Analyzer).
    Blocked => "blocked",
    /// A brand name appears on a domain the brand does not own.
    BrandMisplaced => "brand_misplaced",
    /// A brand name is on a country ending, such as `paypal.io`. It may be the
    /// brand's own country site, so this alone never changes the verdict.
    UnconfirmedBrand => "unconfirmed_brand",
    /// The domain is a misspelling of a brand, such as `paypa1.com`.
    BrandLookalike => "brand_lookalike",
    /// Letters from other alphabets imitate a brand.
    Homoglyph => "homoglyph",
    /// One name mixes alphabets that are not normally combined.
    MixedScripts => "mixed_scripts",
    /// Text before an `@` hides the real host.
    UserInfo => "user_info",
    /// The link is written incorrectly, such as `https//example.com` or an ending
    /// that does not exist. It may be a typing mistake.
    Malformed => "malformed",
    /// The host starts with another website's name, as in `example.com.other.net`.
    DisguisedHost => "disguised_host",
    /// The host is an IP address rather than a name.
    IpHost => "ip_host",
    /// The host is an IP address written in a disguised form.
    ObfuscatedIp => "obfuscated_ip",
    /// The host, or ordinary letters in the path, are percent-encoded.
    Encoding => "encoding",
    /// The link runs code or carries its own content, such as `javascript:`.
    DangerousScheme => "dangerous_scheme",
    /// Opens an app instead of a browser, such as `ms-word:`.
    AppLink => "app_link",
    /// Downloads a program, or a program named to look like a document.
    RiskyDownload => "risky_download",
    /// The domain ending is often abused.
    RiskyTld => "risky_tld",
    /// A shortener hides the destination.
    Shortener => "shortener",
    /// The host has unusually many subdomains.
    ManySubdomains => "many_subdomains",
    /// The domain contains words used to rush or reassure victims.
    LureWords => "lure_words",
    /// The domain contains many hyphens.
    ManyHyphens => "many_hyphens",
    /// The name looks machine-generated and is on a shared service.
    RandomName => "random_name",
    /// The page is on a service where anyone can publish.
    SharedHosting => "shared_hosting",
    /// The link carries another site's address, or is known to redirect there.
    EmbeddedUrl => "embedded_url",
    /// The text people see shows a different address from the one the link opens.
    MisleadingText => "misleading_text",
    /// The link is too long to check in full.
    LongLink => "long_link",
    /// The link uses an unusual port.
    UnusualPort => "unusual_port",
}

impl fmt::Display for Check {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One warning sign found in a link.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[non_exhaustive]
pub struct Reason {
    /// The check that found it.
    pub check: Check,
    /// Points this added to the score.
    pub weight: u8,
    /// Plain-language explanation. The wording may change between versions;
    /// match on [`Reason::check`] instead.
    pub message: String,
    /// The brand being imitated or mentioned, such as `PayPal`.
    pub brand: Option<String>,
}

/// The analysis of one link.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[non_exhaustive]
pub struct Report {
    /// Risk from 0 to 100. This is a rule-based score, not a probability.
    pub score: u8,
    /// Overall result, derived from the score.
    pub verdict: Verdict,
    /// Warning signs, strongest first.
    pub reasons: Vec<Reason>,
    /// The host a browser would really connect to first, in ASCII form. For a
    /// redirect link such as `google.com/url?q=...` this is still `google.com`.
    pub host: Option<String>,
    /// The part of the host somebody registered, such as `secure-login.xyz`.
    pub domain: Option<String>,
    /// The full address a browser would open, tidied up and with `https://` added
    /// if it was missing. Empty for links such as `javascript:` and `ms-word:`,
    /// which should not be made clickable.
    pub url: Option<String>,
    /// Where a known redirect link, such as `google.com/url?q=...`, finally leads, or the
    /// address that a link such as `ms-word:` gives to an app.
    pub destination: Option<String>,
}

fn score(reasons: &[Reason]) -> u8 {
    reasons
        .iter()
        .fold(0u8, |sum, r| sum.saturating_add(r.weight))
        .min(100)
}

pub(crate) fn verdict(reasons: &[Reason]) -> Verdict {
    Verdict::from_score(score(reasons))
}

impl Report {
    pub(crate) fn new(mut reasons: Vec<Reason>) -> Self {
        reasons.sort_by_key(|r| std::cmp::Reverse(r.weight));
        let score = score(&reasons);
        Self {
            score,
            verdict: Verdict::from_score(score),
            reasons,
            host: None,
            domain: None,
            url: None,
            destination: None,
        }
    }

    pub(crate) fn add(&mut self, reason: Reason) {
        self.reasons.push(reason);
        self.reasons.sort_by_key(|r| std::cmp::Reverse(r.weight));
        self.score = score(&self.reasons);
        self.verdict = Verdict::from_score(self.score);
    }

    /// Whether a given check found something.
    #[must_use]
    pub fn has(&self, check: Check) -> bool {
        self.reasons.iter().any(|r| r.check == check)
    }
}

/// A link found in a message.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[non_exhaustive]
pub struct FoundLink {
    /// The link as written in the message.
    pub text: String,
    /// Where it starts in the message, in bytes.
    pub start: usize,
    /// Where it ends in the message, in bytes.
    pub end: usize,
    /// The analysis of this link.
    pub report: Report,
}

/// The analysis of a message.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[non_exhaustive]
pub struct TextReport {
    /// The score of the riskiest link, or 0 if there are no links. The words
    /// around the links are not judged.
    pub score: u8,
    /// Overall result, derived from the score.
    pub verdict: Verdict,
    /// Every link found, in the order of the message.
    pub links: Vec<FoundLink>,
}

impl TextReport {
    pub(crate) fn new(links: Vec<FoundLink>) -> Self {
        let score = links.iter().map(|l| l.report.score).max().unwrap_or(0);
        Self {
            score,
            verdict: Verdict::from_score(score),
            links,
        }
    }
}

/// Why a piece of text could not be analyzed.
///
/// An error does not mean a link is harmless.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AnalyzeError {
    /// The input was empty.
    Empty,
    /// The input was longer than [`MAX_LINK_LEN`](crate::MAX_LINK_LEN) bytes.
    TooLong,
    /// A browser could not open this as a link.
    InvalidUrl,
    /// The link is not for a web page, such as `mailto:`.
    UnsupportedScheme,
}

impl fmt::Display for AnalyzeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "the link is empty",
            Self::TooLong => "the link is too long",
            Self::InvalidUrl => "this is not a valid link",
            Self::UnsupportedScheme => "this type of link is not supported",
        })
    }
}

impl Error for AnalyzeError {}
