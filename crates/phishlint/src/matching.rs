//! Finds brand names inside one part of a host, including misspelled ones.

use std::{borrow::Cow, collections::HashMap, sync::LazyLock};

use crate::{
    brands::{BRANDS, Brand},
    lists::{self, LURE_WORDS, NEAR_EVERYDAY, ORDINARY, STRONG_LURES, WORDS_WITH_BRANDS},
};

/// Shorter names are one typo away from too many ordinary words.
const MIN_TYPO_LEN: usize = 6;
/// Shorter names turn up by chance inside longer words.
const MIN_INSIDE_LEN: usize = 6;

static KEYWORDS: LazyLock<HashMap<&str, &Brand>> =
    LazyLock::new(|| BRANDS.iter().map(|b| (&*b.keyword, b)).collect());

static OFFICIAL: LazyLock<HashMap<&str, &Brand>> = LazyLock::new(|| {
    BRANDS
        .iter()
        .flat_map(|b| b.domains.iter().map(move |d| (&**d, b)))
        .collect()
});

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// `paypal`
    Exact,
    /// `paypal-login`, `paypallogin` or `paypal24`
    WithLure,
    /// `paypal-anything`
    Word,
    /// `getpaypalnow`
    Inside,
    /// `pay-pal`
    Hyphenated,
    /// `paypa1`
    Swapped,
    /// `paypall`
    Typo,
}

/// The built-in brands plus any the caller added, which are looked at first.
#[derive(Debug, Clone, Default)]
pub(crate) struct Brands {
    pub custom: Vec<Brand>,
}

impl Brands {
    fn all(&self) -> impl Iterator<Item = &Brand> {
        self.custom.iter().chain(BRANDS)
    }

    fn keyword(&self, word: &str) -> Option<&Brand> {
        self.custom
            .iter()
            .find(|b| b.keyword == word)
            .or_else(|| KEYWORDS.get(word).copied())
    }

    /// The brand that owns this exact domain.
    pub fn official(&self, domain: &str) -> Option<&Brand> {
        self.custom
            .iter()
            .find(|b| b.domains.iter().any(|d| d == domain))
            .or_else(|| OFFICIAL.get(domain).copied())
    }

    /// Looks for a brand in one lowercase ASCII label.
    pub fn find(&self, label: &str) -> Option<(&Brand, Kind)> {
        // Encoded labels are compared by how they look, in `checks::foreign_letters`.
        if label.starts_with("xn--") {
            return None;
        }
        if lists::contains(ORDINARY, label) {
            // An ordinary word can still be the exact name of an added brand.
            let own = self.custom.iter().find(|b| b.keyword == label);
            return own.map(|b| (b, Kind::Exact));
        }
        self.find_spelled(label)
            .or_else(|| {
                let (brand, _) = swapped_back(label).find_map(|l| self.find_spelled(&l))?;
                Some((brand, Kind::Swapped))
            })
            .or_else(|| self.find_mirrored(label))
            .or_else(|| self.find_typo(label))
            .or_else(|| self.find_inside(label))
            .or_else(|| {
                let (brand, _) = swapped_back(label).find_map(|l| self.find_inside(&l))?;
                Some((brand, Kind::Swapped))
            })
    }

    /// `l` and `i` look the same in many fonts, as in `appleld`.
    fn find_mirrored(&self, label: &str) -> Option<(&Brand, Kind)> {
        let same = |a: u8, b: u8| a == b || matches!((a, b), (b'l', b'i') | (b'i', b'l'));
        let brand = label.split('-').find_map(|word| {
            self.all().find(|b| {
                b.keyword.len() >= MIN_TYPO_LEN
                    && b.keyword.len() == word.len()
                    && b.keyword != word
                    && word.bytes().zip(b.keyword.bytes()).all(|(a, b)| same(a, b))
            })
        })?;
        Some((brand, Kind::Swapped))
    }

    fn find_inside(&self, label: &str) -> Option<(&Brand, Kind)> {
        let brand = self.all().find(|b| {
            !b.everyday
                && b.keyword.len() >= MIN_INSIDE_LEN
                && b.keyword.len() < label.len()
                && label.contains(&*b.keyword)
                && !only_in_ordinary_words(label, &b.keyword)
                // Many names end in "i" before "cloud", as in `huaweicloud`.
                && (b.keyword != "icloud" || label.starts_with("icloud"))
        })?;
        Some((brand, Kind::Inside))
    }

    /// Looks for a correctly spelled brand.
    pub fn find_spelled(&self, label: &str) -> Option<(&Brand, Kind)> {
        if let Some(brand) = self.keyword(label) {
            return Some((brand, Kind::Exact));
        }
        let joined = if label.contains('-') {
            Cow::Owned(label.replace('-', ""))
        } else {
            Cow::Borrowed(label)
        };
        if let Some(brand) = self.keyword(&joined).filter(|b| !b.everyday) {
            return Some((brand, Kind::Hyphenated));
        }
        let with_lure = self.all().find(|b| {
            // Words such as "trackwise" end in "wise" without meaning the company.
            let suffix = if b.keyword == "wise" && !label.ends_with("-wise") {
                None
            } else {
                joined.strip_suffix(&*b.keyword)
            };
            let around = [joined.strip_prefix(&*b.keyword), suffix];
            around.into_iter().flatten().any(only_lures)
        });
        if let Some(brand) = with_lure {
            return Some((brand, Kind::WithLure));
        }
        if !label.contains('-') {
            return None;
        }
        let has = |list| label.split('-').any(|word| lists::contains(list, word));
        let word = |everyday| {
            label
                .split('-')
                .find_map(|word| self.keyword(word).filter(|b| b.everyday == everyday))
        };
        if let Some(brand) = word(false) {
            let kind = if has(LURE_WORDS) {
                Kind::WithLure
            } else {
                Kind::Word
            };
            return Some((brand, kind));
        }
        // `apple-pie-shop` is normal; `apple-account-check` is not.
        let brand = word(true).filter(|_| has(STRONG_LURES))?;
        Some((brand, Kind::Word))
    }

    fn find_typo(&self, label: &str) -> Option<(&Brand, Kind)> {
        label
            .split('-')
            .filter(|w| is_typo_candidate(w))
            .find_map(|word| {
                self.all().find(|b| {
                    b.distinctive
                        && b.keyword.len() >= MIN_TYPO_LEN
                        && (one_edit_apart(word, &b.keyword) || repeats_letters(word, &b.keyword))
                })
            })
            .map(|brand| (brand, Kind::Typo))
    }

    /// A misspelled everyday brand next to a lure word, as in `ledzer-live`.
    ///
    /// Too weak for a registered name, but worth a warning on hosting where
    /// anyone can take a name for free.
    pub fn find_hosted_typo(&self, label: &str) -> Option<&Brand> {
        if !label.split('-').any(|w| lists::contains(LURE_WORDS, w)) {
            return None;
        }
        label
            .split('-')
            .filter(|w| is_typo_candidate(w) && !lists::contains(NEAR_EVERYDAY, w))
            .find_map(|word| {
                self.all().find(|b| {
                    b.everyday && b.keyword.len() >= MIN_TYPO_LEN && one_edit_apart(word, &b.keyword)
                })
            })
    }
}

/// Whether every mention of the brand is part of a word such as `revolution`.
fn only_in_ordinary_words(label: &str, keyword: &str) -> bool {
    let mut words = WORDS_WITH_BRANDS
        .iter()
        .filter(|w| w.contains(keyword) && label.contains(**w))
        .peekable();
    words.peek().is_some()
        && !words
            .fold(Cow::Borrowed(label), |rest, w| rest.replace(w, "-").into())
            .contains(keyword)
}

/// Whether text is one or two lure words, optionally with digits around them, as
/// in `secureverify24`.
fn only_lures(text: &str) -> bool {
    let text = text.trim_matches(|c: char| c.is_ascii_digit());
    text.is_empty()
        || LURE_WORDS.iter().any(|w| {
            text.strip_prefix(w)
                .is_some_and(|rest| rest.is_empty() || lists::contains(LURE_WORDS, rest))
        })
}

/// Undoes common character swaps and returns each possible original.
fn swapped_back(label: &str) -> impl Iterator<Item = String> {
    let digits = label.bytes().any(|b| b"0134578".contains(&b));
    let pairs = label.contains("rn") || label.contains("vv");
    // `1` can stand for `l` or `i`.
    let ones: &[char] = match (digits, label.contains('1')) {
        (_, true) => &['l', 'i'],
        (true, false) => &['l'],
        (false, false) if pairs => &['l'],
        _ => &[],
    };
    ones.iter().flat_map(move |one| {
        let text: String = label
            .chars()
            .map(|c| match c {
                '0' => 'o',
                '1' => *one,
                '3' => 'e',
                '4' => 'a',
                '5' => 's',
                '7' => 't',
                '8' => 'b',
                c => c,
            })
            .collect();
        // Try both, because names such as Klarna really contain `rn`.
        let joined = pairs.then(|| text.replace("rn", "m").replace("vv", "w"));
        joined.into_iter().chain(digits.then_some(text))
    })
}

fn is_typo_candidate(word: &str) -> bool {
    word.len() + 1 >= MIN_TYPO_LEN
        && !lists::contains(LURE_WORDS, word)
        && !lists::contains(ORDINARY, word)
        // Many hosting companies are called something-cloud.
        && !word.ends_with("cloud")
}

/// Whether `word` is the keyword with some letters repeated, as in `trezoorr`.
fn repeats_letters(word: &str, keyword: &str) -> bool {
    let (mut rest, mut last) = (keyword.bytes().peekable(), None);
    word.len() > keyword.len()
        && word.bytes().all(|b| {
            if rest.next_if_eq(&b).is_some() {
                last = Some(b);
                true
            } else {
                last == Some(b)
            }
        })
        && rest.peek().is_none()
}

/// Whether one insertion, deletion, substitution or swap of neighbours turns
/// `a` into `b`. Runs in linear time without allocating.
pub(crate) fn one_edit_apart(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (short, long) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    if long.len() - short.len() > 1 {
        return false;
    }
    let same = short.iter().zip(long).take_while(|(x, y)| x == y).count();
    let (s, l) = (&short[same..], &long[same..]);
    if short.len() < long.len() {
        return *s == l[1..];
    }
    match (s, l) {
        ([], []) => false,
        ([s0, s1, s_rest @ ..], [l0, l1, l_rest @ ..]) if s0 == l1 && s1 == l0 && s_rest == l_rest => true,
        _ => s[1..] == l[1..],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brand_list_is_well_formed() {
        assert_eq!(KEYWORDS.len(), BRANDS.len(), "duplicate keyword");
        for b in BRANDS {
            assert!(b.keyword.len() >= 3, "{}", b.keyword);
            assert!(
                b.keyword
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()),
                "{}",
                b.keyword
            );
            assert!(!b.domains.is_empty(), "{}", b.keyword);
            for d in b.domains.iter() {
                assert_eq!(**d, d.to_ascii_lowercase());
            }
        }
    }

    #[test]
    fn matches_each_kind() {
        let brands = Brands::default();
        for (label, brand, kind) in [
            ("paypal", "PayPal", Kind::Exact),
            ("paypal-login", "PayPal", Kind::WithLure),
            ("securepaypal", "PayPal", Kind::WithLure),
            ("bank-of-america-verify", "Bank of America", Kind::WithLure),
            ("appleidverify", "Apple", Kind::WithLure),
            ("paypal-something", "PayPal", Kind::Word),
            ("getpaypalnow", "PayPal", Kind::Inside),
            ("pay-pal", "PayPal", Kind::Hyphenated),
            ("paypa1", "PayPal", Kind::Swapped),
            ("rnicrosoft", "Microsoft", Kind::Swapped),
            ("app1e-id", "Apple", Kind::Swapped),
            ("1nstagram", "Instagram", Kind::Swapped),
            ("k1arna", "Klarna", Kind::Swapped),
            ("appleld", "Apple", Kind::Swapped),
            ("relayg00gle", "Google", Kind::Swapped),
            ("ld-icloud", "iCloud", Kind::Word),
            ("paypall", "PayPal", Kind::Typo),
            ("gogole", "Google", Kind::Typo),
            ("trezoorr--thego", "Trezor", Kind::Typo),
            ("teiegram", "Telegram", Kind::Swapped),
            ("telegrem", "Telegram", Kind::Typo),
            ("outiook", "Outlook", Kind::Swapped),
            ("apple-account-check", "Apple", Kind::Word),
            ("wise-login", "Wise", Kind::WithLure),
            ("login-wise", "Wise", Kind::WithLure),
            ("revolut-revolution", "Revolut", Kind::Word),
            ("getrevolutrevolution", "Revolut", Kind::Inside),
        ] {
            let (b, k) = brands.find(label).unwrap_or_else(|| panic!("{label}: no match"));
            assert_eq!((&*b.name, k), (brand, kind), "{label}");
        }
    }

    #[test]
    fn leaves_ordinary_words_alone() {
        for label in [
            "example",
            "pineapple",
            "purchase",
            "steamship",
            "likewise",
            "apple-pie",
            "telegrams",
            "cooking",
            "ledgers",
            "strike-app",
            "my-bank",
            "goose",
            "qcloud",
            "connectwise",
            "finance",
            "trust",
            "skill",
            "the-shoppe",
            "interest",
            "revolution",
            "revolutionary-ideas",
            "philanthropic",
            "altruistic",
            "trackwise",
            "helpwise",
            "zoominfo",
            "ivanticloud",
            "e911cloud",
            "",
        ] {
            assert!(Brands::default().find(label).is_none(), "{label}");
        }
    }

    #[test]
    fn hosted_typos_need_a_lure_and_no_real_word() {
        let find = |label| {
            Brands::default()
                .find_hosted_typo(label)
                .map(|b| b.name.to_string())
        };
        assert_eq!(find("ledzer-live").as_deref(), Some("Ledger"));
        for label in ["ledzer", "ledzer-garden", "cooking-app", "stripes-web", "my-app"] {
            assert_eq!(find(label), None, "{label}");
        }
    }

    #[test]
    fn repeated_letters() {
        assert!(repeats_letters("trezoorr", "trezor"));
        assert!(repeats_letters("gooogle", "google"));
        for word in ["trezor", "trezorx", "ttrezo", "trreezo", "xtrezorr"] {
            assert!(!repeats_letters(word, "trezor"), "{word}");
        }
    }

    #[test]
    fn one_edit() {
        for (a, b) in [
            ("abc", "abd"),
            ("abc", "ab"),
            ("abc", "xabc"),
            ("abc", "acb"),
            ("a", ""),
        ] {
            assert!(one_edit_apart(a, b) && one_edit_apart(b, a), "{a} {b}");
        }
        for (a, b) in [
            ("abc", "abc"),
            ("abc", "cba"),
            ("abc", "a"),
            ("", ""),
            ("abcd", "badc"),
        ] {
            assert!(!one_edit_apart(a, b), "{a} {b}");
        }
    }
}
