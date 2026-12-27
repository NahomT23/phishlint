//! Short word and domain lists. Every list is sorted, so lookups can use
//! binary search; a test enforces this.

/// Endings that are cheap or free and often abused, or that look like files.
pub(crate) static RISKY_TLDS: &[&str] = &[
    "bond", "buzz", "cam", "cf", "cfd", "click", "country", "cyou", "ga", "gdn", "gq", "help", "icu", "lat",
    "lol", "ml", "monster", "mov", "pw", "quest", "rest", "sbs", "shop", "support", "surf", "tk", "top",
    "vip", "wang", "win", "work", "xin", "xyz", "zip",
];

/// Services that turn any link into a short one.
pub(crate) static SHORTENERS: &[&str] = &[
    "bit.do",
    "bit.ly",
    "bitly.com",
    "bl.ink",
    "buff.ly",
    "clck.ru",
    "cutt.ly",
    "goo.su",
    "is.gd",
    "ity.im",
    "l.ead.me",
    "lnkiy.com",
    "n9.cl",
    "ow.ly",
    "qr.ae",
    "qrco.de",
    "rb.gy",
    "rebrand.ly",
    "s.id",
    "shorturl.at",
    "shorturl.gg",
    "soo.gd",
    "surl.li",
    "t.ly",
    "t2m.io",
    "tiny.cc",
    "tiny.one",
    "tinyurl.com",
    "tr.ee",
    "u.to",
    "urlz.fr",
    "v.gd",
    "vk.cc",
];

/// Words that phishing domains add to a brand name.
pub(crate) static LURE_WORDS: &[&str] = &[
    "access",
    "account",
    "accounts",
    "alert",
    "alerts",
    "app",
    "assist",
    "auth",
    "authenticate",
    "bank",
    "billing",
    "bonus",
    "bonuses",
    "center",
    "claim",
    "claims",
    "client",
    "com",
    "confirm",
    "confirmation",
    "connect",
    "customer",
    "customers",
    "delivery",
    "desk",
    "gift",
    "gifts",
    "giveaway",
    "help",
    "helpdesk",
    "home",
    "id",
    "info",
    "invoice",
    "live",
    "locked",
    "login",
    "logon",
    "mail",
    "manage",
    "mobile",
    "my",
    "notice",
    "official",
    "online",
    "pack",
    "package",
    "parcel",
    "password",
    "pay",
    "payment",
    "payments",
    "portal",
    "promo",
    "recover",
    "recovery",
    "redelivery",
    "refund",
    "refunds",
    "reset",
    "restore",
    "reward",
    "rewards",
    "secure",
    "secured",
    "security",
    "service",
    "services",
    "shipping",
    "signin",
    "signon",
    "store",
    "support",
    "suspended",
    "team",
    "track",
    "tracking",
    "unlock",
    "update",
    "updates",
    "validate",
    "validation",
    "verification",
    "verified",
    "verify",
    "wallet",
    "web",
    "webmail",
    "webscr",
    "www",
];

/// The subset of [`LURE_WORDS`] that is a warning sign without a brand.
pub(crate) static STRONG_LURES: &[&str] = &[
    "account",
    "accounts",
    "authenticate",
    "billing",
    "confirm",
    "confirmation",
    "invoice",
    "locked",
    "login",
    "logon",
    "password",
    "recover",
    "recovery",
    "redelivery",
    "refund",
    "secure",
    "secured",
    "signin",
    "signon",
    "suspended",
    "unlock",
    "update",
    "validate",
    "validation",
    "verification",
    "verify",
    "wallet",
    "webmail",
    "webscr",
];

/// Ordinary names that would otherwise look like a misspelled or extended brand.
pub(crate) static ORDINARY: &[&str] = &[
    "connectwise",
    "discard",
    "finance",
    "goggle",
    "haystack",
    "inmost",
    "interest",
    "klara",
    "minted",
    "papal",
    "paypay",
    "phoneme",
    "postal",
    "revolt",
    "schwa",
    "shoppe",
    "shrill",
    "skill",
    "switch",
    "tinted",
    "titter",
    "tremor",
    "trevor",
    "trust",
    "twister",
    "vined",
    "witch",
    "zoominfo",
];

/// Ordinary words with a brand name inside them, such as Revolut in `revolution`.
pub(crate) static WORDS_WITH_BRANDS: &[&str] = &[
    "altruist",
    "amazonas",
    "amazonia",
    "amazonite",
    "discordan",
    "misanthropic",
    "philanthropic",
    "revolution",
    "twitching",
    "twitchy",
];

/// Tools that organisations run under their own domain, as in `gitlab.gnome.org`.
pub(crate) static SELF_HOSTED: &[&str] = &["bitbucket", "github", "gitlab", "okta", "sharepoint"];

pub(crate) fn contains(list: &[&str], item: &str) -> bool {
    list.binary_search(&item).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_are_sorted_and_unique() {
        for list in [
            RISKY_TLDS,
            SHORTENERS,
            LURE_WORDS,
            STRONG_LURES,
            ORDINARY,
            WORDS_WITH_BRANDS,
            SELF_HOSTED,
        ] {
            for pair in list.windows(2) {
                assert!(pair[0] < pair[1], "{} must come before {}", pair[1], pair[0]);
            }
        }
        assert!(STRONG_LURES.iter().all(|w| contains(LURE_WORDS, w)));
    }
}
