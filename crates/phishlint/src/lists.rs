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
    "cutt.us",
    "da.gd",
    "dub.sh",
    "goo.su",
    "is.gd",
    "ity.im",
    "l.ead.me",
    "lnkd.in",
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
    "t.co",
    "t.ly",
    "t2m.io",
    "tiny.cc",
    "tiny.one",
    "tinyurl.com",
    "tr.ee",
    "u.gy",
    "u.to",
    "urlz.fr",
    "v.gd",
    "vk.cc",
    "x.gd",
];

/// File endings that run as a program.
pub(crate) static PROGRAMS: &[&str] = &[
    "apk", "appx", "bat", "cmd", "dmg", "exe", "hta", "iso", "jar", "lnk", "msi", "msix", "pif", "pkg",
    "ps1", "scr", "vbs", "wsf",
];

/// File endings that people expect to be harmless.
pub(crate) static DOCUMENTS: &[&str] = &[
    "csv", "doc", "docx", "gif", "html", "jpeg", "jpg", "mp3", "mp4", "pdf", "png", "ppt", "pptx", "rtf",
    "txt", "xls", "xlsx",
];

/// Words that phishing domains add to a brand name.
pub(crate) static LURE_WORDS: &[&str] = &[
    "access",
    "account",
    "accounts",
    "airdrop",
    "alert",
    "alerts",
    "app",
    "appeal",
    "appeals",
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
    "find",
    "gift",
    "gifts",
    "giveaway",
    "help",
    "helpdesk",
    "home",
    "id",
    "info",
    "invoice",
    "kyc",
    "live",
    "locked",
    "login",
    "logon",
    "mail",
    "mailer",
    "manage",
    "mobile",
    "my",
    "notice",
    "notification",
    "notifications",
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
    "protect",
    "protection",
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
    "signup",
    "store",
    "support",
    "suspended",
    "team",
    "track",
    "tracking",
    "transfer",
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
    "webaccess",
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
    "sparkassen",
    "switch",
    "telegraf",
    "telegrama",
    "telegramm",
    "telegrams",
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

/// Real words one letter away from a brand that is itself an everyday word.
pub(crate) static NEAR_EVERYDAY: &[&str] = &[
    "bookings", "booming", "booting", "broking", "cooking", "correo", "hedger", "hooking", "imports",
    "impost", "interact", "krakens", "ledge", "ledgers", "ledges", "lodger", "looking", "medicate",
    "outlooks", "pledger", "stride", "strike", "strip", "striped", "stripes", "strips", "strive", "tripe",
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

/// Endings for private networks, documentation and Tor. No public website has them.
pub(crate) static PRIVATE_ENDINGS: &[&str] = &[
    "corp",
    "example",
    "home",
    "internal",
    "intranet",
    "invalid",
    "lan",
    "local",
    "localdomain",
    "localhost",
    "onion",
    "private",
    "test",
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
            PROGRAMS,
            DOCUMENTS,
            LURE_WORDS,
            STRONG_LURES,
            ORDINARY,
            NEAR_EVERYDAY,
            WORDS_WITH_BRANDS,
            PRIVATE_ENDINGS,
            SELF_HOSTED,
        ] {
            for pair in list.windows(2) {
                assert!(pair[0] < pair[1], "{} must come before {}", pair[1], pair[0]);
            }
        }
        assert!(STRONG_LURES.iter().all(|w| contains(LURE_WORDS, w)));
    }
}
