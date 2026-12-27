//! Finds the ending under which people register names, such as `com`, `co.uk`
//! or `github.io`, using the [Public Suffix List](https://publicsuffix.org).
//!
//! The list is kept as text, which makes the WebAssembly file much smaller than
//! compiled code would. `suffixes.txt` has one rule per line, sorted by label
//! from the right because that compresses well. A `+` marks companies that host
//! other people's pages. `examples/suffixes.rs` creates it.

use std::{collections::HashMap, sync::LazyLock};

static LIST: &str = include_str!("suffixes.txt");
/// No rule has more labels than this.
const MAX_LABELS: usize = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A normal ending, such as `com` or `co.uk`.
    Registry,
    /// The ending belongs to a company that hosts other people's pages.
    Hosting,
    /// Not on the list, such as `localhost`.
    Unknown,
}

/// The rules for one name.
#[derive(Default)]
struct Rules {
    /// `co.uk`
    exact: Option<Kind>,
    /// `*.ck`, which makes every name directly under `ck` an ending.
    wildcard: Option<Kind>,
    /// `!www.ck`, which is an ordinary name in spite of `*.ck`.
    exception: Option<Kind>,
}

/// Built on first use, which takes about a millisecond.
static RULES: LazyLock<HashMap<&str, Rules>> = LazyLock::new(|| {
    let mut rules = HashMap::<&str, Rules>::with_capacity(11_000);
    for line in LIST.lines() {
        let (rule, kind) = match line.strip_suffix('+') {
            Some(rule) => (rule, Kind::Hosting),
            None => (line, Kind::Registry),
        };
        if let Some(name) = rule.strip_prefix("*.") {
            rules.entry(name).or_default().wildcard = Some(kind);
        } else if let Some(name) = rule.strip_prefix('!') {
            rules.entry(name).or_default().exception = Some(kind);
        } else {
            rules.entry(rule).or_default().exact = Some(kind);
        }
    }
    rules
});

/// Length in bytes of the ending of a lowercase ASCII host, and what it is.
pub(crate) fn find(host: &str) -> (usize, Kind) {
    let last = host.rsplit('.').next().unwrap_or_default();
    let mut found = (last.len(), Kind::Unknown);
    let mut wildcard = None;
    // From the shortest ending to the longest, because the longest rule wins.
    let starts = host.rmatch_indices('.').map(|(i, _)| i + 1).chain([0]);
    for start in starts.take(MAX_LABELS) {
        let name = &host[start..];
        let rules = RULES.get(name);
        if let Some(kind) = rules.and_then(|r| r.exception) {
            let parent = name.split_once('.').map_or(name, |(_, parent)| parent);
            return (parent.len(), kind);
        }
        if let Some(kind) = rules.and_then(|r| r.exact).or(wildcard) {
            found = (name.len(), kind);
        }
        wildcard = rules.and_then(|r| r.wildcard);
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The same answer from the `psl` crate, which reads names with accents and
    /// other scripts in their original form.
    fn expected(host: &str) -> (usize, Kind) {
        let unicode = idna::domain_to_unicode(host).0;
        let suffix = psl::suffix(unicode.as_bytes()).expect(host);
        let kind = match suffix.typ() {
            Some(psl::Type::Icann) => Kind::Registry,
            Some(psl::Type::Private) => Kind::Hosting,
            None => Kind::Unknown,
        };
        let labels = suffix.as_bytes().split(|b| *b == b'.').count();
        let len = host.rsplit('.').take(labels).map(str::len).sum::<usize>() + labels - 1;
        (len, kind)
    }

    #[test]
    fn agrees_with_the_psl_crate_on_every_rule() {
        assert!(LIST.lines().count() > 10_000);
        let mut different = Vec::new();
        for line in LIST.lines() {
            let name = line.trim_end_matches('+').trim_start_matches(['!', '*', '.']);
            for host in [
                name.to_owned(),
                format!("example.{name}"),
                format!("a.b.example.{name}"),
                format!("www.{name}"),
                format!("{name}.example"),
                format!("x{name}"),
            ] {
                // The crate misses `*.run.app` for `mtls.run.app`, because there is
                // also a longer rule, `*.mtls.run.app`. The standard counts both.
                let wildcard = host
                    .split_once('.')
                    .and_then(|(_, parent)| RULES.get(parent)?.wildcard);
                if wildcard.is_some_and(|kind| find(&host) == (host.len(), kind)) {
                    continue;
                }
                if find(&host) != expected(&host) {
                    different.push(host);
                }
            }
        }
        assert_eq!(different, Vec::<String>::new());
    }

    #[test]
    fn finds_endings() {
        for (host, len, kind) in [
            ("paypal.com", 3, Kind::Registry),
            ("a.co.uk", 5, Kind::Registry),
            ("a.b.github.io", 9, Kind::Hosting),
            ("x.anything.ck", 11, Kind::Registry),
            ("www.ck", 2, Kind::Registry),
            ("localhost", 9, Kind::Unknown),
            ("a.b.internal", 8, Kind::Unknown),
            ("xn--e1afmkfd.xn--p1ai", 8, Kind::Registry),
            ("a.b.c.d.e.f.g.h.i.j.com", 3, Kind::Registry),
        ] {
            assert_eq!(find(host), (len, kind), "{host}");
        }
    }
}
