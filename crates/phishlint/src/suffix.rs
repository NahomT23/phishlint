//! Finds the ending under which people register names, such as `com`, `co.uk`
//! or `github.io`, using the [Public Suffix List](https://publicsuffix.org).
//!
//! The list is kept as text, which makes the WebAssembly file much smaller than
//! compiled code would. `suffixes.txt` has one rule per line, sorted by label
//! from the right. A `+` marks companies that host other people's pages.
//! `examples/suffixes.rs` creates it.

use std::cmp::Ordering;

static RULES: &str = include_str!("suffixes.txt");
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

/// Length in bytes of the ending of a lowercase ASCII host, and what it is.
pub(crate) fn find(host: &str) -> (usize, Kind) {
    let dots: Vec<usize> = host
        .rmatch_indices('.')
        .map(|(i, _)| i)
        .take(MAX_LABELS)
        .collect();
    let starts = dots
        .iter()
        .map(|i| i + 1)
        .chain((dots.len() < MAX_LABELS).then_some(0));
    let starts: Vec<usize> = starts.collect();
    // The longest rule wins, except that `!www.ck` overrules `*.ck`.
    for &start in starts.iter().rev() {
        let name = &host[start..];
        let parent = name.split_once('.').map_or("", |(_, parent)| parent);
        if let Some(kind) = rule("!", name) {
            return (parent.len(), kind);
        }
        let kind = rule("", name).or_else(|| {
            if parent.is_empty() {
                None
            } else {
                rule("*.", parent)
            }
        });
        if let Some(kind) = kind {
            return (name.len(), kind);
        }
    }
    let last = dots.first().map_or(host, |i| &host[i + 1..]);
    (last.len(), Kind::Unknown)
}

/// Looks up one line by binary search over the text.
fn rule(mark: &str, name: &str) -> Option<Kind> {
    let (mut low, mut high) = (0, RULES.len());
    while low < high {
        let middle = low + (high - low) / 2;
        let bytes = RULES.as_bytes();
        let start = bytes[..middle]
            .iter()
            .rposition(|b| *b == b'\n')
            .map_or(0, |i| i + 1);
        let end = bytes[middle..]
            .iter()
            .position(|b| *b == b'\n')
            .map_or(RULES.len(), |i| middle + i);
        let line = &RULES[start..end];
        let (text, kind) = match line.strip_suffix('+') {
            Some(text) => (text, Kind::Hosting),
            None => (line, Kind::Registry),
        };
        match compare(text, mark, name) {
            Ordering::Equal => return Some(kind),
            Ordering::Less => low = end + 1,
            Ordering::Greater => high = start,
        }
    }
    None
}

/// Compares a line with `mark` + `name`, label by label from the right.
fn compare(line: &str, mark: &str, name: &str) -> Ordering {
    let mut wanted = name.rsplit('.').peekable();
    let mut line = line.rsplit('.');
    while let Some(label) = wanted.next() {
        let Some(other) = line.next() else {
            return Ordering::Less;
        };
        let last_with_mark = mark == "!" && wanted.peek().is_none();
        let order = if last_with_mark {
            other.bytes().cmp(mark.bytes().chain(label.bytes()))
        } else {
            other.cmp(label)
        };
        if order != Ordering::Equal {
            return order;
        }
    }
    match (line.next(), mark) {
        (None, "*.") => Ordering::Less,
        (Some(other), "*.") => other.cmp("*"),
        (None, _) => Ordering::Equal,
        (Some(_), _) => Ordering::Greater,
    }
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
        assert!(RULES.lines().count() > 10_000);
        let mut different = Vec::new();
        for line in RULES.lines() {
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
                let wildcard = host.split_once('.').and_then(|(_, parent)| rule("*.", parent));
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
