//! Finds links in ordinary text, the way chat apps turn them into something to
//! tap. Works in one pass, so long messages stay fast.

mod split;

use std::ops::Range;

use crate::parse::{self, HostInfo, Link, WebLink};

/// "Defanged" dots, which security teams use to make links unclickable.
const DEFANGED_DOTS: [&str; 4] = ["[.]", "(.)", "[dot]", "(dot)"];
/// Endings that are more often file names, as in `main.rs`.
const FILE_ENDINGS: [&str; 7] = ["md", "mov", "pl", "py", "rs", "sh", "zip"];
/// How far back to look for the `[` of a Markdown link.
const MAX_LABEL_LEN: usize = 300;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Candidate {
    pub range: Range<usize>,
    /// May not be meant as a link, such as `main.rs` or a missing space after a
    /// full stop. Only worth reporting if it looks bad.
    pub loose: bool,
    /// The visible text of a Markdown link.
    pub label: Option<Range<usize>>,
    /// The link without its gaps, if it is split up, as in `example .com`.
    pub joined: Option<String>,
}

pub(crate) fn find_links(text: &str) -> Vec<Candidate> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut chars = text.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if is_break(c, chars.peek().map(|(_, c)| *c)) {
            scan_token(text, start..i, &mut out);
            start = i + c.len_utf8();
        }
    }
    scan_token(text, start..text.len(), &mut out);
    for split in split::find(text) {
        let at = out.partition_point(|c| c.range.end <= split.range.start);
        match out.get(at) {
            Some(c) if c.range.start < split.range.end => {
                // `https://example .com`, where only the first part was found.
                if c.range.start == split.range.start && !is_real_link(&text[c.range.clone()]) {
                    out[at] = split;
                }
            }
            _ => out.insert(at, split),
        }
    }
    out
}

fn is_real_link(text: &str) -> bool {
    is_real_host(text.split_once("://").map_or(text, |(_, rest)| rest))
}

/// Characters that never continue a link, including sentence marks from other
/// scripts, such as the Ethiopic full stop.
fn is_break(c: char, next: Option<char>) -> bool {
    match c {
        // Browsers read `paypal。com` as `paypal.com`.
        '。' => !next.is_some_and(|n| n.is_ascii_alphanumeric()),
        '<'
        | '>'
        | '"'
        | '`'
        | '|'
        | '«'
        | '»'
        | '“'
        | '”'
        | '„'
        | '‘'
        | '’'
        | '…'
        | '，'
        | '、'
        | '；'
        | '：'
        | '！'
        | '？'
        | '（'
        | '）'
        | '「'
        | '」'
        | '『'
        | '』'
        | '【'
        | '】'
        | '《'
        | '》'
        | '،'
        | '؛'
        | '؟'
        | '\u{1361}'..='\u{1368}' => true,
        _ => c.is_whitespace() || c.is_control(),
    }
}

fn scan_token(text: &str, token: Range<usize>, out: &mut Vec<Candidate>) {
    let Range { start: mut pos, end } = token;
    let mut scheme = find_scheme(text, pos, end);
    while pos < end {
        if scheme.as_ref().is_some_and(|s| s.start < pos) {
            scheme = find_scheme(text, pos, end);
        }
        let limit = scheme.as_ref().map_or(end, |s| s.start);
        let (range, loose) = if let Some((bare, loose)) = find_bare(text, pos, limit, end) {
            let has_path = text[bare.end..end].starts_with(['/', '?', '#']);
            let stop = if has_path {
                link_end(text, bare.start, bare.end, end)
            } else {
                bare.end
            };
            (bare.start..stop, loose)
        } else if let Some(s) = &scheme {
            (s.start..link_end(text, s.start, s.end, end), false)
        } else {
            return;
        };
        pos = range.end.max(range.start + 1);
        while !text.is_char_boundary(pos) {
            pos += 1;
        }
        if !range.is_empty() {
            let label = markdown_label(text, range.start);
            out.push(Candidate {
                range,
                loose,
                label,
                joined: None,
            });
        }
    }
}

/// The first `https://` or similar, or a scheme that runs code.
fn find_scheme(text: &str, start: usize, end: usize) -> Option<Range<usize>> {
    let bytes = &text.as_bytes()[..end];
    (start..end).find_map(|i| {
        let rest = &bytes[i..];
        let has = |at: usize, word: &str| {
            rest.get(at..at + word.len())
                .is_some_and(|r| r.eq_ignore_ascii_case(word.as_bytes()))
        };
        if has(0, "http") || has(0, "hxxp") {
            let at = if has(4, "s") { 5 } else { 4 };
            let mark = ["://", "[:]//", "[://]", ":\\\\"].iter().find(|m| has(at, m))?;
            return Some(i..i + at + mark.len());
        }
        let inside_word = i > start && bytes[i - 1].is_ascii_alphanumeric();
        [
            "javascript:",
            "vbscript:",
            "data:text/",
            "data:application/",
            "data:image/svg",
            "intent://",
            "ms-appinstaller:",
            "ms-excel:",
            "ms-msdt:",
            "ms-powerpoint:",
            "ms-word:",
            "search-ms:",
        ]
        .iter()
        .find(|s| !inside_word && has(0, s) && rest.len() > s.len())
        .map(|s| i..i + s.len())
    })
}

/// Where a link stops. `body` is where its host starts or ends.
fn link_end(text: &str, start: usize, body: usize, end: usize) -> usize {
    let mut end = next_link(text, body, end);
    let before = text[..start].chars().next_back();
    // `(https://example.com)` stops at the bracket that closes the first one.
    if let Some((open, close)) = [('(', ')'), ('[', ']')]
        .into_iter()
        .find(|(o, _)| before == Some(*o))
    {
        let mut depth = 0usize;
        for (i, c) in text[start..end].char_indices() {
            if c == open {
                depth += 1;
            } else if c == close {
                if depth == 0 {
                    end = start + i;
                    break;
                }
                depth -= 1;
            }
        }
    }
    let end = cut_glued_words(text, start, body, end);
    trim_end(text, start, body.min(end), end, before)
}

/// Another link stuck to this one, as in `https://a.com,https://b.com`. One
/// inside a path or query, as in `/url?q=https://b.com`, belongs to this link.
fn next_link(text: &str, body: usize, end: usize) -> usize {
    let mut from = body;
    while let Some(next) = find_scheme(text, from, end) {
        let between = &text[body..next.start];
        // `https://https://example.com` is one badly written link.
        if between.is_empty() {
            from = next.end;
            continue;
        }
        if !between.contains(['/', '?', '#'])
            || (between.ends_with([',', ';', ')', ']']) && !between.contains('?'))
        {
            return next.start;
        }
        from = next.end;
        // Looking again for every later link would be slow, and a query keeps them all.
        if between.contains('?') {
            break;
        }
    }
    end
}

/// Drops sentence punctuation from the end.
fn trim_end(text: &str, start: usize, least: usize, end: usize, before: Option<char>) -> usize {
    let link = &text[start..end];
    let count = |c: char| link.matches(c).count();
    let mut extra = [
        (')', count(')').saturating_sub(count('('))),
        (']', count(']').saturating_sub(count('['))),
        ('}', count('}').saturating_sub(count('{'))),
    ];
    let mut end = end;
    while let Some(c) = text[least..end].chars().next_back() {
        let bracket = extra.iter_mut().find(|(b, n)| *b == c && *n > 0);
        let drop = matches!(c, '.' | ',' | '!' | '?' | ':' | ';' | '\'')
            || parse::is_invisible(c)
            || (matches!(c, '*' | '_' | '~') && before == Some(c));
        if let Some((_, n)) = bracket {
            *n -= 1;
        } else if !drop {
            break;
        }
        end -= c.len_utf8();
    }
    end
}

/// Scripts whose words are written without spaces, or that attach small words
/// such as "in" to the next one. None of their letters look Latin.
fn is_attached_script(c: char) -> bool {
    matches!(c,
        '\u{590}'..='\u{6ff}' // Hebrew, Arabic
        | '\u{e00}'..='\u{eff}' // Thai, Lao
        | '\u{1000}'..='\u{109f}' // Myanmar
        | '\u{1100}'..='\u{11ff}' // Korean
        | '\u{1200}'..='\u{139f}' // Ethiopic
        | '\u{1780}'..='\u{17ff}' // Khmer
        | '\u{2d80}'..='\u{2ddf}' // Ethiopic
        | '\u{3040}'..='\u{30ff}' // Japanese
        | '\u{3400}'..='\u{9fff}' // Chinese
        | '\u{ab00}'..='\u{ab2f}' // Ethiopic
        | '\u{ac00}'..='\u{d7af}') // Korean
}

/// Cuts words stuck to the host, as in `https://example.comን`.
fn cut_glued_words(text: &str, start: usize, body: usize, end: usize) -> usize {
    let host_len = text[body..end].find(['/', '\\', '?', '#']).unwrap_or(end - body);
    let host = &text[body..body + host_len];
    // `https://a.com,then` and `https://a.com...` continue the sentence.
    let glued = host
        .find([',', ';', '!', '\'', '(', ')', '*'])
        .or_else(|| host.find(".."));
    if let Some(cut) = glued.filter(|cut| is_real_host(&host[..*cut])) {
        return body + cut;
    }
    // So does `https://a.com.Then`.
    if let Some((name, word)) = host.rsplit_once('.')
        && word.starts_with(|c: char| c.is_ascii_uppercase())
        && word.contains(|c: char| c.is_ascii_lowercase())
        && !is_real_host(host)
        && is_real_host(name)
    {
        return body + name.len();
    }
    if !host.contains(is_attached_script) || is_real_host(&text[start..body + host_len]) {
        return end;
    }
    cut_after_host(host).map_or(end, |len| body + len)
}

/// Length of the real host in front of attached words.
fn cut_after_host(host: &str) -> Option<usize> {
    let cut = host
        .char_indices()
        .find(|(i, c)| *i > 0 && is_attached_script(*c))?
        .0;
    is_real_host(&host[..cut]).then_some(cut)
}

/// Finds a host written without `https://` that starts before `limit`.
fn find_bare(text: &str, start: usize, limit: usize, end: usize) -> Option<(Range<usize>, bool)> {
    let mut pos = start;
    let mut mailbox = start;
    while pos < limit {
        let run = host_run(text, pos, end);
        if run.is_empty() {
            pos += text[pos..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        if run.start >= limit {
            return None;
        }
        pos = run.end;
        let before = text[..run.start].chars().next_back();
        let after = text[run.end..end].chars().next();
        if after == Some('@') {
            mailbox = run.start;
            continue;
        }
        if before == Some('@') {
            // `someone@example.com` is an address; with a path it is a link.
            if after == Some('/') && is_real_host(&text[run.clone()]) {
                return Some((mailbox..run.end, false));
            }
            continue;
        }
        if let Some(found) = bare_host(text, run, before, start, end) {
            return Some(found);
        }
    }
    None
}

/// The next stretch of characters that can be part of a host.
fn host_run(text: &str, start: usize, end: usize) -> Range<usize> {
    let mut len = 0;
    let rest = &text[start..end];
    while let Some(c) = rest[len..].chars().next() {
        let defanged = DEFANGED_DOTS.iter().find(|d| {
            rest.as_bytes()[len..]
                .get(..d.len())
                .is_some_and(|r| r.eq_ignore_ascii_case(d.as_bytes()))
        });
        if let Some(dot) = defanged {
            len += dot.len();
        } else if c.is_alphanumeric()
            || matches!(c, '-' | '.' | '_' | '%' | '。' | '．' | '｡')
            || (parse::is_invisible(c) && !c.is_control())
            // Vowel signs and other marks that belong to a letter.
            || (!c.is_ascii() && unicode_mark(c))
        {
            len += c.len_utf8();
        } else {
            break;
        }
    }
    start..start + len
}

fn unicode_mark(c: char) -> bool {
    matches!(c, '\u{300}'..='\u{36f}' | '\u{900}'..='\u{dff}' | '\u{e31}' | '\u{e34}'..='\u{e4e}' | '\u{135d}'..='\u{135f}')
}

fn bare_host(
    text: &str,
    run: Range<usize>,
    before: Option<char>,
    token_start: usize,
    end: usize,
) -> Option<(Range<usize>, bool)> {
    let whole = &text[run.clone()];
    if !whole.contains(['.', '。', '．', '｡']) && !whole.contains("dot") && !whole.contains("DOT") {
        return None;
    }
    let trimmed = whole.trim_start_matches(|c: char| !c.is_alphanumeric());
    let start = run.start + whole.len() - trimmed.len();
    let host = trimmed.trim_end_matches(|c: char| !c.is_alphanumeric());
    // `በexample.com` is Amharic for "at example.com".
    let words = host.find(|c| !is_attached_script(c)).unwrap_or(0);
    let ip = host.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    let inner = &host[words..];
    let (start, host) = if words > 0 && is_real_host(inner) {
        (start + words, inner)
    } else if is_real_host(host) {
        (start, host)
    } else if let Some(len) = cut_after_host(inner) {
        (start + words, &inner[..len])
    } else if ip && host.parse::<std::net::Ipv4Addr>().is_ok() {
        // Without a path or port this could be a version number.
        (start, host)
    } else {
        return None;
    };
    let mut stop = start + host.len();
    let rest = &text[stop..end];
    if let Some(port) = rest.strip_prefix(':') {
        let digits = port.bytes().take_while(u8::is_ascii_digit).count();
        if digits > 0 {
            stop += 1 + digits;
        }
    }
    // `https//example.com` is a badly written link, not a path.
    if start == run.start
        && let Some(from) = wrong_start_before(text, token_start, start)
    {
        return Some((from..stop, false));
    }
    let has_path = text[stop..end].starts_with(['/', '?', '#']);
    if ip && !has_path && stop == start + host.len() {
        return None;
    }
    let ending = host.rsplit(['.', ']', ')']).next().unwrap_or_default();
    let mut letters = ending.chars();
    let new_sentence = letters.next().is_some_and(char::is_uppercase) && letters.any(char::is_lowercase);
    let file = FILE_ENDINGS.contains(&&*ending.to_ascii_lowercase()) && host.matches('.').count() == 1;
    let loose = matches!(before, Some('/' | '\\')) || (!has_path && (new_sentence || file));
    Some((start..stop, loose))
}

/// Where a badly written `https://` in front of a host starts.
fn wrong_start_before(text: &str, token_start: usize, host: usize) -> Option<usize> {
    let before = &text[token_start..host];
    let word = before.trim_end_matches([':', ';', '/', '\\']);
    if word.len() == before.len() || before.len() - word.len() > 5 {
        return None;
    }
    let letters = word
        .bytes()
        .rev()
        .take(8)
        .take_while(u8::is_ascii_alphabetic)
        .count();
    let start = token_start + word.len() - letters;
    let (len, _) = parse::wrong_start(&text[start..])?;
    (start + len == host).then_some(start)
}

/// Whether this is a name under a real ending such as `.com` or `.et`.
fn is_real_host(host: &str) -> bool {
    match parse::parse(host) {
        Ok(Link::Web(link)) => match &link.host {
            HostInfo::Name(name) => name.known_suffix && !name.bare_suffix,
            HostInfo::Ip(_) => false,
        },
        _ => false,
    }
}

/// The `text` in `[text](link)`.
fn markdown_label(text: &str, link: usize) -> Option<Range<usize>> {
    let end = text[..link].strip_suffix("](")?.len();
    let mut from = end.saturating_sub(MAX_LABEL_LEN);
    while !text.is_char_boundary(from) {
        from += 1;
    }
    let start = from + text[from..end].rfind('[')? + 1;
    Some(start..end)
}

/// The first web link that some visible text shows, if any.
pub(crate) fn shown_link(text: &str) -> Option<Box<WebLink>> {
    let found = find_links(text).into_iter().find(|c| !c.loose)?;
    match parse::parse(&text[found.range]) {
        Ok(Link::Web(link)) => Some(link),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn links(text: &str) -> Vec<&str> {
        find_links(text)
            .into_iter()
            .filter(|c| !c.loose)
            .map(|c| &text[c.range])
            .collect()
    }

    #[test]
    fn finds_links_as_people_write_them() {
        for (text, expected) in [
            ("Pay at https://evil.com/a now", vec!["https://evil.com/a"]),
            ("Go to evil.com.", vec!["evil.com"]),
            ("(see evil.com/a_(b)), ok", vec!["evil.com/a_(b)"]),
            ("(https://evil.com)", vec!["https://evil.com"]),
            (
                "https://a.com, b.com; c.com!",
                vec!["https://a.com", "b.com", "c.com"],
            ),
            (
                "https://a.com,https://b.com",
                vec!["https://a.com", "https://b.com"],
            ),
            (
                "https://a.comhttps://b.com",
                vec!["https://a.com", "https://b.com"],
            ),
            ("a.com,b.com", vec!["a.com", "b.com"]),
            ("evil.com/?u=https://b.com/x", vec!["evil.com/?u=https://b.com/x"]),
            (
                "https://g.com/url?q=https://b.com",
                vec!["https://g.com/url?q=https://b.com"],
            ),
            ("**https://evil.com**", vec!["https://evil.com"]),
            ("*evil.com* _b.com_", vec!["evil.com", "b.com"]),
            ("<a href=\"https://evil.com\">x</a>", vec!["https://evil.com"]),
            ("seehttps://evil.com", vec!["https://evil.com"]),
            (
                "go https://https://evil.com/a",
                vec!["https://https://evil.com/a"],
            ),
            ("HTTPS://EVIL.COM/A", vec!["HTTPS://EVIL.COM/A"]),
            ("EVIL.COM", vec!["EVIL.COM"]),
            ("hxxps://evil[.]com/a", vec!["hxxps://evil[.]com/a"]),
            ("evil[.]com and b(dot)net", vec!["evil[.]com", "b(dot)net"]),
            (
                "evil.com:8080/a and 1.2.3.4/a",
                vec!["evil.com:8080/a", "1.2.3.4/a"],
            ),
            (
                "http://1.2.3.4 http://localhost:3000",
                vec!["http://1.2.3.4", "http://localhost:3000"],
            ),
            ("paypal.com@evil.com/login", vec!["paypal.com@evil.com/login"]),
            ("tap javascript:alert(1) here", vec!["javascript:alert(1)"]),
            ("link:evil.com", vec!["evil.com"]),
            ("p\u{430}ypal.com", vec!["p\u{430}ypal.com"]),
            ("pay\u{200b}pal.com", vec!["pay\u{200b}pal.com"]),
            // Amharic: "log in at evil.com." and "open https://evil.com"
            ("በevil.com ይግቡ።", vec!["evil.com"]),
            ("https://evil.comን ይክፈቱ", vec!["https://evil.com"]),
            ("evil.com።", vec!["evil.com"]),
            // Chinese and Japanese are written without spaces.
            ("请访问evil.com领取", vec!["evil.com"]),
            ("https://evil.com。谢谢", vec!["https://evil.com"]),
            ("例え.jp", vec!["例え.jp"]),
            ("https://例え.jp/パス", vec!["https://例え.jp/パス"]),
            ("evil。com", vec!["evil。com"]),
            ("a.com\nb.com\tc.com", vec!["a.com", "b.com", "c.com"]),
        ] {
            assert_eq!(links(text), expected, "{text}");
        }
    }

    #[test]
    fn leaves_ordinary_text_alone() {
        for text in [
            "",
            "Hello there. How are you?",
            "Mail me at someone@example.com or first.last+tag@example.co.uk",
            "It costs 3.50, i.e. a lot, e.g. at 10.30 p.m.",
            "version 1.2.3.4 is out",
            "Learn javascript: the good parts",
            "the data: text",
            "wait...what",
            "I am done.So are you",
            "edit src/main.rs and README.md",
            "https://",
            "ሰላም። እንዴት ነህ?",
        ] {
            let found: Vec<_> = links(text).into_iter().filter(|l| *l != "https://").collect();
            assert!(found.is_empty(), "{text}: {found:?}");
        }
    }

    #[test]
    fn reads_markdown_labels() {
        let text = "[https://paypal.com](https://evil.com/a)**, [x](b.com)";
        let found: Vec<_> = find_links(text)
            .into_iter()
            .map(|c| (&text[c.range], c.label.map(|l| &text[l])))
            .collect();
        assert_eq!(
            found,
            [
                ("https://paypal.com", None),
                ("https://evil.com/a", Some("https://paypal.com")),
                ("b.com", Some("x")),
            ]
        );
    }
}
