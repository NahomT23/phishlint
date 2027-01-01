//! Finds links that are split up to get past filters, as in `example .com` or
//! `example dot com`. People are asked to put these together themselves.

use std::ops::Range;

use super::{Candidate, is_attached_script, is_break, is_real_host, link_end};

/// Endings that make a split link clear without any other warning sign.
const CLEAR_ENDINGS: [&str; 4] = ["com", "org", "et", "xyz"];
/// Longer names cannot exist.
const MAX_NAME_LEN: usize = 253;
/// Words in front that mean the ending is being talked about: "the .com domain".
const TALK_BEFORE: &str = " a about all an and any as at buy by called during early every first for free from \
    get in is like my new not of on only or other our own post pre that the their these this to use using \
    with your ";
/// Words after it that mean the same.
const TALK_AFTER: &str = " address addresses boom bubble bust business companies company crash domain domains \
    ending endings era extension history millionaire name names or site sites startup ";

pub(super) fn find(text: &str) -> Vec<Candidate> {
    let words = words(text);
    let mut out: Vec<Candidate> = Vec::new();
    for i in 1..words.len() {
        if let Some(found) = split_link(text, &words, i)
            && out.last().is_none_or(|last| last.range.end <= found.range.start)
        {
            out.push(found);
        }
    }
    out
}

/// The words with their positions. An empty one marks a new line or a sentence
/// mark, which is not a gap inside a link.
fn words(text: &str) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut chars = text.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if is_break(c, chars.peek().map(|(_, c)| *c)) {
            if i > start {
                out.push(start..i);
            }
            if !matches!(c, ' ' | '\u{a0}') {
                out.push(i..i);
            }
            start = i + c.len_utf8();
        }
    }
    if start < text.len() {
        out.push(start..text.len());
    }
    out
}

/// A link whose dot is in word `i` and whose name is in the word before it.
fn split_link(text: &str, words: &[Range<usize>], i: usize) -> Option<Candidate> {
    let dot = &text[words[i].clone()];
    // Brackets around the dot only make sense for a link.
    let bracketed = ["[.]", "(.)", "[dot]", "(dot)"]
        .iter()
        .any(|d| dot.eq_ignore_ascii_case(d));
    let (last, ending) = if bracketed || dot == "." || dot.eq_ignore_ascii_case("dot") {
        (i + 1, words.get(i + 1)?.start)
    } else if dot.starts_with('.') {
        (i, words[i].start + 1)
    } else {
        return None;
    };
    let token_end = words[last].end;
    let (start, name) = name_before(text, &words[i - 1])?;

    let rest = &text[ending..token_end];
    let tld = &rest[..rest.bytes().take_while(u8::is_ascii_lowercase).count()];
    let after = &rest[tld.len()..];
    // `.com` is written in small letters; `.NET` is a product.
    if tld.len() < 2
        || after.starts_with(|c: char| c.is_alphanumeric() && !is_attached_script(c) || c == '-')
        || !is_real_host(&format!("{name}.{tld}"))
    {
        return None;
    }
    let path = after.len() > 1 && after.starts_with('/');
    let tld_end = ending + tld.len();
    let end = if path {
        link_end(text, ending, tld_end, token_end)
    } else {
        tld_end
    };

    let next = words.get(last + 1).map_or("", |w| &text[w.clone()]);
    let next = next.trim_matches(|c: char| !c.is_alphanumeric());
    let talk = contains_word(TALK_BEFORE, name)
        || (after.is_empty() && contains_word(TALK_AFTER, next))
        // `asp .net` is a product too.
        || (tld == "net" && !path);
    if talk && !bracketed {
        return None;
    }
    Some(Candidate {
        range: start..end,
        loose: !(bracketed || path || CLEAR_ENDINGS.contains(&tld)),
        label: None,
        joined: Some(format!(
            "{}.{}",
            &text[start..words[i - 1].end],
            &text[ending..end]
        )),
    })
}

/// The name at the end of a word, and where the link starts, which includes an
/// `https://` in front.
fn name_before<'a>(text: &'a str, word: &Range<usize>) -> Option<(usize, &'a str)> {
    let before = &text[word.clone()];
    let in_name = |c: char| (c.is_alphanumeric() && !is_attached_script(c)) || matches!(c, '-' | '.');
    let name = &before[before.trim_end_matches(in_name).len()..];
    if name.len() < 2 || name.len() > MAX_NAME_LEN || name.ends_with('.') || name.starts_with(['-', '.']) {
        return None;
    }
    let front = &before[..before.len() - name.len()];
    let scheme = front.strip_suffix("://").map_or(0, |front| {
        front
            .bytes()
            .rev()
            .take(5)
            .take_while(u8::is_ascii_alphabetic)
            .count()
            + 3
    });
    Some((word.end - name.len() - scheme, name))
}

fn contains_word(list: &str, word: &str) -> bool {
    !word.is_empty() && list.contains(&format!(" {} ", word.to_ascii_lowercase()))
}
