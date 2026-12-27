//! Rebuilds `src/suffixes.txt` from the Public Suffix List in the `psl` crate:
//! `cargo run --example suffixes -- <psl crate folder>/data/rules.txt > suffixes.txt`
//! and then move the result to `src`. Update `psl` in `Cargo.toml` first.

use std::{error::Error, fs};

fn main() -> Result<(), Box<dyn Error>> {
    let path = std::env::args().nth(1).ok_or("usage: suffixes <rules.txt>")?;
    let mut rules = Vec::new();
    for rule in fs::read_to_string(path)?.lines().map(str::trim) {
        if rule.is_empty() {
            continue;
        }
        let name = rule.trim_start_matches(['!', '*', '.']);
        let example = if rule.starts_with('*') {
            format!("x.{name}")
        } else {
            name.to_owned()
        };
        let private = psl::suffix(example.as_bytes()).is_some_and(|s| s.typ() == Some(psl::Type::Private));
        let mark = &rule[..rule.len() - name.len()];
        let ascii = url::Host::parse(name)?.to_string();
        rules.push(format!("{mark}{ascii}{}", if private { "+" } else { "" }));
    }
    let key = |rule: &str| {
        rule.trim_end_matches('+')
            .rsplit('.')
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    rules.sort_by_cached_key(|r| key(r));
    rules.dedup();
    println!("{}", rules.join("\n"));
    Ok(())
}
