//! Measures how a list of links is scored, one link per line:
//! `cargo run --release --example evaluate -- list.txt [every-nth offset]`
//!
//! Set `SHOW=high_risk` (or another verdict) to print those links.

// Rounding is fine for a printed summary.
#![allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]

use std::{collections::BTreeMap, error::Error, time::Instant};

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let path = args.first().ok_or("usage: evaluate <file> [every-nth offset]")?;
    let nth = args.get(1).map_or(Ok(1), |a| a.parse::<usize>())?.max(1);
    let offset = args.get(2).map_or(Ok(0), |a| a.parse())?;
    let show = std::env::var("SHOW").unwrap_or_default();
    let text = std::fs::read_to_string(path)?;
    let links: Vec<&str> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .skip(offset)
        .step_by(nth)
        .collect();

    let start = Instant::now();
    let reports: Vec<_> = links.iter().map(|l| phishlint::analyze(l)).collect();
    let time = start.elapsed();

    let mut verdicts = BTreeMap::<&str, usize>::new();
    let mut checks = BTreeMap::<&str, usize>::new();
    for (link, report) in links.iter().zip(&reports) {
        let verdict = report.as_ref().map_or("error", |r| r.verdict.as_str());
        *verdicts.entry(verdict).or_default() += 1;
        for reason in report.iter().flat_map(|r| &r.reasons) {
            *checks.entry(reason.check.as_str()).or_default() += 1;
        }
        if verdict == show {
            let why = report
                .as_ref()
                .ok()
                .and_then(|r| r.reasons.first())
                .map(|r| r.message.as_str());
            println!("{link}\t{}", why.unwrap_or_default());
        }
    }
    let percent = |n: usize| 100.0 * n as f64 / links.len().max(1) as f64;
    println!(
        "{} links, {:.2?} each on average",
        links.len(),
        time / links.len().max(1) as u32
    );
    for (name, n) in verdicts.iter().chain(&checks) {
        println!("  {name:<18}{n:>7}  {:.2}%", percent(*n));
    }
    Ok(())
}
