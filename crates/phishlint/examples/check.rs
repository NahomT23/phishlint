//! Check links from the command line:
//! `cargo run --example check -- https://paypa1.com`

fn main() {
    for link in std::env::args().skip(1) {
        match phishlint::analyze(&link) {
            Ok(report) => {
                println!("{link}\n  {} ({}/100)", report.verdict, report.score);
                for reason in report.reasons {
                    println!("  +{:<3} {}", reason.weight, reason.message);
                }
            }
            Err(error) => println!("{link}\n  {error}"),
        }
    }
}
