# phishlint

Fast, offline phishing link analysis. Give it a link and get back a risk score,
a verdict and the reasons in plain language.

```rust
let report = phishlint::analyze("https://paypal.com.secure-login.xyz/verify")?;

println!("{} ({}/100)", report.verdict, report.score);
for reason in &report.reasons {
    println!("- {}", reason.message);
}
# Ok::<(), phishlint::AnalyzeError>(())
```

It never opens the link or contacts any server, so nothing leaves the device.

## Install

```sh
cargo add phishlint
```

For JavaScript and TypeScript, in Node, Next.js or a browser, see the
[npm package](https://github.com/NahomT23/phishlint/tree/main/npm):

```sh
npm install phishlint
```

## What it checks

| Check | Example |
|---|---|
| Brand on a domain it does not own | `paypal.com.secure-login.xyz`, `usps.com-track.top` |
| Brand on a country ending, as a note that never changes the verdict | `paypal.io` |
| Brand and lure word on hosting open to anyone | `sites.google.com/view/paypal-login` |
| Lookalike spelling | `paypa1.com`, `rnicrosoft.com` |
| Letters from other alphabets | Cyrillic `а` in `pаypal.com` |
| Decoy text before an `@` | `paypal.com@evil.example` |
| IP addresses, including disguised ones | `http://3405803785/` |
| Encoded website names | `ex%61mple.com` |
| Links that run code | `javascript:`, `data:` |
| Risky endings, shorteners, shared hosting | `.top`, `bit.ly`, `pages.dev` |
| Random names, lure words, many subdomains or hyphens | `4wpv-l5h-93tr.pages.dev` |
| Unusual ports and second addresses | `?next=https://other.example` |
| Where known redirect links lead | `google.com/url?q=https://paypa1.com` |

It knows about 240 brand names from around the world. Links are read the way a
browser reads them. A missing `https://` is fine, and so are "defanged" links
such as `hxxp://example[.]com`.

## Verdicts

| Verdict | Score | Meaning |
|---|---|---|
| `NoSignals` | 0–29 | Nothing notable found. **Not** a promise that the link is safe |
| `Suspicious` | 30–59 | Treat with care |
| `HighRisk` | 60–100 | Strong signs of phishing |

The score comes from rules. It is not a probability.

## Accuracy

Measured on 26 December 2026, on links held back while the rules were tuned.
"Flagged" means `Suspicious` or `HighRisk`.

| List | Links | Flagged | `HighRisk` |
|---|---|---|---|
| phishunt.io (phishing) | 387 | 81.4% | 26.6% |
| OpenPhish (phishing) | 150 | 37.3% | 1.3% |
| Tranco popular sites | 15,034 | 1.3% | 0.1% |

The gap between the phishing lists is real. This package only sees the link, so
it cannot detect a hacked website or a throwaway name that imitates nobody. Use
it as a fast first check, not the only one. The popular sites are home pages
only, so false alarms on full links may differ.

Repeat it with your own list, one link per line:

```sh
cargo run --release --example evaluate -- links.txt
```

## Speed

Every check runs on every link. Typical times on one core of an Apple silicon Mac:

| Link | Time |
|---|---|
| Real brand site | 1.0 µs |
| Lookalike domain | 4.3 µs |
| Ordinary link | 5.9 µs |
| Fake brand subdomain | 10.2 µs |

Run `cargo bench` to measure it on your machine.

## Features

- `serde`: adds `Serialize` to the result types.

Needs Rust 1.88 or newer. Contains no unsafe code.
