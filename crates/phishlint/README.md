# phishlint

Fast, offline phishing detection. Give it a link or a whole message and get back
a risk score, a verdict and the reasons in plain language.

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

## Messages

`analyze_text` finds every link in a message and gives the score of the riskiest
one. It handles links without `https://`, next to punctuation, in Markdown, and in
text without spaces. The words around the links are not judged.

```rust
let report = phishlint::analyze_text("Your parcel is waiting: usps.com-track.top/pay");

assert_eq!(report.links[0].text, "usps.com-track.top/pay");
assert_eq!(report.verdict, phishlint::Verdict::HighRisk);
```

## Your own brands, trusted sites and blocklist

```rust
use phishlint::Analyzer;

let analyzer = Analyzer::new()
    .brand("Acme Bank", ["acmebank.example"])? // flags acmebank-login.com
    .trust("partner.example")?
    .block("sites.google.com/view/bad-page")?;

// The text people see can differ from the link it opens.
let report = analyzer.analyze_with_text("https://evil.example", "www.paypal.com")?;
# assert!(report.has(phishlint::Check::MisleadingText));
# Ok::<(), Box<dyn std::error::Error>>(())
```

## What it checks

| Check | Example |
|---|---|
| Brand on a domain it does not own | `paypal.com.secure-login.xyz`, `usps.com-track.top` |
| Brand on a country ending, as a note that never changes the verdict | `paypal.io` |
| Brand and lure word on hosting open to anyone | `sites.google.com/view/paypal-login` |
| Lookalike spelling | `paypa1.com`, `rnicrosoft.com` |
| Text that shows another address | `paypal.com` that opens `evil.example` |
| Letters from other alphabets | Cyrillic `а` in `pаypal.com` |
| Decoy text before an `@` | `paypal.com@evil.example` |
| IP addresses, including disguised ones | `http://3405803785/` |
| Badly written links, whatever the name | `https//example.com`, `example.c0m`, `example .com`, `example.com\@other.net` |
| Another website's name in front | `example.com.other.net` |
| Encoded website names | `ex%61mple.com` |
| Links that run code | `javascript:`, `data:` |
| Links that open an app | `ms-word:`, `search-ms:` |
| Programs to download, and programs named like documents | `update.apk`, `invoice.pdf.exe` |
| Risky endings, shorteners, shared hosting | `.top`, `bit.ly`, `pages.dev` |
| Random names on shared hosting, lure words, many subdomains or hyphens | `4wpv-l5h-93tr.pages.dev` |
| Unusual ports and second addresses | `?next=https://other.example` |
| Where known redirect links lead | `google.com/url?q=https://paypa1.com` |

It knows about 250 brand names from around the world. Links are read the way a
browser reads them. A missing `https://` is fine. "Defanged" links such as
`hxxp://example[.]com` are understood, but count as badly written.

## Verdicts

| Verdict | Score | Meaning |
|---|---|---|
| `NoSignals` | 0–29 | Nothing notable found. **Not** a promise that the link is safe |
| `Suspicious` | 30–59 | Treat with care |
| `HighRisk` | 60–100 | Strong signs of phishing |

The score comes from rules. It is not a probability.

## Accuracy

Version 0.2.0, measured on 27 December 2026, on links held back while the rules were tuned.
"Flagged" means `Suspicious` or `HighRisk`. Checks added after that date did not lower
these figures.

| List | Links | Flagged | `HighRisk` |
|---|---|---|---|
| phishunt.io (phishing) | 387 | 86.8% | 28.4% |
| OpenPhish (phishing) | 150 | 44.7% | 1.3% |
| Tranco popular sites | 15,034 | 1.3% | 0.1% |

The gap between the phishing lists is real. This package only sees the link, so
it cannot detect a hacked website or a throwaway name that imitates nobody. Use
it as a fast first check, not the only one. The popular sites are home pages
only, so false alarms on full links and on shared hosting may differ.

Repeat it with your own list, one link per line:

```sh
cargo run --release --example evaluate -- links.txt
```

## Speed

Every check runs on every link. Typical times on one core of an Apple silicon Mac:

| Link | Time |
|---|---|
| Real brand site | 1.2 µs |
| Lookalike domain | 7.1 µs |
| Ordinary link | 11 µs |
| Fake brand subdomain | 13 µs |
| Short message with two links | 25 µs |

Run `cargo bench` to measure it on your machine.

## Features

- `serde`: adds `Serialize` to the result types.

Needs Rust 1.88 or newer. Contains no unsafe code.

Domain endings come from the [Public Suffix List](https://publicsuffix.org), which
is available under the [Mozilla Public License 2.0](https://mozilla.org/MPL/2.0/).
