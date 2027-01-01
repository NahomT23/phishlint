# Changelog

## 0.2.0 (2026-12-31)

New:

- Messages: `analyze_text` (`analyzeText` on npm) finds and scores every link in a
  message.
- `Analyzer` (`createAnalyzer` on npm) takes your own brands, trusted sites and
  blocklist.
- Visible text: a link that shows one website and opens another is flagged.
- Badly written links are suspicious whatever name is in them: `https//example.com`,
  `example..com`, endings that do not exist, "defanged" links and, in messages,
  links split up as `example .com` or `example dot com`.
- Another website's name in front of the real one, as in `example.com.other.net`, is
  suspicious.
- Backslashes after the website name, as in `https://example.com\@other.net`, and a
  repeated `https://https://` count as badly written.
- Links that open an app, such as `ms-word:` and `search-ms:`, are checked instead of
  refused.
- Downloads of programs are noted, and `invoice.pdf.exe` is suspicious.
- Reports include the full `url`, the final `destination` of known redirects and the
  imitated `brand`, for link cards.
- npm: a `phishlint` command, and support for the Edge runtime of Next.js.

Better:

- More phishing found on links held back from tuning: 81.4% to 86.8% on phishunt.io
  and 37.3% to 44.7% on OpenPhish. False alarms on popular sites stayed at 1.3%.
- New brands, including AT&T Mail, WeTransfer, CBE Birr, Awash Bank, Dashen Bank and
  Bank of Abyssinia.
- Misspellings of Telegram, WordPress, Sparkasse and Raiffeisen, lookalike letters in
  everyday names such as Outlook, and names like `apple-account-check.com`.
- Misspelled brands with repeated letters, or on free hosting, as in
  `ledzer-live.square.site`.
- `t.co`, `lnkd.in` and five more shorteners, and where Bing, Google Ads and Google
  Translate links lead.
- The browser download is about 337 KB instead of 480 KB.

Changed:

- Scores of some links are different, because of the new checks.
- An ordinary link takes about 11 µs instead of 6 µs, because of the new checks.

## 0.1.0 (2026-12-27)

First version.

- `analyze`: a score, a verdict and plain-language reasons from 19 checks and
  about 240 brand names.
- Known redirect links, such as `google.com/url?q=...`, are scored by where they
  lead, up to three redirects deep.
- Brand names next to words like "login" are spotted on hosting where anyone can
  publish, such as Google Sites.
- Brand names on country endings, such as `paypal.io`, get a small note that
  never changes the verdict.
- `phishlint` on npm, for Node, Next.js and browsers, with TypeScript types.
