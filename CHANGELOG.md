# Changelog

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
