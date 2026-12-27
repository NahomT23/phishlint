# phishlint

Fast, offline phishing link analysis. Give it a link and get back a risk score,
a verdict and the reasons in plain language.

```sh
npm install phishlint
```

```js
import { analyze } from "phishlint";

const report = await analyze("https://paypal.com.secure-login.xyz/verify");

report.verdict; // "high_risk"
report.score; // 80
report.domain; // "secure-login.xyz"
for (const reason of report.reasons) console.log(reason.message);
```

It never opens the link or contacts the site. In a browser the only download is
its own WebAssembly file, about 480 KB with gzip, on the first call.

## Verdicts

| Verdict | Score | Meaning |
|---|---|---|
| `no_signals` | 0–29 | Nothing notable found. **Not** a promise that the link is safe |
| `suspicious` | 30–59 | Treat with care |
| `high_risk` | 60–100 | Strong signs of phishing |

The score comes from rules. It is not a probability.

## Text that is not a link

`analyze` rejects with an `Error` when the text is empty, too long, not a valid
link, or not a link to a web page, such as `mailto:`. That does not mean the text
is harmless.

```js
try {
  await analyze("not a link");
} catch (error) {
  error.message; // "this is not a valid link"
}
```

## Where it works

- Node 20 or newer, as an ES module.
- Next.js, in server and client components, with no extra settings. The Edge
  runtime is not supported.
- Browsers, through a bundler or directly with `<script type="module">`. If your
  site sets a Content Security Policy, allow `'wasm-unsafe-eval'`.

TypeScript types are included. Accuracy figures, the list of checks and the Rust
version are in the [main repository](https://github.com/NahomT23/phishlint).

Licensed under MIT or Apache-2.0, at your choice.
