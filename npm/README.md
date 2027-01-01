# phishlint

Fast, offline phishing detection. Give it a link or a whole message and get back
a risk score, a verdict and the reasons in plain language.

Try it: `npx phishlint "Your parcel is waiting: usps.com-track.top/pay"`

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
its own WebAssembly file, about 337 KB with gzip, on the first call.

## Messages

`analyzeText` finds every link in a message and gives the score of the riskiest
one. The words around the links are not judged. Badly written and split links, such
as `https//example.com` and `example .com`, are found too and count as suspicious.

```js
import { analyzeText } from "phishlint";

const { verdict, links } = await analyzeText("Pay at usps.com-track.top/pay today");

verdict; // "high_risk"
links[0].text; // "usps.com-track.top/pay"
links[0].start; // 7, the position in the message
```

There is no length limit, so limit untrusted text yourself.

## Your own brands, trusted sites and blocklist

Create an analyzer once and reuse it. Its methods return at once, without `await`.

```js
import { createAnalyzer } from "phishlint";

const analyzer = await createAnalyzer({
  brands: [{ name: "Acme Bank", domains: ["acmebank.example"] }],
  trusted: ["partner.example"],
  blocked: ["bad.example", "https://sites.google.com/view/bad-page"],
});

analyzer.analyze("https://acmebank-login.com").verdict; // "high_risk"
analyzer.analyzeText("Log in at https://bad.example").verdict; // "high_risk"
```

List every domain a brand uses. If its name is also an everyday word, such as
"Signal", add `commonWord: true` to avoid false alarms.

## Link cards and buttons

A report also has what you need to show a link safely:

- `url`: the full address a browser would open. It is missing for links such as
  `javascript:` and `ms-word:`, which you should not make clickable.
- `domain`: the part of the address to show in bold.
- `destination`: where a known redirect link, such as `google.com/url?q=...`, leads, or
  the address that a link such as `ms-word:` gives to an app.
- `reasons[0].brand`: the brand being imitated.

If people see other text than the link, as with HTML links and Telegram text links,
pass it along. Text that shows one website but opens another is flagged.

```js
await analyze("https://evil.example", { text: "www.paypal.com" }); // "misleading_text"
```

## Command line

```sh
npx phishlint https://paypa1.com
npx phishlint --json "a message with links"
some-command | npx phishlint
```

The exit code is 0 for no warning signs, 1 for something suspicious and 2 if there
was nothing to check.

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
- Next.js, in server components, client components and the Edge runtime, with no
  extra settings.
- Browsers, through a bundler or directly with `<script type="module">`. If your
  site sets a Content Security Policy, allow `'wasm-unsafe-eval'`.

TypeScript types are included. Accuracy figures, the list of checks and the Rust
version are in the [main repository](https://github.com/NahomT23/phishlint).

Licensed under MIT or Apache-2.0, at your choice. Domain endings come from the
[Public Suffix List](https://publicsuffix.org), under the
[Mozilla Public License 2.0](https://mozilla.org/MPL/2.0/).
