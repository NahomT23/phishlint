// The same links are checked in Node and in browsers.
export const cases = [
  ["https://paypal.com.secure-login.xyz/verify", "high_risk", "brand_misplaced", "secure-login.xyz"],
  ["https://p\u0430ypal.com", "high_risk", "homoglyph", "xn--pypal-4ve.com"],
  ["https://google.com/url?q=https://paypa1.com", "high_risk", "brand_lookalike", "google.com"],
  ["https://sites.google.com/view/paypal-login", "suspicious", "brand_misplaced", "google.com"],
  ["https://paypal.io", "no_signals", "unconfirmed_brand", "paypal.io"],
  ["https://www.paypal.com/signin", "no_signals", undefined, "paypal.com"],
  ["https://\u4f8b\u3048.jp", "no_signals", undefined, "xn--r8jz45g.jp"],
  ["https//example.com", "suspicious", "malformed", "example.com"],
  ["https://example.com\\@other.net", "suspicious", "malformed", "example.com"],
  ["https://smallshop.com/invoice.pdf.exe", "suspicious", "risky_download", "smallshop.com"],
  ["ms-word:ofe|u|https://other.net/a.docm", "suspicious", "app_link", undefined],
  ["http://192.168.1.1", "no_signals", "ip_host", undefined],
];

export async function check({ analyze, analyzeText, createAnalyzer }) {
  const problems = [];
  for (const [link, verdict, firstCheck, domain] of cases) {
    const report = await analyze(link);
    const got = [report.verdict, report.reasons[0]?.check, report.domain];
    if (JSON.stringify(got) !== JSON.stringify([verdict, firstCheck, domain])) {
      problems.push(`${link}: got ${JSON.stringify(report)}`);
    }
  }
  for (const text of ["", "not a link", "mailto:a@b.com", "a".repeat(9000)]) {
    const error = await analyze(text).then(() => undefined, (e) => e);
    if (!(error instanceof Error) || !error.message) problems.push(`"${text.slice(0, 20)}" did not throw an Error`);
  }
  const many = await Promise.all(Array.from({ length: 500 }, () => analyze("https://paypa1.com")));
  if (many.some((r) => r.verdict !== "high_risk")) problems.push("parallel calls disagree");

  const same = (name, got, wanted) => {
    if (JSON.stringify(got) !== JSON.stringify(wanted)) problems.push(`${name}: got ${JSON.stringify(got)}`);
  };
  const message = "\u{1f600} \u1230\u120b\u121d! See https://example.com, then \u1260paypa1.com/login\u1362";
  const report = await analyzeText(message);
  same("links", report.links.map((l) => l.text), ["https://example.com", "paypa1.com/login"]);
  same("positions", report.links.map((l) => message.slice(l.start, l.end)), report.links.map((l) => l.text));
  same("message verdict", report.verdict, "high_risk");
  const split = await analyzeText("go to smallshop .com now");
  same("split link", [split.verdict, split.links[0]?.text, split.links[0]?.report.url], ["suspicious", "smallshop .com", "https://smallshop.com/"]);
  same("no links", await analyzeText("hello"), { score: 0, verdict: "no_signals", links: [] });

  const misleading = await analyze("https://evil.example", { text: "www.paypal.com" });
  same("visible text", [misleading.reasons[0].check, misleading.reasons[0].brand], ["misleading_text", "PayPal"]);
  const redirect = await analyze("google.com/url?q=https://example.com/a");
  same("card", [redirect.url, redirect.destination], ["https://google.com/url?q=https://example.com/a", "https://example.com/a"]);

  const own = await createAnalyzer({
    brands: [{ name: "Acme Bank", domains: ["acmebank.example"] }, { name: "Signal", domains: ["signal.org"], commonWord: true }],
    trusted: ["partner.xyz"],
    blocked: ["bad.example", "https://sites.google.com/view/bad"],
  });
  const verdicts = ["acmebank-login.com", "acmebank.example", "signal.com", "partner.xyz", "a.bad.example", "sites.google.com/view/bad"];
  same("own settings", verdicts.map((l) => own.analyze(l).verdict), ["high_risk", "no_signals", "no_signals", "no_signals", "high_risk", "high_risk"]);
  same("own settings in text", own.analyzeText("see https://bad.example").verdict, "high_risk");
  same("empty settings", (await createAnalyzer()).analyze("paypa1.com").verdict, "high_risk");
  for (const settings of [{ trusted: ["com"] }, { brands: [{ name: "Acme", domains: [] }] }, { brand: [] }, { brands: [{ name: "Acme", domain: "a.com" }] }, { blocked: "x.com" }]) {
    const error = await createAnalyzer(settings).then(() => undefined, (e) => e);
    if (!(error instanceof Error) || !error.message) problems.push(`${JSON.stringify(settings)} was accepted`);
  }
  return problems;
}
