// The same links are checked in Node and in browsers.
export const cases = [
  ["https://paypal.com.secure-login.xyz/verify", "high_risk", "brand_misplaced", "secure-login.xyz"],
  ["https://p\u0430ypal.com", "high_risk", "homoglyph", "xn--pypal-4ve.com"],
  ["https://google.com/url?q=https://paypa1.com", "high_risk", "brand_lookalike", "google.com"],
  ["https://sites.google.com/view/paypal-login", "suspicious", "brand_misplaced", "google.com"],
  ["https://paypal.io", "no_signals", "unconfirmed_brand", "paypal.io"],
  ["https://www.paypal.com/signin", "no_signals", undefined, "paypal.com"],
  ["https://\u4f8b\u3048.jp", "no_signals", undefined, "xn--r8jz45g.jp"],
  ["http://192.168.1.1", "no_signals", "ip_host", undefined],
];

export async function check(analyze) {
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
  return problems;
}
