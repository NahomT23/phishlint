#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { analyze, analyzeText } from "./node.js";

const HELP = `Usage: phishlint [--json] <link or message>...
       some-command | phishlint

Checks links for signs of phishing. Nothing is opened or sent anywhere.

Exit codes: 0 no warning signs, 1 something suspicious, 2 nothing to check`;

const args = process.argv.slice(2);
const json = args.includes("--json");
const inputs = args.filter((arg) => arg !== "--json");
if (inputs.some((arg) => arg === "--help" || arg === "-h")) {
  console.log(HELP);
  process.exit(0);
}
if (inputs.length === 0 && !process.stdin.isTTY) inputs.push(readFileSync(0, "utf8"));

const found = [];
for (const input of inputs) {
  try {
    found.push({ link: input.trim(), ...(await analyze(input)) });
  } catch {
    // Not a single link, so look for links inside the text.
    const { links } = await analyzeText(input);
    found.push(...links.map(({ text, report }) => ({ link: text, ...report })));
  }
}

if (json) {
  console.log(JSON.stringify(found, null, 2));
} else if (found.length === 0) {
  console.error(inputs.length === 0 ? HELP : "No links found.");
} else {
  // A link from a stranger must not be able to control the terminal.
  const clean = (text) => text.replace(/[\p{Cc}\p{Cf}]/gu, "");
  const names = { no_signals: "No warning signs found", suspicious: "Suspicious", high_risk: "High risk" };
  for (const { link, verdict, score, reasons } of found) {
    console.log(`${clean(link)}\n  ${names[verdict]} (${score}/100)`);
    for (const { message } of reasons) console.log(`  - ${clean(message)}`);
  }
}
process.exitCode = found.length === 0 ? 2 : found.some((r) => r.verdict !== "no_signals") ? 1 : 0;
