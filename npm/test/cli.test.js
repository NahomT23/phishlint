import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const cli = fileURLToPath(new URL("../cli.js", import.meta.url));
const run = (args, input = "") => {
  const { status, stdout, stderr } = spawnSync(process.execPath, [cli, ...args], { input, encoding: "utf8" });
  return { status, stdout, stderr };
};

test("checks links and messages", () => {
  const bad = run(["https://paypa1.com"]);
  assert.equal(bad.status, 1);
  assert.match(bad.stdout, /High risk \(\d+\/100\)\n {2}- .*PayPal/);
  assert.equal(run(["https://example.com"]).status, 0);
  assert.equal(run(["pay at paypa1.com now"]).status, 1);
  assert.equal(run([], "piped text with paypa1.com").status, 1);
  assert.equal(run(["nothing here"]).status, 2);
  assert.match(run(["--help"]).stdout, /Usage/);
});

test("prints JSON", () => {
  const [report] = JSON.parse(run(["--json", "paypa1.com"]).stdout);
  assert.deepEqual([report.link, report.verdict], ["paypa1.com", "high_risk"]);
});

test("a link cannot control the terminal", () => {
  const { stdout } = run(["https://paypa1.com/\u001b[2J\u202e"]);
  assert.match(stdout, /High risk/);
  assert.doesNotMatch(stdout, /[\u001b\u202e]/);
});
