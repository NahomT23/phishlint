// Opens a page in real browsers. The page imports the package, runs the checks
// and posts the result back. Set BROWSERS="name=/path/to/browser,..." to choose.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { extname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const known = [
  ["chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"],
  ["chrome", "/usr/bin/google-chrome"],
  ["firefox", "/Applications/Firefox.app/Contents/MacOS/firefox"],
  ["firefox", "/usr/bin/firefox"],
];
const browsers = process.env.BROWSERS
  ? process.env.BROWSERS.split(",").map((b) => b.split("="))
  : known.filter(([, path]) => existsSync(path));

const page = `<!doctype html><script type="module">
  const send = (body) => fetch("/result", { method: "POST", body: JSON.stringify(body) });
  try {
    const phishlint = await import("/browser.js");
    const { check } = await import("/test/cases.js");
    await send(await check(phishlint));
  } catch (error) {
    await send([String(error?.stack ?? error)]);
  }
</script>`;
const types = { ".js": "text/javascript", ".wasm": "application/wasm" };

test("finds a browser to test", () => assert.ok(browsers.length > 0));

for (const [name, path] of browsers) {
  test(`works in ${name}`, { timeout: 60_000 }, async () => {
    const profile = mkdtempSync(join(tmpdir(), "phishlint-"));
    let browser;
    const server = createServer();
    try {
      const problems = await new Promise((resolve, reject) => {
        server.on("request", (request, response) => {
          if (request.url === "/result") {
            let body = "";
            request.on("data", (part) => (body += part));
            request.on("end", () => {
              response.end();
              resolve(JSON.parse(body));
            });
          } else if (request.url === "/") {
            response.setHeader("content-type", "text/html").end(page);
          } else {
            try {
              const file = readFileSync(join(root, new URL(request.url, "http://localhost").pathname));
              response.setHeader("content-type", types[extname(request.url)] ?? "text/plain").end(file);
            } catch {
              response.writeHead(404).end();
            }
          }
        });
        server.listen(0, "127.0.0.1", () => {
          const url = `http://127.0.0.1:${server.address().port}/`;
          const args = name === "firefox"
            ? ["--headless", "--no-remote", "--profile", profile, url]
            : ["--headless=new", `--user-data-dir=${profile}`, "--no-first-run", "--disable-gpu", url];
          browser = spawn(path, args, { stdio: "ignore" });
          browser.on("error", reject);
        });
      });
      assert.deepEqual(problems, []);
    } finally {
      const closed = browser && browser.exitCode === null && new Promise((done) => browser.once("exit", done));
      browser?.kill();
      await closed;
      server.closeAllConnections();
      server.close();
      rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
    }
  });
}
