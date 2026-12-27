import init, { analyze as analyzeNow } from "./wasm/phishlint.js";

let ready;

export async function analyze(link) {
  // Load once. After a failed download, let the next call try again.
  ready ??= init().catch((error) => {
    ready = undefined;
    throw error;
  });
  await ready;
  return analyzeNow(link);
}
