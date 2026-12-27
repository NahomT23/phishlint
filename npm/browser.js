import { createApi } from "./api.js";
import init from "./wasm/phishlint.js";

let ready;

function load() {
  // Load once. After a failed download, let the next call try again.
  ready ??= init().catch((error) => {
    ready = undefined;
    throw error;
  });
  return ready;
}

export const { analyze, analyzeText, createAnalyzer } = createApi(load);
