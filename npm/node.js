import { createApi } from "./api.js";
import bytes from "./wasm/bytes.js";
import { initSync } from "./wasm/phishlint.js";

let ready = false;

function load() {
  if (!ready) {
    initSync({ module: Buffer.from(bytes, "base64") });
    ready = true;
  }
}

export const { analyze, analyzeText, createAnalyzer } = createApi(load);
