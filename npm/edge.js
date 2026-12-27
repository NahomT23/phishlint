// The Edge runtime of Next.js only runs WebAssembly that was imported this way.
import module from "./wasm/phishlint_bg.wasm?module";
import { createApi } from "./api.js";
import { initSync } from "./wasm/phishlint.js";

let ready = false;

function load() {
  if (!ready) {
    initSync({ module });
    ready = true;
  }
}

export const { analyze, analyzeText, createAnalyzer } = createApi(load);
