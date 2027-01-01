// The Edge runtime of Next.js only runs WebAssembly that was imported this way.
import module from "./wasm/phishlint_bg.wasm?module";
import { createApi } from "./api.js";
import init from "./wasm/phishlint.js";

let ready;

export const { analyze, analyzeText, createAnalyzer } = createApi(
  () => (ready ??= init({ module_or_path: module })),
);
