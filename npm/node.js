import { initSync, analyze as analyzeNow } from "./wasm/phishlint.js";
import bytes from "./wasm/bytes.js";

let ready = false;

export async function analyze(link) {
  if (!ready) {
    initSync({ module: Buffer.from(bytes, "base64") });
    ready = true;
  }
  return analyzeNow(link);
}
