//! WebAssembly bindings for [`phishlint`].

use wasm_bindgen::prelude::*;

#[wasm_bindgen(typescript_custom_section)]
const TYPES: &str = r#"
export type Verdict = "no_signals" | "suspicious" | "high_risk";

export interface Reason {
  /** Stable name of the check, such as "brand_misplaced". */
  check: string;
  /** Points this added to the score. */
  weight: number;
  /** Plain-language explanation. */
  message: string;
}

export interface Report {
  /** Risk from 0 to 100. A rule-based score, not a probability. */
  score: number;
  verdict: Verdict;
  /** Warning signs, strongest first. */
  reasons: Reason[];
  /** The host a browser would really connect to. */
  host?: string;
  /** The part of the host somebody registered. */
  domain?: string;
}
"#;

/// Analyzes one link without opening it. Throws if the text is not a web link.
///
/// # Errors
///
/// Returns a JavaScript `Error` when `phishlint::analyze` returns an error.
#[wasm_bindgen(unchecked_return_type = "Report")]
pub fn analyze(link: &str) -> Result<JsValue, JsError> {
    let report = phishlint::analyze(link)?;
    Ok(serde_wasm_bindgen::to_value(&report)?)
}
