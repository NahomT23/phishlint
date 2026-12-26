//! WebAssembly bindings for [`phishlint`], published to npm from the `npm`
//! folder, which also holds the TypeScript types.

use wasm_bindgen::prelude::*;

/// Analyzes one link without opening it. Throws if the text is not a web link.
///
/// # Errors
///
/// Returns a JavaScript `Error` when `phishlint::analyze` returns an error.
#[wasm_bindgen]
pub fn analyze(link: &str) -> Result<JsValue, JsError> {
    let report = phishlint::analyze(link)?;
    Ok(serde_wasm_bindgen::to_value(&report)?)
}
