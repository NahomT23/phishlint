//! Runs in Node through `wasm-pack test --node`.
#![cfg(target_arch = "wasm32")]

use phishlint_wasm::Analyzer;
use wasm_bindgen::JsValue;
use wasm_bindgen_test::wasm_bindgen_test;

fn analyzer() -> Analyzer {
    Analyzer::new(JsValue::UNDEFINED).unwrap_or_else(|_| panic!("the default settings are valid"))
}

#[wasm_bindgen_test]
fn returns_a_report() {
    assert!(
        analyzer()
            .analyze("https://paypal.com.secure-login.xyz", None)
            .is_ok()
    );
    assert!(analyzer().analyze_text("see paypa1.com").is_ok());
}

#[wasm_bindgen_test]
fn throws_on_text_that_is_not_a_link() {
    assert!(analyzer().analyze("not a link", None).is_err());
    assert!(Analyzer::new(JsValue::from_str("x")).is_err());
}
