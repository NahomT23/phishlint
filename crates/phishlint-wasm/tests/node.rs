//! Runs in Node through `wasm-pack test --node`.
#![cfg(target_arch = "wasm32")]

use wasm_bindgen_test::wasm_bindgen_test;

#[wasm_bindgen_test]
fn returns_a_report() {
    assert!(phishlint_wasm::analyze("https://paypal.com.secure-login.xyz").is_ok());
}

#[wasm_bindgen_test]
fn throws_on_text_that_is_not_a_link() {
    assert!(phishlint_wasm::analyze("not a link").is_err());
}
