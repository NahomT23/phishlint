//! WebAssembly bindings for [`phishlint`], published to npm from the `npm`
//! folder, which also holds the TypeScript types.

use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

/// The settings that `createAnalyzer` accepts. `npm/api.js` refuses unknown names.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Settings {
    brands: Vec<Brand>,
    trusted: Vec<String>,
    blocked: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Brand {
    name: String,
    domains: Vec<String>,
    #[serde(default)]
    common_word: bool,
}

/// A [`phishlint::Analyzer`] for JavaScript.
#[wasm_bindgen]
pub struct Analyzer(phishlint::Analyzer);

#[wasm_bindgen]
impl Analyzer {
    /// Creates an analyzer, with the built-in checks only if there are no settings.
    ///
    /// # Errors
    ///
    /// Returns a JavaScript `Error` if a setting is not valid.
    #[wasm_bindgen(constructor)]
    pub fn new(settings: JsValue) -> Result<Analyzer, JsError> {
        let settings: Settings = if settings.is_undefined() {
            Settings::default()
        } else {
            serde_wasm_bindgen::from_value(settings)?
        };
        let mut analyzer = phishlint::Analyzer::new();
        for Brand {
            name,
            domains,
            common_word,
        } in settings.brands
        {
            analyzer = if common_word {
                analyzer.common_word_brand(&name, domains)?
            } else {
                analyzer.brand(&name, domains)?
            };
        }
        for site in settings.trusted {
            analyzer = analyzer.trust(&site)?;
        }
        for site in settings.blocked {
            analyzer = analyzer.block(&site)?;
        }
        Ok(Self(analyzer))
    }

    /// Analyzes one link, and the text people see for it if there is any.
    ///
    /// # Errors
    ///
    /// Returns a JavaScript `Error` if the text is not a web link.
    #[allow(clippy::needless_pass_by_value)] // wasm-bindgen needs an owned value.
    pub fn analyze(&self, link: &str, visible_text: Option<String>) -> Result<JsValue, JsError> {
        let report = match visible_text {
            Some(text) => self.0.analyze_with_text(link, &text)?,
            None => self.0.analyze(link)?,
        };
        Ok(serde_wasm_bindgen::to_value(&report)?)
    }

    /// Finds and analyzes every link in a message.
    ///
    /// # Errors
    ///
    /// Returns a JavaScript `Error` if the result cannot be converted, which should
    /// not happen.
    #[wasm_bindgen(js_name = analyzeText)]
    pub fn analyze_text(&self, text: &str) -> Result<JsValue, JsError> {
        let mut report = self.0.analyze_text(text);
        // JavaScript counts in UTF-16 units, Rust in bytes. Links are in order, so
        // one pass over the text is enough.
        let (mut byte, mut unit) = (0, 0);
        let mut convert = |to: usize| {
            unit += text[byte..to].encode_utf16().count();
            byte = to;
            unit
        };
        for link in &mut report.links {
            link.start = convert(link.start);
            link.end = convert(link.end);
        }
        Ok(report.serialize(&serde_wasm_bindgen::Serializer::new())?)
    }
}
