use std::collections::HashMap;
use std::fs;
use std::path::Path;

use serde::Deserialize;

/// Per-model token pricing in USD per 1,000,000 tokens.
#[derive(Debug, Clone, Copy, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ModelPrice {
    #[serde(default)]
    pub input_per_million: f64,
    #[serde(default)]
    pub output_per_million: f64,
}

/// Model pricing table loaded from `pricing.toml`.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct PricingTable {
    #[serde(default)]
    pub models: HashMap<String, ModelPrice>,
}

impl PricingTable {
    /// Load and validate a TOML pricing table from disk.
    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|err| format!("Failed to read pricing file '{}': {err}", path.display()))?;
        Self::from_toml_str(&raw)
    }

    /// Parse and validate pricing TOML from a string (pure helper for unit tests).
    pub fn from_toml_str(raw: &str) -> Result<Self, String> {
        let table: Self =
            toml::from_str(raw).map_err(|err| format!("Invalid pricing TOML: {err}"))?;

        for (model, price) in &table.models {
            if !price.input_per_million.is_finite()
                || !price.output_per_million.is_finite()
                || price.input_per_million < 0.0
                || price.output_per_million < 0.0
            {
                return Err(format!(
                    "Invalid pricing for model '{model}': prices must be finite non-negative numbers"
                ));
            }
        }

        Ok(table)
    }

    /// Estimate the USD cost for a request, returning `None` if the model is not
    /// present in `pricing.toml` (so callers can distinguish "unknown" from "$0.00").
    pub fn estimate_cost(
        &self,
        model: &str,
        prompt_tokens: u64,
        completion_tokens: u64,
    ) -> Option<f64> {
        let price = self.models.get(model)?;
        let input_cost = (prompt_tokens as f64 / 1_000_000.0) * price.input_per_million;
        let output_cost = (completion_tokens as f64 / 1_000_000.0) * price.output_per_million;
        let total = input_cost + output_cost;
        total.is_finite().then_some(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pricing_toml_and_estimates_cost() {
        let toml_text = r#"
[models."gpt-4o-mini"]
input_per_million = 0.15
output_per_million = 0.60

[models."mock-model"]
input_per_million = 0.0
output_per_million = 0.0
"#;
        let table = PricingTable::from_toml_str(toml_text).expect("valid TOML should parse");

        // 1,000 prompt @ $0.15/M = $0.00015; 500 completion @ $0.60/M = $0.00030
        let cost = table
            .estimate_cost("gpt-4o-mini", 1_000, 500)
            .expect("known model should have a price");
        assert!((cost - 0.00045).abs() < 1e-12);

        assert_eq!(table.estimate_cost("mock-model", 100, 200), Some(0.0));
        assert_eq!(table.estimate_cost("unknown-model", 100, 200), None);
    }

    #[test]
    fn rejects_negative_or_non_finite_prices() {
        let neg = r#"
[models."bad"]
input_per_million = -1.0
output_per_million = 0.5
"#;
        assert!(PricingTable::from_toml_str(neg).is_err());

        let nan = r#"
[models."bad"]
input_per_million = nan
output_per_million = 0.5
"#;
        assert!(PricingTable::from_toml_str(nan).is_err());
    }

    #[test]
    fn rejects_unknown_keys_and_returns_none_on_cost_overflow() {
        let typo_field = r#"
[models."gpt-4o-mini"]
input_per_milion = 0.15
output_per_million = 0.60
"#;
        assert!(PricingTable::from_toml_str(typo_field).is_err());

        let typo_table = r#"
[model."gpt-4o-mini"]
input_per_million = 0.15
output_per_million = 0.60
"#;
        assert!(PricingTable::from_toml_str(typo_table).is_err());

        let huge = r#"
[models."huge"]
input_per_million = 1e308
output_per_million = 0.0
"#;
        let table = PricingTable::from_toml_str(huge).expect("finite price parses");
        assert_eq!(table.estimate_cost("huge", 10_000_000, 0), None);
    }
}
