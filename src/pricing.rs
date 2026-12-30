use std::collections::HashMap;
use std::fs;
use std::path::Path;

use serde::Deserialize;

use crate::usage::TokenUsage;

/// What Anthropic charges on top of a model's normal prices. The factors are the same for
/// all of its models: https://platform.claude.com/docs/en/about-claude/pricing
const CACHE_WRITE_5M_FACTOR: f64 = 1.25;
const CACHE_WRITE_1H_FACTOR: f64 = 2.0;
const FAST_MODE_FACTOR: f64 = 2.0;
const US_ONLY_FACTOR: f64 = 1.1;
const USD_PER_WEB_SEARCH: f64 = 0.01;

/// Per-model token pricing in USD per 1,000,000 tokens.
#[derive(Debug, Clone, Copy, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ModelPrice {
    #[serde(default)]
    pub input_per_million: f64,
    #[serde(default)]
    pub output_per_million: f64,
    /// Discounted rate for prompt tokens the provider served from its own cache.
    /// When omitted, cached tokens are charged at the full input rate.
    #[serde(default)]
    pub cached_input_per_million: Option<f64>,
    /// Some models cost more per token once the prompt is longer than this.
    #[serde(default)]
    pub long_prompt_above_tokens: Option<u64>,
    /// How many times more: applies to all prices of such a request.
    #[serde(default)]
    pub long_prompt_factor: Option<f64>,
}

impl ModelPrice {
    /// `cached_tokens` and the cache writes are parts of `usage.prompt_tokens`.
    pub fn cost(&self, usage: &TokenUsage) -> Option<f64> {
        let cached = usage.cached_tokens.min(usage.prompt_tokens);
        let rest = usage.prompt_tokens - cached;
        let written_5m = usage.cache_write_5m_tokens.min(rest);
        let written_1h = usage.cache_write_1h_tokens.min(rest - written_5m);
        let plain = rest - written_5m - written_1h;

        let input_rate = self.input_per_million;
        let cached_rate = self.cached_input_per_million.unwrap_or(input_rate);
        let mut total = (plain as f64 / 1_000_000.0) * input_rate
            + (cached as f64 / 1_000_000.0) * cached_rate
            + (written_5m as f64 / 1_000_000.0) * input_rate * CACHE_WRITE_5M_FACTOR
            + (written_1h as f64 / 1_000_000.0) * input_rate * CACHE_WRITE_1H_FACTOR
            + (usage.completion_tokens as f64 / 1_000_000.0) * self.output_per_million;
        if usage.fast_mode {
            total *= FAST_MODE_FACTOR;
        }
        if usage.us_only {
            total *= US_ONLY_FACTOR;
        }
        if let (Some(limit), Some(factor)) =
            (self.long_prompt_above_tokens, self.long_prompt_factor)
        {
            if usage.prompt_tokens > limit {
                total *= factor;
            }
        }
        if !self.is_free() {
            total += usage.web_searches as f64 * USD_PER_WEB_SEARCH;
        }
        total.is_finite().then_some(total)
    }

    /// Local models are listed with zero prices and never count against a budget.
    pub fn is_free(&self) -> bool {
        self.input_per_million == 0.0 && self.output_per_million == 0.0
    }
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
            let rates = [
                price.input_per_million,
                price.output_per_million,
                price.cached_input_per_million.unwrap_or(0.0),
                price.long_prompt_factor.unwrap_or(0.0),
            ];
            if rates.iter().any(|rate| !rate.is_finite() || *rate < 0.0) {
                return Err(format!(
                    "Invalid pricing for model '{model}': prices must be finite non-negative numbers"
                ));
            }
            if price.long_prompt_above_tokens.is_some() != price.long_prompt_factor.is_some() {
                return Err(format!(
                    "Invalid pricing for model '{model}': long_prompt_above_tokens and long_prompt_factor belong together"
                ));
            }
        }

        Ok(table)
    }

    /// Find a model's price by exact name, or without a trailing snapshot date.
    /// Returns `None` for unlisted models so callers can tell "unknown" from "$0.00".
    pub fn find(&self, model: &str) -> Option<&ModelPrice> {
        self.models
            .get(model)
            .or_else(|| self.models.get(strip_snapshot_date(model)?))
    }

    /// Estimate the USD cost for a request, or `None` if the model has no price.
    pub fn estimate_cost(
        &self,
        model: &str,
        prompt_tokens: u64,
        completion_tokens: u64,
    ) -> Option<f64> {
        self.find(model)?.cost(&TokenUsage {
            prompt_tokens,
            completion_tokens,
            ..TokenUsage::default()
        })
    }
}

/// `gpt-4o-mini-2024-07-18` -> `gpt-4o-mini`, `claude-haiku-4-5-20251001` -> `claude-haiku-4-5`.
fn strip_snapshot_date(model: &str) -> Option<&str> {
    for (length, separators) in [(11, &[0, 5, 8][..]), (9, &[0][..])] {
        let Some(split) = model.len().checked_sub(length) else {
            continue;
        };
        let (Some(name), Some(date)) = (model.get(..split), model.get(split..)) else {
            continue;
        };
        let is_date = date.bytes().enumerate().all(|(i, b)| {
            if separators.contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_digit()
            }
        });
        if is_date {
            return Some(name);
        }
    }
    None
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

    #[test]
    fn applies_cached_rate_and_matches_dated_snapshots() {
        let table = PricingTable::from_toml_str(
            r#"
[models."m"]
input_per_million = 2.0
cached_input_per_million = 0.5
output_per_million = 10.0
"#,
        )
        .expect("valid TOML should parse");
        let price = table
            .find("m-2024-07-18")
            .expect("snapshot uses base price");
        let cost = price.cost(&TokenUsage {
            prompt_tokens: 1_000_000,
            completion_tokens: 0,
            total_tokens: 1_000_000,
            cached_tokens: 400_000,
            ..TokenUsage::default()
        });
        assert!((cost.expect("finite") - 1.4).abs() < 1e-9);
        assert!(table.find("m-pro").is_none());
        assert!(table.find("m-2024-07-1x").is_none());
    }

    #[test]
    fn bundled_pricing_file_is_valid() {
        let table = PricingTable::from_toml_str(include_str!("../pricing.toml"))
            .expect("pricing.toml parses");
        assert!(table.find("gpt-4o").is_some());
        assert!(table.find("claude-haiku-4-5-20251001").is_some());
    }

    #[test]
    fn charges_anthropic_extras() {
        let table = PricingTable::from_toml_str(include_str!("../pricing.toml")).expect("pricing");
        let cost = |model: &str, usage: TokenUsage| {
            let price = table.find(model).expect("priced");
            price.cost(&usage).expect("finite")
        };
        let million = 1_000_000;
        let cached = TokenUsage {
            prompt_tokens: 4 * million,
            cached_tokens: million,
            cache_write_5m_tokens: million,
            cache_write_1h_tokens: million,
            completion_tokens: million,
            ..TokenUsage::default()
        };
        // Opus 5.6: 4 plain + 0.20 read + 5 + 8 written + 20 output.
        assert!((cost("claude-opus-5-6", cached) - 37.2).abs() < 1e-9);
        let fast_us = TokenUsage {
            fast_mode: true,
            us_only: true,
            web_searches: 100,
            ..cached
        };
        assert!((cost("claude-opus-5-6", fast_us) - (37.2 * 2.2 + 1.0)).abs() < 1e-9);
        // Haiku 5.5 costs five times as much per token above 100,000 prompt tokens.
        let prompt = |prompt_tokens| TokenUsage {
            prompt_tokens,
            ..TokenUsage::default()
        };
        assert!((cost("claude-haiku-5-5", prompt(100_000)) - 0.01).abs() < 1e-9);
        assert!((cost("claude-haiku-5-5", prompt(200_000)) - 0.1).abs() < 1e-9);
    }
}
