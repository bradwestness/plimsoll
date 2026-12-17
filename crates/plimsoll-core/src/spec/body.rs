//! Function-body (`Case`, `Scenario`, `Fuzz`, `Simulate`, contracts, and GFM tables) parsing.

use std::collections::BTreeMap;

use crate::spec::model::{
    SpecCase, SpecExampleTable, SpecFunction, SpecScenario, SpecScenarioStep,
};
use crate::spec::syntax::{
    is_table_separator, parse_contract_bullet, parse_fuzz_heading, parse_simulate_heading,
    split_table_row, unwrap_backticks,
};

/// Mutable parser state while inside an H3 function signature block.
#[derive(Debug, Default)]
pub struct BodyState {
    /// Active H4 subsection (`""`, `"fsm"`, `"case"`, `"scenario"`, `"fuzz"`, `"simulate"`).
    pub cur_sub: String,
    /// Pending multi-line fenced case binding key.
    pub pending_case_key: Option<String>,
    /// Collected FSM metadata directives (`verify`, `terminal_check`, `accepted`, `rejected`).
    pub fsm_meta: BTreeMap<String, String>,
    /// Whether we are inside an inline GFM example table.
    pub in_table: bool,
    /// Whether the next table line must be the separator row (`| --- |`).
    pub expecting_table_sep: bool,
}

impl BodyState {
    /// Resets subsection state when entering a new heading.
    pub fn reset(&mut self) {
        self.cur_sub.clear();
        self.pending_case_key = None;
        self.fsm_meta.clear();
        self.in_table = false;
        self.expecting_table_sep = false;
    }

    /// Enters an `####` subsection beneath `func`, returning an optional parse error.
    pub fn enter_h4(&mut self, func: &mut SpecFunction, heading: &str) -> Option<String> {
        self.reset();
        if heading == "State Machine" {
            self.cur_sub = "fsm".to_string();
        } else if let Some(label) = heading.strip_prefix("Case:") {
            self.cur_sub = "case".to_string();
            func.cases.push(SpecCase {
                label: label.trim().to_string(),
                bindings: BTreeMap::new(),
            });
        } else if let Some(label) = heading.strip_prefix("Scenario:") {
            self.cur_sub = "scenario".to_string();
            func.scenarios.push(SpecScenario {
                label: label.trim().to_string(),
                steps: Vec::new(),
            });
        } else if heading == "Fuzz" || heading.starts_with("Fuzz ") || heading.starts_with("Fuzz(")
        {
            self.cur_sub = "fuzz".to_string();
            match parse_fuzz_heading(heading) {
                Ok(fuzz) => func.fuzz.push(fuzz),
                Err(msg) => return Some(msg),
            }
        } else if heading == "Simulate"
            || heading.starts_with("Simulate ")
            || heading.starts_with("Simulate(")
        {
            self.cur_sub = "simulate".to_string();
            match parse_simulate_heading(heading) {
                Ok(sim) => func.simulate.push(sim),
                Err(msg) => return Some(msg),
            }
        }
        None
    }

    /// Parses an FSM directive bullet (`- Verify:`, `- Terminal check:`, `- Accepted:`, `- Rejected:`).
    pub fn parse_fsm_directive(&mut self, stripped: &str) {
        let Some((key, val)) = stripped.strip_prefix("- ").and_then(|s| s.split_once(':')) else {
            return;
        };
        let clean = unwrap_backticks(val)
            .unwrap_or_else(|| val.trim())
            .to_string();
        let norm = match key.trim().to_ascii_lowercase().as_str() {
            "verify" => "verify",
            "terminal check" => "terminal_check",
            "accepted" => "accepted",
            "rejected" => "rejected",
            _ => return,
        };
        self.fsm_meta.insert(norm.to_string(), clean);
    }

    /// Parses a single non-empty line inside a function body, returning an optional parse error message.
    pub fn parse_function_body_line(
        &mut self,
        func: &mut SpecFunction,
        stripped: &str,
        line_no: usize,
    ) -> Option<String> {
        match self.cur_sub.as_str() {
            "fsm" => {
                self.parse_fsm_directive(stripped);
                None
            }
            "case" => {
                if let Some((raw_k, raw_v)) =
                    stripped.strip_prefix("- ").and_then(|s| s.split_once(':'))
                {
                    let key = unwrap_backticks(raw_k)
                        .unwrap_or_else(|| raw_k.trim())
                        .to_string();
                    let val = raw_v.trim();
                    if val.is_empty() {
                        self.pending_case_key = Some(key);
                    } else if let Some(case) = func.cases.last_mut() {
                        case.bindings
                            .insert(key, unwrap_backticks(val).unwrap_or(val).to_string());
                        self.pending_case_key = None;
                    }
                }
                None
            }
            "scenario" => {
                if let Some(body) = stripped.strip_prefix("- ").map(str::trim) {
                    if body.starts_with("Fault ") {
                        return Some(
                            "'- Fault' directive is not supported by verifiedmark-rust/0.1"
                                .to_string(),
                        );
                    }
                    for (prefix, kind) in
                        [("Given ", "given"), ("When ", "when"), ("Then ", "then")]
                    {
                        if let Some(rest) = body.strip_prefix(prefix) {
                            let expr = unwrap_backticks(rest).unwrap_or_else(|| rest.trim());
                            if let Some(sc) = func.scenarios.last_mut() {
                                sc.steps.push(SpecScenarioStep {
                                    kind: kind.to_string(),
                                    expression: expr.to_string(),
                                });
                            }
                            return None;
                        }
                    }
                    return Some(format!(
                        "unsupported Scenario bullet '- {body}'; expected '- Given', '- When', or '- Then'"
                    ));
                }
                None
            }
            "fuzz" => {
                if let Some(prop) = stripped.strip_prefix("- ").and_then(unwrap_backticks)
                    && let Some(fuzz) = func.fuzz.last_mut()
                {
                    fuzz.properties.push(prop.to_string());
                }
                None
            }
            "simulate" => Self::parse_simulate_line(func, stripped),
            _ if stripped.starts_with('|') => self.parse_table_line(func, stripped),
            _ if stripped.starts_with("- ") => {
                if let Some(contract) = parse_contract_bullet(stripped[2..].trim(), line_no) {
                    func.contracts.push(contract);
                }
                None
            }
            _ => None,
        }
    }

    fn parse_simulate_line(func: &mut SpecFunction, stripped: &str) -> Option<String> {
        let body = stripped.strip_prefix("- ").map(str::trim)?;
        let sim = func.simulate.last_mut()?;
        if let Some(rest) = body.strip_prefix("Given ") {
            if !sim.properties.is_empty() {
                return Some(
                    "Simulate '- Given' directives must appear before property bullets".to_string(),
                );
            }
            let Some(expr) = unwrap_backticks(rest) else {
                return Some("Simulate '- Given' directive must be backtick-delimited".to_string());
            };
            let trimmed = expr.trim();
            if trimmed
                .strip_prefix("seed")
                .is_some_and(|after| after.trim_start().starts_with('='))
            {
                return Some(
                    "Simulate '- Given' must not declare 'seed = ...'; seed range is controlled by the Simulate header"
                        .to_string(),
                );
            }
            sim.given.push(expr.to_string());
            return None;
        }
        if body.starts_with("Fault ") {
            return Some(
                "'- Fault' directive is not supported by verifiedmark-rust/0.1".to_string(),
            );
        }
        let Some(prop) = unwrap_backticks(body) else {
            return Some("Simulate property bullet must be backtick-delimited".to_string());
        };
        sim.properties.push(prop.to_string());
        None
    }

    fn parse_table_line(&mut self, func: &mut SpecFunction, stripped: &str) -> Option<String> {
        if !self.in_table {
            let headers = split_table_row(stripped);
            func.examples = Some(SpecExampleTable {
                headers,
                rows: Vec::new(),
            });
            self.in_table = true;
            self.expecting_table_sep = true;
            return None;
        }
        if self.expecting_table_sep {
            self.expecting_table_sep = false;
            if !is_table_separator(stripped) {
                return Some("expected Markdown table separator row".to_string());
            }
            return None;
        }
        let cells = split_table_row(stripped);
        let expected_cols = func.examples.as_ref().map_or(0, |t| t.headers.len());
        if cells.len() != expected_cols {
            return Some(format!(
                "example table row has {} cell(s), expected {expected_cols}",
                cells.len()
            ));
        }
        if let Some(table) = func.examples.as_mut() {
            table.rows.push(cells);
        }
        None
    }
}
