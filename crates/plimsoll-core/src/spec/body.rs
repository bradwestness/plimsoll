//! Function-body (`Case`, `Scenario`, `Fuzz`, `Simulate`, contracts, and GFM tables) parsing.

use std::collections::{BTreeMap, BTreeSet};

use crate::runner::literals::expr_mentions_ident;
use crate::spec::core03_syntax::{
    parse_sequence_participants, parse_simulate_let, validate_case_binding_key,
    validate_scenario_then_clause,
};
use crate::spec::model::{
    SpecCase, SpecContract, SpecContractKind, SpecExampleTable, SpecFunction, SpecScenario,
    SpecScenarioStep, SpecSequence, SpecSimulateItem, SpecStateMachine,
};
use crate::spec::syntax::{
    is_table_separator, parse_fuzz_heading, parse_simulate_heading, split_table_row,
    unwrap_backticks,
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
    /// Label for an active `#### Sequence` subsection.
    pub sub_seq_label: String,
    /// Optional seed for an active `#### Sequence` subsection.
    pub sub_seq_seed: Option<u64>,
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
        self.sub_seq_label.clear();
        self.sub_seq_seed = None;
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
                fenced_bindings: BTreeSet::new(),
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
        } else if heading == "Sequence" || heading.starts_with("Sequence:") {
            self.cur_sub = "sequence".to_string();
            self.sub_seq_label = heading
                .split_once(':')
                .map(|(_, r)| r.trim().to_string())
                .unwrap_or_default();
            self.sub_seq_seed = None;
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
                if let Some(binding) = stripped.strip_prefix("- ") {
                    let Some((raw_k, raw_v)) = binding.split_once(':') else {
                        return Some("expected a named Case binding followed by ':'".to_string());
                    };
                    let key = unwrap_backticks(raw_k)
                        .unwrap_or_else(|| raw_k.trim())
                        .to_string();
                    if let Some(case) = func.cases.last() {
                        if case.bindings.contains_key(&key) {
                            return Some(format!("duplicate Case binding '{key}'"));
                        }
                        if let Err(err) = validate_case_binding_key(func, &case.bindings, &key) {
                            return Some(err);
                        }
                    }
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
                            "'- Fault' directive is not supported by verifiedmark-rust/0.4"
                                .to_string(),
                        );
                    }
                    for (prefix, kind) in
                        [("Given ", "given"), ("When ", "when"), ("Then ", "then")]
                    {
                        if let Some(rest) = body.strip_prefix(prefix) {
                            let expr = unwrap_backticks(rest).unwrap_or_else(|| rest.trim());
                            if kind == "then"
                                && let Some(err) = validate_scenario_then_clause(expr)
                            {
                                return Some(err);
                            }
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
            "sequence" => {
                if let Some(rest) = stripped.strip_prefix("- Seed:")
                    && let Ok(seed) = rest.trim().parse::<u64>()
                {
                    self.sub_seq_seed = Some(seed);
                }
                None
            }
            "simulate" => Self::parse_simulate_line(func, stripped, line_no),
            _ if stripped.starts_with('|') => self.parse_table_line(func, stripped),
            _ if stripped.starts_with("- ") => {
                match parse_contract_bullet(stripped[2..].trim(), line_no) {
                    Ok(Some(contract)) => func.contracts.push(contract),
                    Ok(None) => {}
                    Err(msg) => return Some(msg),
                }
                None
            }
            _ => None,
        }
    }

    fn parse_simulate_line(
        func: &mut SpecFunction,
        stripped: &str,
        line_no: usize,
    ) -> Option<String> {
        let body = stripped.strip_prefix("- ").map(str::trim)?;
        let sim = func.simulate.last_mut()?;
        if let Some(rest) = body.strip_prefix("Given ") {
            if !sim.properties.is_empty() || !sim.bindings.is_empty() {
                return Some(
                    "Simulate '- Given' directives must appear before bindings and property bullets"
                        .to_string(),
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
                "'- Fault' directive is not supported by verifiedmark-rust/0.4".to_string(),
            );
        }
        let Some(prop) = unwrap_backticks(body) else {
            return Some("Simulate property bullet must be backtick-delimited".to_string());
        };
        match parse_simulate_let(prop, line_no) {
            Ok(Some(binding)) => {
                if sim.bindings.iter().any(|b| b.name == binding.name) {
                    return Some(format!(
                        "duplicate Simulate 'let' binding '{}'",
                        binding.name
                    ));
                }
                sim.bindings.push(binding.clone());
                sim.items.push(SpecSimulateItem::Binding(binding));
            }
            Ok(None) => {
                sim.properties.push(prop.to_string());
                sim.items.push(SpecSimulateItem::Property(prop.to_string()));
            }
            Err(msg) => return Some(msg),
        }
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

    /// Result of closing a fenced code block inside a specification.
    pub fn close_fence(
        &mut self,
        section: &str,
        info: &str,
        content: &str,
        last_fn: Option<&mut SpecFunction>,
        seq_label: &str,
        seq_seed: Option<u64>,
    ) -> FenceOutcome {
        let lang = info
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if self.cur_sub == "case"
            && let Some(key) = self.pending_case_key.take()
            && let Some(case) = last_fn.and_then(|f| f.cases.last_mut())
        {
            case.fenced_bindings.insert(key.clone());
            case.bindings.insert(key, content.to_string());
            return FenceOutcome::None;
        }
        if lang != "mermaid" {
            return FenceOutcome::None;
        }
        if self.cur_sub == "fsm" || section == "state machine" {
            let target = if self.cur_sub == "fsm" {
                None
            } else {
                self.fsm_meta.get("verify").cloned()
            };
            let sm = SpecStateMachine {
                mermaid: content.to_string(),
                target_method: target,
                terminal_check: self.fsm_meta.get("terminal_check").cloned(),
                accepted_variant: self.fsm_meta.get("accepted").cloned(),
                rejected_variant: self.fsm_meta.get("rejected").cloned(),
            };
            let bind_fn = self.cur_sub == "fsm";
            self.fsm_meta.clear();
            if bind_fn {
                self.cur_sub.clear();
            }
            FenceOutcome::StateMachine(sm, bind_fn)
        } else if self.cur_sub == "sequence" {
            let label = std::mem::take(&mut self.sub_seq_label);
            let seed = self.sub_seq_seed.take();
            self.cur_sub.clear();
            let (participants, errs) = parse_sequence_participants(content);
            FenceOutcome::Sequence(
                SpecSequence {
                    label,
                    mermaid: content.to_string(),
                    seed,
                    participants,
                },
                errs,
            )
        } else if section == "sequence" || section.starts_with("sequence:") {
            let (participants, errs) = parse_sequence_participants(content);
            FenceOutcome::Sequence(
                SpecSequence {
                    label: seq_label.to_string(),
                    mermaid: content.to_string(),
                    seed: seq_seed,
                    participants,
                },
                errs,
            )
        } else if section == "topology" {
            FenceOutcome::Topology(content.to_string())
        } else {
            FenceOutcome::None
        }
    }

    /// Validates that every `#### Fuzz` and `#### Simulate` block across `functions` has at least one property.
    pub fn validate_functions(functions: &[SpecFunction]) -> Vec<(&'static str, usize, String)> {
        let mut errs = Vec::new();
        for f in functions {
            for fz in &f.fuzz {
                if fz.properties.is_empty() {
                    errs.push((
                        "Fuzz block must contain at least one property bullet",
                        f.line,
                        f.name.clone(),
                    ));
                }
            }
            for sim in &f.simulate {
                if sim.properties.is_empty() {
                    errs.push((
                        "Simulate block must contain at least one property bullet",
                        f.line,
                        f.name.clone(),
                    ));
                }
            }
        }
        errs
    }
}

/// Outcome returned when a fenced code block finishes inside [`BodyState::close_fence`].
pub enum FenceOutcome {
    /// Block was consumed in place (e.g. `#### Case`) or ignored.
    None,
    /// Parsed a Mermaid `stateDiagram-v2` (bool = bind to enclosing function).
    StateMachine(SpecStateMachine, bool),
    /// Parsed a Mermaid `sequenceDiagram` along with any participant parse errors.
    Sequence(SpecSequence, Vec<String>),
    /// Parsed a Mermaid `## Topology` flowchart.
    Topology(String),
}

/// Parses a BDD contract bullet (`Given`, `Returns`, `When ..., returns ...`) or skips `- Param`.
pub fn parse_contract_bullet(body: &str, line: usize) -> Result<Option<SpecContract>, String> {
    if body == "Param" || body.starts_with("Param ") {
        return Ok(None);
    }
    if let Some(rest) = body.strip_prefix("Given ") {
        let expr = unwrap_backticks(rest)
            .ok_or_else(|| format!("malformed '- Given' bullet: '- {body}'"))?;
        if expr_mentions_ident(expr, "result") {
            return Err("reserved identifier 'result' is out of scope in '- Given'".to_string());
        }
        return Ok(Some(SpecContract {
            kind: SpecContractKind::Given,
            condition: None,
            expression: expr.to_string(),
            line,
        }));
    }
    if let Some(rest) = body.strip_prefix("Returns ") {
        let expr = unwrap_backticks(rest)
            .ok_or_else(|| format!("malformed '- Returns' bullet: '- {body}'"))?;
        return Ok(Some(SpecContract {
            kind: SpecContractKind::Returns,
            condition: None,
            expression: expr.to_string(),
            line,
        }));
    }
    if body == "Then" || body.starts_with("Then ") {
        return Err(
            "'- Then' contract shorthand was removed in VerifiedMark v0.2; use '- Returns'"
                .to_string(),
        );
    }
    if let Some(rest) = body.strip_prefix("When ") {
        let after_tick = rest
            .trim_start()
            .strip_prefix('`')
            .ok_or_else(|| format!("malformed '- When' bullet (expected backticks): '- {body}'"))?;
        let end_cond = after_tick
            .find('`')
            .ok_or_else(|| format!("unterminated condition backtick in '- {body}'"))?;
        let cond = &after_tick[..end_cond];
        let tail = after_tick[end_cond + 1..].trim();
        let after_comma = tail.strip_prefix(',').map(str::trim).ok_or_else(|| {
            format!("malformed '- When' bullet (expected ', returns `...`'): '- {body}'")
        })?;
        if after_comma.starts_with("then ") {
            return Err(
                "', then' alias on '- When' was removed in VerifiedMark v0.2; use ', returns'"
                    .to_string(),
            );
        }
        let post_raw = after_comma.strip_prefix("returns ").ok_or_else(|| {
            format!("malformed '- When' bullet (expected ', returns `...`'): '- {body}'")
        })?;
        let post = unwrap_backticks(post_raw).ok_or_else(|| {
            format!("malformed '- When' postcondition (expected backticks): '- {body}'")
        })?;
        if expr_mentions_ident(cond, "result") {
            return Err(
                "reserved identifier 'result' is out of scope in '- When' condition".to_string(),
            );
        }
        return Ok(Some(SpecContract {
            kind: SpecContractKind::WhenReturns,
            condition: Some(cond.to_string()),
            expression: post.to_string(),
            line,
        }));
    }
    Err(format!(
        "unrecognized contract bullet '- {body}'; expected '- Given', '- When', '- Returns', or '- Param'"
    ))
}
