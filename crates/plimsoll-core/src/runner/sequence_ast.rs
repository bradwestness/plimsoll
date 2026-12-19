//! Mermaid `sequenceDiagram` parser, participant binder, and validator (`SPEC.md` §9.2).

use std::collections::{BTreeMap, BTreeSet};

use crate::analyzer::ParsedModule;
use crate::runner::literals::parse_exact_bytes_literal;
use crate::runner::scenario_ast::{HostInjection, WhenStep};
use crate::runner::scenario_call::parse_when;
use crate::runner::sequence_bind::{extract_receiver_aliases, resolve_provider_by_target};
use crate::runner::sequence_qualify::{parse_return_expect, qualify_call_args};
use crate::spec::SpecSequence;

/// A candidate Rust module provider that a `sequenceDiagram` participant can bind to.
#[derive(Debug, Clone)]
pub struct SequenceModuleProvider {
    /// Rust crate/extern alias (`"plimsoll_target"` or `"plimsoll_seq_dep_<n>"`).
    pub crate_alias: String,
    /// Display name for diagnostics.
    pub display_name: String,
    /// Exact normalized module paths / spec names / import aliases matching this provider.
    pub exact_keys: BTreeSet<String>,
    /// Normalized filename stems matching this provider when unambiguous.
    pub stem_keys: BTreeSet<String>,
    /// Parsed Rust module metadata (functions, enums, structs).
    pub module: ParsedModule,
    /// Local host traits discovered in this provider.
    pub host_traits: BTreeSet<String>,
}

/// Expected return assertion from `B-->>A: <expected>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SequenceReturnExpect {
    /// Wildcard `_` or `any` (call must complete without panicking).
    Any,
    /// Exact typed value equality.
    Exact {
        /// Emitted Rust expected expression.
        expected_rust: String,
        /// Whether callee returns `&[u8]` / `Vec<u8>`.
        is_bytes_return: bool,
    },
}

/// One validated interaction step inside a `sequenceDiagram`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SequenceStep {
    /// `Caller->>Callee: fn(args...)`
    Call {
        /// Unique 1-based call ID within the sequence.
        call_id: usize,
        /// Caller participant ID.
        caller: String,
        /// Callee participant ID.
        callee_participant: String,
        /// Rust crate alias (`plimsoll_target` or `plimsoll_seq_dep_<n>`).
        crate_alias: String,
        /// Exported Rust function name.
        fn_name: String,
        /// Host parameter injection mode.
        inject_host: HostInjection,
        /// Emitted Rust argument expressions.
        args: Vec<String>,
        /// Compact return type string.
        return_type: String,
    },
    /// `Callee-->>Caller: <expected | _ | any>`
    ReturnCheck {
        /// Matching call ID popped from the active call stack.
        call_id: usize,
        /// Expected return assertion.
        expect: SequenceReturnExpect,
    },
    /// `Note ...: stdout "..."`
    StdoutNote {
        /// Exact expected UTF-8/byte stdout from the preceding call.
        expected: Vec<u8>,
    },
}

/// Complete validated Mermaid `sequenceDiagram` ready for harness codegen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSequence {
    /// Sequence label (from `## Sequence: <label>` or `sequence#<n>`).
    pub label: String,
    /// Deterministic seed from `- Seed: <N>`.
    pub seed: Option<u64>,
    /// Ordered call, return-check, and stdout-note steps.
    pub steps: Vec<SequenceStep>,
}

/// Parses and validates a `SpecSequence` against `providers` (local module + imported modules).
pub fn parse_sequence(
    seq: &SpecSequence,
    seq_idx: usize,
    providers: &[SequenceModuleProvider],
) -> Result<ParsedSequence, String> {
    let label = if seq.label.trim().is_empty() {
        format!("sequence#{}", seq_idx + 1)
    } else {
        seq.label.trim().to_string()
    };
    let receiver_count = extract_receiver_aliases(&seq.mermaid).len();
    let mut state = SeqParseState::new(label, providers, receiver_count);
    for (idx, raw) in seq.mermaid.lines().enumerate() {
        state.process_line(raw.trim(), idx + 1)?;
    }
    state.finish(seq.seed)
}

struct SeqParseState<'a> {
    label: String,
    providers: &'a [SequenceModuleProvider],
    receiver_count: usize,
    saw_header: bool,
    participants: BTreeMap<String, Option<String>>,
    bindings: BTreeMap<String, usize>,
    steps: Vec<SequenceStep>,
    pending_calls: Vec<(String, String, usize, String, usize)>,
    next_call_id: usize,
    has_any_call: bool,
}

impl<'a> SeqParseState<'a> {
    fn new(label: String, providers: &'a [SequenceModuleProvider], receiver_count: usize) -> Self {
        Self {
            label,
            providers,
            receiver_count,
            saw_header: false,
            participants: BTreeMap::new(),
            bindings: BTreeMap::new(),
            steps: Vec::new(),
            pending_calls: Vec::new(),
            next_call_id: 0,
            has_any_call: false,
        }
    }

    fn process_line(&mut self, line: &str, line_no: usize) -> Result<(), String> {
        if line.is_empty() || line.starts_with("%%") {
            return Ok(());
        }
        if !self.saw_header {
            if !line.eq_ignore_ascii_case("sequenceDiagram") {
                return Err(format!(
                    "Sequence '{}' line {line_no}: expected 'sequenceDiagram', got '{line}'",
                    self.label
                ));
            }
            self.saw_header = true;
            return Ok(());
        }
        if let Some(rest) = strip_participant_decl(line) {
            return self.handle_participant(rest, line_no);
        }
        if line.starts_with("Note ") || line.starts_with("note ") {
            return self.handle_note(line, line_no);
        }
        if let Some((lhs, rhs)) = line.split_once("-->>") {
            return self.handle_return(lhs, rhs, line_no);
        }
        if let Some((lhs, rhs)) = line.split_once("->>") {
            return self.handle_call(lhs, rhs, line_no);
        }
        Err(format!(
            "Sequence '{}' line {line_no}: unsupported sequenceDiagram statement '{line}'",
            self.label
        ))
    }

    fn handle_participant(&mut self, rest: &str, line_no: usize) -> Result<(), String> {
        let (id, alias) = parse_participant_decl(rest)
            .map_err(|e| format!("Sequence '{}' line {line_no}: {e}", self.label))?;
        if self.participants.insert(id.clone(), alias).is_some() {
            return Err(format!(
                "Sequence '{}' line {line_no}: duplicate sequence participant alias '{id}'",
                self.label
            ));
        }
        Ok(())
    }

    fn handle_note(&mut self, line: &str, line_no: usize) -> Result<(), String> {
        if !self.has_any_call {
            return Err(format!(
                "Sequence '{}' line {line_no}: stdout Note requires a preceding call",
                self.label
            ));
        }
        let expected = parse_stdout_note(line)
            .map_err(|e| format!("Sequence '{}' line {line_no}: {e}", self.label))?;
        self.steps.push(SequenceStep::StdoutNote { expected });
        Ok(())
    }

    fn handle_return(&mut self, lhs: &str, rhs: &str, line_no: usize) -> Result<(), String> {
        let (from_p, to_p, val_raw) = parse_arrow_parts(lhs, rhs)
            .map_err(|e| format!("Sequence '{}' line {line_no}: {e}", self.label))?;
        let Some(pos) =
            self.pending_calls
                .iter()
                .rposition(|(orig_sender, orig_target, _, _, _)| {
                    from_p == orig_target && to_p == orig_sender
                })
        else {
            if let Some((orig_sender, orig_target, _, _, _)) = self.pending_calls.last() {
                return Err(format!(
                    "Sequence '{}' line {line_no}: return arrow '{from_p}-->>{to_p}' does not match call '{orig_sender}->>{orig_target}'",
                    self.label
                ));
            }
            return Err(format!(
                "Sequence '{}' line {line_no}: return arrow '{from_p}-->>{to_p}' has no matching preceding call",
                self.label
            ));
        };
        let (_, _, prov_idx, ret_ty, call_id) = self.pending_calls.remove(pos);
        self.pending_calls.truncate(pos);
        let expect = parse_return_expect(val_raw, &ret_ty, &self.providers[prov_idx])
            .map_err(|e| format!("Sequence '{}' line {line_no}: {e}", self.label))?;
        self.steps
            .push(SequenceStep::ReturnCheck { call_id, expect });
        Ok(())
    }

    fn handle_call(&mut self, lhs: &str, rhs: &str, line_no: usize) -> Result<(), String> {
        let (caller, callee_p, call_raw) = parse_arrow_parts(lhs, rhs)
            .map_err(|e| format!("Sequence '{}' line {line_no}: {e}", self.label))?;
        let (fn_name, args_raw) = split_fn_call(call_raw)
            .map_err(|e| format!("Sequence '{}' line {line_no}: {e}", self.label))?;
        let target_opt = self.participants.get(callee_p).and_then(Clone::clone);
        let prov_idx = bind_participant(
            callee_p,
            target_opt.as_deref(),
            fn_name,
            self.receiver_count,
            self.providers,
            &mut self.bindings,
        )
        .map_err(|e| format!("Sequence '{}' line {line_no}: {e}", self.label))?;

        let prov = &self.providers[prov_idx];
        let qualified_call = qualify_call_args(fn_name, args_raw, prov)
            .map_err(|e| format!("Sequence '{}' line {line_no}: {e}", self.label))?;
        let when = parse_when(&qualified_call, &prov.module, &prov.host_traits)
            .map_err(|e| format!("Sequence '{}' line {line_no}: {e}", self.label))?;
        let WhenStep::Call {
            callee,
            inject_host,
            args,
            return_type,
            ..
        } = when
        else {
            return Err(format!(
                "Sequence '{}' line {line_no}: expected module function call, got '{call_raw}'",
                self.label
            ));
        };
        self.next_call_id += 1;
        let call_id = self.next_call_id;
        self.has_any_call = true;
        self.pending_calls.push((
            caller.to_string(),
            callee_p.to_string(),
            prov_idx,
            return_type.clone(),
            call_id,
        ));
        self.steps.push(SequenceStep::Call {
            call_id,
            caller: caller.to_string(),
            callee_participant: callee_p.to_string(),
            crate_alias: prov.crate_alias.clone(),
            fn_name: callee,
            inject_host,
            args,
            return_type,
        });
        Ok(())
    }

    fn finish(self, seed: Option<u64>) -> Result<ParsedSequence, String> {
        if !self.saw_header {
            return Err(format!(
                "Sequence '{}' is empty; expected 'sequenceDiagram'",
                self.label
            ));
        }
        if !self.has_any_call {
            return Err(format!(
                "Sequence '{}' must contain at least one call step ('A->>B: fn(...)')",
                self.label
            ));
        }
        Ok(ParsedSequence {
            label: self.label,
            seed,
            steps: self.steps,
        })
    }
}

fn bind_participant(
    participant: &str,
    target: Option<&str>,
    fn_name: &str,
    receiver_count: usize,
    providers: &[SequenceModuleProvider],
    bindings: &mut BTreeMap<String, usize>,
) -> Result<usize, String> {
    if let Some(&bound_idx) = bindings.get(participant) {
        let prov = &providers[bound_idx];
        if !prov.module.functions.get(fn_name).is_some_and(|f| f.is_pub) {
            return Err(format!(
                "participant '{participant}' (bound to '{}') does not export function '{fn_name}'",
                prov.display_name
            ));
        }
        return Ok(bound_idx);
    }

    let idx = if let Some(target_mod) = target {
        resolve_provider_by_target(target_mod, providers)?
    } else if receiver_count >= 2 {
        return Err(format!(
            "multi-receiver sequence requires explicit 'participant {participant} as <workspace/module>' binding"
        ));
    } else {
        // Core 0.3 §9.2: a single unbound receiver addresses the local module implicitly.
        if providers.is_empty() {
            return Err(format!(
                "participant '{participant}' callee '{fn_name}' has no local module"
            ));
        }
        0
    };

    let prov = &providers[idx];
    if !prov.module.functions.get(fn_name).is_some_and(|f| f.is_pub) {
        return Err(format!(
            "participant '{participant}' (bound to '{}') does not export function '{fn_name}'",
            prov.display_name
        ));
    }
    bindings.insert(participant.to_string(), idx);
    Ok(idx)
}

fn strip_participant_decl(line: &str) -> Option<&str> {
    line.strip_prefix("participant ")
        .or_else(|| line.strip_prefix("actor "))
}

fn parse_participant_decl(rest: &str) -> Result<(String, Option<String>), String> {
    let trimmed = rest.trim();
    if trimmed.is_empty() {
        return Err("empty participant declaration".into());
    }
    if let Some((id, alias)) = trimmed.split_once(" as ") {
        let id = id.trim();
        let alias = alias.trim();
        if id.is_empty() || alias.is_empty() {
            return Err(format!("malformed participant alias '{trimmed}'"));
        }
        return Ok((id.to_string(), Some(alias.to_string())));
    }
    Ok((trimmed.to_string(), None))
}

fn parse_arrow_parts<'a>(
    lhs: &'a str,
    rhs: &'a str,
) -> Result<(&'a str, &'a str, &'a str), String> {
    let from = lhs.trim();
    let (to_raw, payload) = rhs
        .split_once(':')
        .ok_or_else(|| format!("missing ':' in sequence message '{lhs}->{rhs}'"))?;
    let to = to_raw.trim();
    let msg = payload.trim();
    if from.is_empty() || to.is_empty() || msg.is_empty() {
        return Err(format!("malformed sequence message '{lhs}->{rhs}'"));
    }
    Ok((from, to, msg))
}

fn split_fn_call(call_raw: &str) -> Result<(&str, &str), String> {
    let open = call_raw
        .find('(')
        .ok_or_else(|| format!("expected function call 'fn(...)' in '{call_raw}'"))?;
    if !call_raw.ends_with(')') {
        return Err(format!("missing closing ')' in '{call_raw}'"));
    }
    let fn_name = call_raw[..open].trim();
    if fn_name.is_empty() {
        return Err(format!("missing function name in '{call_raw}'"));
    }
    Ok((fn_name, call_raw[open + 1..call_raw.len() - 1].trim()))
}

fn parse_stdout_note(line: &str) -> Result<Vec<u8>, String> {
    let (_, body) = line.split_once(':').ok_or_else(|| {
        format!("malformed Note line '{line}' (expected 'Note ...: stdout \"...\"')")
    })?;
    let body = body.trim();
    let Some(lit) = body.strip_prefix("stdout ") else {
        return Err(format!(
            "unsupported Note directive '{body}'; expected 'stdout \"...\"'"
        ));
    };
    parse_exact_bytes_literal(lit)
}

/// Normalizes a participant or module name for case- and separator-insensitive matching.
pub(crate) fn normalize_ident(raw: &str) -> String {
    raw.trim().replace('-', "_").to_ascii_lowercase()
}
