//! Closed-world Mermaid `stateDiagram-v2` FSM parser, structural checker, and verifier entrypoint
//! (`verifiedmark-rust/0.2` §5).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::PlimsollError;
use crate::analyzer::ParsedModule;
use crate::smt::fsm_verify::verify_fsm_at_width;
use crate::smt::registry::ImportedScope;
use crate::smt::z3::{Z3Config, Z3Verdict, run_smt};
use crate::spec::{Diagnostic, PointerWidth, SpecDocument, SpecStateMachine};

/// Parsed Mermaid `stateDiagram-v2` graph.
#[derive(Debug, Clone)]
pub struct FsmGraph {
    /// Initial states connected from `[*] --> S`.
    pub initials: BTreeSet<String>,
    /// Terminal states connected to `S --> [*]`.
    pub terminals: BTreeSet<String>,
    /// All named states mentioned in the diagram.
    pub states: BTreeSet<String>,
    /// All event labels mentioned in transitions.
    pub events: BTreeSet<String>,
    /// Deterministic transition map `(from_state, event) -> to_state`.
    pub transitions: BTreeMap<(String, String), String>,
    /// All directed `(from_state, to_state)` edges (both event-labeled and unlabeled).
    pub state_edges: BTreeSet<(String, String)>,
}

/// Parses a Mermaid `stateDiagram-v2` block, checking determinism and basic well-formedness.
pub fn parse_mermaid_fsm(mermaid: &str) -> Result<FsmGraph, String> {
    let mut initials = BTreeSet::new();
    let mut terminals = BTreeSet::new();
    let mut states = BTreeSet::new();
    let mut events = BTreeSet::new();
    let mut transitions: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut state_edges: BTreeSet<(String, String)> = BTreeSet::new();

    for raw in mermaid.lines() {
        let line = raw.trim();
        if line.is_empty()
            || line.starts_with("%%")
            || line.eq_ignore_ascii_case("stateDiagram-v2")
            || line.eq_ignore_ascii_case("stateDiagram")
        {
            continue;
        }
        let Some((lhs, rhs)) = line.split_once("-->") else {
            continue;
        };
        let from = lhs.trim();
        let (to, event) = if let Some((t, e)) = rhs.split_once(':') {
            (t.trim(), Some(e.trim()))
        } else {
            (rhs.trim(), None)
        };
        if from == "[*]" {
            if to != "[*]" {
                initials.insert(to.to_string());
                states.insert(to.to_string());
            }
            continue;
        }
        if to == "[*]" {
            terminals.insert(from.to_string());
            states.insert(from.to_string());
            continue;
        }
        states.insert(from.to_string());
        states.insert(to.to_string());
        state_edges.insert((from.to_string(), to.to_string()));
        let ev = event.unwrap_or("").to_string();
        if !ev.is_empty() {
            events.insert(ev.clone());
            let key = (from.to_string(), ev);
            if let Some(prev) = transitions.insert(key.clone(), to.to_string())
                && prev != to
            {
                return Err(format!(
                    "non-deterministic FSM transition from '{}' on '{}': both '{}' and '{}'",
                    key.0, key.1, prev, to,
                ));
            }
        }
    }

    Ok(FsmGraph {
        initials,
        terminals,
        states,
        events,
        transitions,
        state_edges,
    })
}

/// Verifies a `SpecStateMachine` against the Rust implementation in Z3.
pub fn verify_state_machine(
    fsm: &SpecStateMachine,
    spec: &SpecDocument,
    module: &ParsedModule,
    spec_path: &str,
    z3_cfg: &Z3Config,
) -> Result<(Vec<Diagnostic>, usize), PlimsollError> {
    let empty_imported = ImportedScope::default();
    verify_state_machine_with_scope(fsm, spec, module, &empty_imported, spec_path, z3_cfg)
}

/// Verifies a `SpecStateMachine` with imported verified-core scope, discharging all safety
/// obligations and honoring `Pointer width: portable` (32-bit + 64-bit).
pub fn verify_state_machine_with_scope(
    fsm: &SpecStateMachine,
    spec: &SpecDocument,
    module: &ParsedModule,
    imported: &ImportedScope,
    spec_path: &str,
    z3_cfg: &Z3Config,
) -> Result<(Vec<Diagnostic>, usize), PlimsollError> {
    let mut diags = Vec::new();
    let graph = match parse_mermaid_fsm(&fsm.mermaid) {
        Ok(g) => g,
        Err(msg) => {
            diags.push(Diagnostic::error("proof", msg).with_spec(spec_path));
            return Ok((diags, 0));
        }
    };

    check_structural_soundness(&graph, spec_path, &mut diags);

    if spec.limits.pointer_width == PointerWidth::Portable {
        let mut total_hits = 0usize;
        for (label, width) in [
            ("32-bit", PointerWidth::Bits32),
            ("64-bit", PointerWidth::Bits64),
        ] {
            let (mut w_diags, w_hits) = verify_fsm_at_width(
                fsm, &graph, spec, module, imported, spec_path, z3_cfg, width,
            )?;
            total_hits += w_hits;
            if !w_diags.is_empty() {
                for d in &mut w_diags {
                    d.message = format!("[portable {label}] {}", d.message);
                }
                diags.extend(w_diags);
                return Ok((diags, total_hits));
            }
        }
        return Ok((diags, total_hits));
    }

    let (w_diags, hits) = verify_fsm_at_width(
        fsm,
        &graph,
        spec,
        module,
        imported,
        spec_path,
        z3_cfg,
        spec.limits.pointer_width,
    )?;
    diags.extend(w_diags);
    Ok((diags, hits))
}

fn check_structural_soundness(graph: &FsmGraph, spec_path: &str, diags: &mut Vec<Diagnostic>) {
    if !graph.initials.is_empty() {
        let mut reachable = BTreeSet::new();
        let mut queue: VecDeque<String> = graph.initials.iter().cloned().collect();
        while let Some(cur) = queue.pop_front() {
            if !reachable.insert(cur.clone()) {
                continue;
            }
            for (from, to) in &graph.state_edges {
                if from == &cur && !reachable.contains(to) {
                    queue.push_back(to.clone());
                }
            }
        }
        for s in &graph.states {
            if !reachable.contains(s) {
                diags.push(
                    Diagnostic::error("proof", format!("unreachable FSM state '{s}'"))
                        .with_spec(spec_path),
                );
            }
        }
    }
    if !graph.terminals.is_empty() {
        for s in &graph.states {
            let has_out = graph.state_edges.iter().any(|(from, _)| from == s);
            if !has_out && !graph.terminals.contains(s) {
                diags.push(
                    Diagnostic::error("proof", format!("dead-end non-terminal FSM state '{s}'"))
                        .with_spec(spec_path),
                );
            }
        }
    }
}

pub(super) fn run_fsm_goal(
    assertions: &[String],
    decls: &[String],
    assumptions: &[String],
    enum_var_types: &BTreeMap<String, Vec<String>>,
    target_name: &str,
    spec_path: &str,
    z3_cfg: &Z3Config,
) -> Result<(Vec<Diagnostic>, usize), PlimsollError> {
    let mut diags = Vec::new();
    let full_goal = if assertions.is_empty() {
        "true".to_string()
    } else {
        format!("(and {})", assertions.join(" "))
    };
    let mut script = String::from("(set-logic ALL)\n");
    for d in decls {
        script.push_str(d);
        script.push('\n');
    }
    for a in assumptions {
        script.push_str("(assert ");
        script.push_str(a);
        script.push_str(")\n");
    }
    script.push_str("(assert (not ");
    script.push_str(&full_goal);
    script.push_str("))\n(check-sat)\n(get-model)\n");

    let mut cache_hits = 0usize;
    match run_smt(&script, z3_cfg)? {
        Z3Verdict::Proved { cached } => {
            if cached {
                cache_hits += 1;
            }
        }
        Z3Verdict::Refuted { mut witness } => {
            for (var, variants) in enum_var_types {
                if let Some(raw) = witness.get(var)
                    && let Ok(idx) = raw.parse::<usize>()
                    && let Some(v) = variants.get(idx)
                {
                    witness.insert(var.clone(), v.clone());
                }
            }
            diags.push(
                Diagnostic::error(
                    "proof",
                    format!(
                        "FSM transition mismatch against Mermaid stateDiagram-v2 in '{target_name}'"
                    ),
                )
                .with_spec(spec_path)
                .with_target(target_name)
                .with_witness(crate::spec::Witness::from_string_map("fsm", witness)),
            );
        }
        Z3Verdict::Unknown(reason) => {
            diags.push(
                Diagnostic::error(
                    "proof",
                    format!("FSM Z3 verification inconclusive: {reason}"),
                )
                .with_code(crate::spec::report::INCONCLUSIVE_CODE)
                .with_spec(spec_path)
                .with_target(target_name),
            );
        }
    }
    Ok((diags, cache_hits))
}
