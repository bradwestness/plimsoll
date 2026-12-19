//! Closed-world Mermaid `stateDiagram-v2` FSM verifier (`verifiedmark-rust/0.2` §5).
//!
//! Validates determinism, reachability, dead-end soundness, 1-to-1 Rust `enum` completeness,
//! and exhaustive Z3 transition equivalence for `(State, Event) -> bool | Option<State> | Result<State, E>`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::PlimsollError;
use crate::analyzer::ParsedModule;
use crate::smt::lower::LowerCtx;
use crate::smt::registry::ImportedScope;
use crate::smt::types::{RustType, SmtVal};
use crate::smt::z3::{Z3Config, Z3Verdict, run_smt};
use crate::spec::{Diagnostic, SpecDocument, SpecStateMachine};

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
}

/// Parses a Mermaid `stateDiagram-v2` block, checking determinism and basic well-formedness.
pub fn parse_mermaid_fsm(mermaid: &str) -> Result<FsmGraph, String> {
    let mut initials = BTreeSet::new();
    let mut terminals = BTreeSet::new();
    let mut states = BTreeSet::new();
    let mut events = BTreeSet::new();
    let mut transitions: BTreeMap<(String, String), String> = BTreeMap::new();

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
        let ev = event.unwrap_or("").to_string();
        if !ev.is_empty() {
            events.insert(ev.clone());
            let key = (from.to_string(), ev);
            if let Some(prev) = transitions.insert(key.clone(), to.to_string())
                && prev != to
            {
                return Err(format!(
                    "non-deterministic FSM transition from '{}' on '{}': both '{}' and '{}'",
                    key.0, key.1, prev, to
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
    })
}

/// Verifies a `SpecStateMachine` against the Rust implementation in Z3.
#[allow(clippy::too_many_lines)]
pub fn verify_state_machine(
    fsm: &SpecStateMachine,
    spec: &SpecDocument,
    module: &ParsedModule,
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

    // Structural reachability & dead-end checks when `[*]` markers exist.
    if !graph.initials.is_empty() {
        let mut reachable = BTreeSet::new();
        let mut queue: VecDeque<String> = graph.initials.iter().cloned().collect();
        while let Some(cur) = queue.pop_front() {
            if !reachable.insert(cur.clone()) {
                continue;
            }
            for ((from, _), to) in &graph.transitions {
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
            let has_out = graph.transitions.keys().any(|(from, _)| from == s);
            if !has_out && !graph.terminals.contains(s) {
                diags.push(
                    Diagnostic::error("proof", format!("dead-end non-terminal FSM state '{s}'"))
                        .with_spec(spec_path),
                );
            }
        }
    }

    let Some(target_name) = &fsm.target_method else {
        return Ok((diags, 0));
    };
    let Some(spec_fn) = spec.functions.iter().find(|f| &f.name == target_name) else {
        diags.push(
            Diagnostic::error(
                "proof",
                format!("FSM target function '{target_name}' not in ## Behavior"),
            )
            .with_spec(spec_path)
            .with_target(target_name),
        );
        return Ok((diags, 0));
    };
    let Some(impl_fn) = module.functions.get(target_name) else {
        diags.push(
            Diagnostic::error(
                "proof",
                format!("FSM target function '{target_name}' not found in Rust impl"),
            )
            .with_spec(spec_path)
            .with_target(target_name),
        );
        return Ok((diags, 0));
    };
    if spec_fn.parameters.len() != 2 {
        diags.push(
            Diagnostic::error(
                "proof",
                format!("FSM function '{target_name}' must take 2 parameters (State, Event)"),
            )
            .with_spec(spec_path)
            .with_target(target_name),
        );
        return Ok((diags, 0));
    }

    let state_ty =
        match RustType::parse(&spec_fn.parameters[0].ty, module, spec.limits.pointer_width) {
            Ok(t) => t,
            Err(msg) => {
                diags.push(
                    Diagnostic::error("proof", msg)
                        .with_spec(spec_path)
                        .with_target(target_name),
                );
                return Ok((diags, 0));
            }
        };
    let event_ty =
        match RustType::parse(&spec_fn.parameters[1].ty, module, spec.limits.pointer_width) {
            Ok(t) => t,
            Err(msg) => {
                diags.push(
                    Diagnostic::error("proof", msg)
                        .with_spec(spec_path)
                        .with_target(target_name),
                );
                return Ok((diags, 0));
            }
        };
    let ret_ty = match RustType::parse(&spec_fn.return_type, module, spec.limits.pointer_width) {
        Ok(t) => t,
        Err(msg) => {
            diags.push(
                Diagnostic::error("proof", msg)
                    .with_spec(spec_path)
                    .with_target(target_name),
            );
            return Ok((diags, 0));
        }
    };

    let (
        RustType::Enum {
            variants: state_variants,
            ..
        },
        RustType::Enum {
            variants: event_variants,
            ..
        },
    ) = (&state_ty, &event_ty)
    else {
        diags.push(
            Diagnostic::error("proof", "FSM parameters must be Rust unit enums")
                .with_spec(spec_path)
                .with_target(target_name),
        );
        return Ok((diags, 0));
    };

    // 1-to-1 closed-world enum completeness checks.
    let impl_state_set: BTreeSet<&str> = state_variants.iter().map(String::as_str).collect();
    let diag_state_set: BTreeSet<&str> = graph.states.iter().map(String::as_str).collect();
    if impl_state_set != diag_state_set {
        diags.push(
            Diagnostic::error(
                "proof",
                format!(
                    "FSM state enum mismatch: diagram has {:?}, Rust enum has {:?}",
                    graph.states, state_variants
                ),
            )
            .with_spec(spec_path)
            .with_target(target_name),
        );
        return Ok((diags, 0));
    }
    let impl_event_set: BTreeSet<&str> = event_variants.iter().map(String::as_str).collect();
    let diag_event_set: BTreeSet<&str> = graph.events.iter().map(String::as_str).collect();
    if impl_event_set != diag_event_set {
        diags.push(
            Diagnostic::error(
                "proof",
                format!(
                    "FSM event enum mismatch: diagram has {:?}, Rust enum has {:?}",
                    graph.events, event_variants
                ),
            )
            .with_spec(spec_path)
            .with_target(target_name),
        );
        return Ok((diags, 0));
    }

    // Lower the Rust transition function body once over symbolic `(s, e)`.
    let mut decls = Vec::new();
    let mut assumptions = Vec::new();
    let s_name = &spec_fn.parameters[0].name;
    let e_name = &spec_fn.parameters[1].name;
    let s_val =
        state_ty.declare_smt_vars(s_name, spec.limits.overflow, &mut decls, &mut assumptions);
    let e_val =
        event_ty.declare_smt_vars(e_name, spec.limits.overflow, &mut decls, &mut assumptions);

    let mut env = BTreeMap::new();
    env.insert(s_name.clone(), s_val);
    env.insert(e_name.clone(), e_val);

    let empty_imported = ImportedScope::default();
    let mut ctx = LowerCtx {
        overflow: spec.limits.overflow,
        panic_mode: spec.limits.panic,
        ptr_bits: 64,
        module,
        spec,
        imported: &empty_imported,
        current_fn: target_name.clone(),
        constants: BTreeMap::new(),
        old_env: env.clone(),
        env,
        ret_type: ret_ty.clone(),
        self_type: impl_fn.self_type.clone(),
        path_cond: "true".to_string(),
        obligations: Vec::new(),
        call_assumption_starts: Vec::new(),
        extra_decls: Vec::new(),
        extra_assumptions: Vec::new(),
        call_counter: 0,
        prior_calls: Vec::new(),
        early_returns: Vec::new(),
        shadow_stack: Vec::new(),
        terminated: false,
        from_depth: 0,
    };

    let (lowered_ret, _) = match ctx
        .lower_block(&impl_fn.block, Some(&ret_ty))
        .and_then(|t| ctx.finalize_returns(t))
    {
        Ok(v) => v,
        Err(msg) => {
            diags.push(
                Diagnostic::error("proof", msg)
                    .with_spec(spec_path)
                    .with_target(target_name),
            );
            return Ok((diags, 0));
        }
    };

    // Build exhaustive closed-world expected specification over all `|State| x |Event|` pairs.
    let mut pair_assertions = Vec::new();
    for (s_idx, s_label) in state_variants.iter().enumerate() {
        for (e_idx, e_label) in event_variants.iter().enumerate() {
            let guard = format!("(and (= {s_name} {s_idx}) (= {e_name} {e_idx}))");
            let expected_to = graph
                .transitions
                .get(&(s_label.clone(), e_label.clone()))
                .and_then(|to| state_variants.iter().position(|v| v == to));

            let eq_cond = match (&lowered_ret, expected_to) {
                (
                    SmtVal::Scalar {
                        ty: RustType::Bool,
                        expr,
                    },
                    Some(_),
                ) => expr.clone(),
                (
                    SmtVal::Scalar {
                        ty: RustType::Bool,
                        expr,
                    },
                    None,
                ) => format!("(not {expr})"),
                (SmtVal::Option { is_some, value, .. }, Some(to_idx)) => {
                    let (_, val_expr) = value.as_scalar().unwrap_or((&RustType::Unit, "0"));
                    format!("(and {is_some} (= {val_expr} {to_idx}))")
                }
                (SmtVal::Option { is_some, .. }, None) => format!("(not {is_some})"),
                (SmtVal::Result { is_ok, ok, .. }, Some(to_idx)) => {
                    let (_, ok_expr) = ok.as_scalar().unwrap_or((&RustType::Unit, "0"));
                    format!("(and {is_ok} (= {ok_expr} {to_idx}))")
                }
                (SmtVal::Result { is_ok, .. }, None) => format!("(not {is_ok})"),
                _ => {
                    diags.push(
                        Diagnostic::error(
                            "proof",
                            format!(
                                "unsupported FSM return type '{}' for '{target_name}'",
                                spec_fn.return_type
                            ),
                        )
                        .with_spec(spec_path)
                        .with_target(target_name),
                    );
                    return Ok((diags, 0));
                }
            };
            pair_assertions.push(format!("(=> {guard} {eq_cond})"));
        }
    }

    let full_goal = format!("(and {})", pair_assertions.join(" "));
    let mut script = String::from("(set-logic ALL)\n");
    for d in &decls {
        script.push_str(d);
        script.push('\n');
    }
    for a in &assumptions {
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
            if let Some(raw) = witness.get(s_name)
                && let Ok(idx) = raw.parse::<usize>()
                && let Some(v) = state_variants.get(idx)
            {
                witness.insert(s_name.clone(), v.clone());
            }
            if let Some(raw) = witness.get(e_name)
                && let Ok(idx) = raw.parse::<usize>()
                && let Some(v) = event_variants.get(idx)
            {
                witness.insert(e_name.clone(), v.clone());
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
