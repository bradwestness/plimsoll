//! Transition equivalence assertion builders for all `verifiedmark-rust/0.2` §5 FSM signatures.

use std::collections::BTreeMap;

use crate::PlimsollError;
use crate::analyzer::ParsedModule;
use crate::smt::fsm::{FsmGraph, run_fsm_goal};
use crate::smt::fsm_verify::build_fsm_ctx;
use crate::smt::payload::PayloadVariant;
use crate::smt::registry::ImportedScope;
use crate::smt::types::{RustType, SmtVal};
use crate::smt::z3::{Z3Config, discharge_watermarked_obligations};
use crate::spec::{Diagnostic, PointerWidth, SpecDocument, SpecFunction, SpecStateMachine};

#[derive(Debug, Clone, Copy)]
pub(super) enum FsmSigKind {
    StateStateToBool,
    StateEventToReturn,
    MutStateEventToBoolOrResult,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_pair_assertions(
    sig_kind: FsmSigKind,
    fsm: &SpecStateMachine,
    graph: &FsmGraph,
    state_enum_name: &str,
    state_variants: &[String],
    p1_variants: &[String],
    s_name: &str,
    e_name: &str,
    lowered_ret: &SmtVal,
    post_state_smt: Option<&str>,
    spec_fn: &SpecFunction,
) -> Result<Vec<String>, String> {
    let mut assertions = Vec::new();
    for (s_idx, s_label) in state_variants.iter().enumerate() {
        for (p1_idx, p1_label) in p1_variants.iter().enumerate() {
            let guard = format!("(and (= {s_name} {s_idx}) (= {e_name} {p1_idx}))");
            let eq_cond = match sig_kind {
                FsmSigKind::StateStateToBool => {
                    let SmtVal::Scalar {
                        ty: RustType::Bool,
                        expr,
                    } = lowered_ret
                    else {
                        return Err(format!(
                            "unsupported FSM return type '{}' for '{}'",
                            spec_fn.return_type, spec_fn.name
                        ));
                    };
                    if graph
                        .state_edges
                        .contains(&(s_label.clone(), p1_label.clone()))
                    {
                        expr.clone()
                    } else {
                        format!("(not {expr})")
                    }
                }
                FsmSigKind::MutStateEventToBoolOrResult => {
                    let expected_to = graph
                        .transitions
                        .get(&(s_label.clone(), p1_label.clone()))
                        .and_then(|to| state_variants.iter().position(|v| v == to));
                    let post_s = post_state_smt.ok_or_else(|| {
                        format!(
                            "missing post-state for '&mut {s_name}' in '{}'",
                            spec_fn.name
                        )
                    })?;
                    match_mut_transition(lowered_ret, post_s, s_idx, expected_to, spec_fn)?
                }
                FsmSigKind::StateEventToReturn => {
                    let expected_to = graph
                        .transitions
                        .get(&(s_label.clone(), p1_label.clone()))
                        .and_then(|to| state_variants.iter().position(|v| v == to));
                    match_value_transition(
                        lowered_ret,
                        fsm,
                        state_enum_name,
                        state_variants,
                        s_idx,
                        expected_to,
                        spec_fn,
                    )?
                }
            };
            assertions.push(format!("(=> {guard} {eq_cond})"));
        }
    }
    Ok(assertions)
}

fn match_mut_transition(
    lowered_ret: &SmtVal,
    post_s: &str,
    s_idx: usize,
    expected_to: Option<usize>,
    spec_fn: &SpecFunction,
) -> Result<String, String> {
    let accepted_flag = match lowered_ret {
        SmtVal::Scalar {
            ty: RustType::Bool,
            expr,
        } => expr.as_str(),
        SmtVal::Result {
            ok_ty: RustType::Unit,
            is_ok,
            ..
        } => is_ok.as_str(),
        _ => {
            return Err(format!(
                "unsupported '&mut State' FSM return type '{}' for '{}' (expected 'bool' or 'Result<(), E>')",
                spec_fn.return_type, spec_fn.name
            ));
        }
    };
    Ok(match expected_to {
        Some(to_idx) => format!("(and {accepted_flag} (= {post_s} {to_idx}))"),
        None => format!("(and (not {accepted_flag}) (= {post_s} {s_idx}))"),
    })
}

#[allow(clippy::too_many_arguments)]
fn match_value_transition(
    lowered_ret: &SmtVal,
    fsm: &SpecStateMachine,
    state_enum_name: &str,
    state_variants: &[String],
    s_idx: usize,
    expected_to: Option<usize>,
    spec_fn: &SpecFunction,
) -> Result<String, String> {
    match (lowered_ret, expected_to) {
        (
            SmtVal::Scalar {
                ty: RustType::Bool,
                expr,
            },
            Some(_),
        ) => Ok(expr.clone()),
        (
            SmtVal::Scalar {
                ty: RustType::Bool,
                expr,
            },
            None,
        ) => Ok(format!("(not {expr})")),
        (SmtVal::Option { is_some, value, .. }, Some(to_idx)) => {
            let (_, val_expr) = value.as_scalar()?;
            Ok(format!("(and {is_some} (= {val_expr} {to_idx}))"))
        }
        (SmtVal::Option { is_some, .. }, None) => Ok(format!("(not {is_some})")),
        (SmtVal::Result { is_ok, ok, .. }, Some(to_idx)) => {
            let (_, ok_expr) = ok.as_scalar()?;
            Ok(format!("(and {is_ok} (= {ok_expr} {to_idx}))"))
        }
        (SmtVal::Result { is_ok, .. }, None) => Ok(format!("(not {is_ok})")),
        (
            SmtVal::Scalar {
                ty: RustType::Enum { name, .. },
                expr,
            },
            expected,
        ) if name == state_enum_name => {
            let target_idx = match expected {
                Some(to_idx) => to_idx,
                None => {
                    if let Some(rej) = &fsm.rejected_variant {
                        let rej_name = normalize_variant_name(rej);
                        state_variants
                            .iter()
                            .position(|v| v == rej_name)
                            .ok_or_else(|| {
                                format!(
                                    "FSM '- Rejected: {rej}' variant not found in enum '{state_enum_name}'"
                                )
                            })?
                    } else {
                        s_idx
                    }
                }
            };
            Ok(format!("(= {expr} {target_idx})"))
        }
        (
            SmtVal::PayloadEnum {
                name,
                variants,
                tag,
                payloads,
            },
            expected,
        ) => match_payload_enum_transition(
            name,
            variants,
            tag,
            payloads,
            fsm,
            state_enum_name,
            expected,
        ),
        (
            SmtVal::Scalar {
                ty: RustType::Enum { name, variants },
                expr,
            },
            expected,
        ) => {
            let (acc_idx, rej_idx) = resolve_acc_rej_indices(name, variants, fsm)?;
            Ok(match expected {
                Some(_) => format!("(= {expr} {acc_idx})"),
                None => match rej_idx {
                    Some(r) => format!("(= {expr} {r})"),
                    None => format!("(not (= {expr} {acc_idx}))"),
                },
            })
        }
        _ => Err(format!(
            "unsupported FSM return type '{}' for '{}'",
            spec_fn.return_type, spec_fn.name
        )),
    }
}

fn match_payload_enum_transition(
    enum_name: &str,
    variants: &[PayloadVariant],
    tag: &str,
    payloads: &BTreeMap<String, BTreeMap<String, SmtVal>>,
    fsm: &SpecStateMachine,
    state_enum_name: &str,
    expected_to: Option<usize>,
) -> Result<String, String> {
    let variant_names: Vec<String> = variants.iter().map(|v| v.name.clone()).collect();
    let (acc_idx, rej_idx) = resolve_acc_rej_indices(enum_name, &variant_names, fsm)?;
    let acc_name = &variants[acc_idx].name;
    match expected_to {
        Some(to_idx) => {
            let state_field = payloads.get(acc_name).and_then(|fields| {
                fields.values().find_map(|v| {
                    if let SmtVal::Scalar {
                        ty: RustType::Enum { name, .. },
                        expr,
                    } = v
                        && name == state_enum_name
                    {
                        Some(expr.as_str())
                    } else {
                        None
                    }
                })
            });
            if let Some(s_expr) = state_field {
                Ok(format!("(and (= {tag} {acc_idx}) (= {s_expr} {to_idx}))"))
            } else {
                Ok(format!("(= {tag} {acc_idx})"))
            }
        }
        None => Ok(match rej_idx {
            Some(r) => format!("(= {tag} {r})"),
            None => format!("(not (= {tag} {acc_idx}))"),
        }),
    }
}

fn normalize_variant_name(raw: &str) -> &str {
    let trimmed = raw.trim().trim_matches('`');
    let without_payload = trimmed
        .split_once('(')
        .or_else(|| trimmed.split_once('{'))
        .map_or(trimmed, |(head, _)| head.trim());
    without_payload
        .rsplit_once("::")
        .map_or(without_payload, |(_, tail)| tail.trim())
}

fn resolve_acc_rej_indices(
    enum_name: &str,
    variants: &[String],
    fsm: &SpecStateMachine,
) -> Result<(usize, Option<usize>), String> {
    let acc = match &fsm.accepted_variant {
        Some(name) => {
            let norm = normalize_variant_name(name);
            Some(variants.iter().position(|v| v == norm).ok_or_else(|| {
                format!("FSM '- Accepted: {name}' variant not found in enum '{enum_name}'")
            })?)
        }
        None => None,
    };
    let rej = match &fsm.rejected_variant {
        Some(name) => {
            let norm = normalize_variant_name(name);
            Some(variants.iter().position(|v| v == norm).ok_or_else(|| {
                format!("FSM '- Rejected: {name}' variant not found in enum '{enum_name}'")
            })?)
        }
        None => None,
    };
    match (acc, rej) {
        (Some(a), r) => Ok((a, r)),
        (None, Some(r)) if variants.len() == 2 => Ok((1 - r, Some(r))),
        _ => Err(format!(
            "FSM return enum '{enum_name}' requires '- Accepted: `<Variant>`' (and optionally '- Rejected: `<Variant>`')"
        )),
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) fn verify_terminal_check(
    tc_name: &str,
    state_ty: &RustType,
    state_variants: &[String],
    graph: &FsmGraph,
    spec: &SpecDocument,
    module: &ParsedModule,
    imported: &ImportedScope,
    spec_path: &str,
    z3_cfg: &Z3Config,
    active_width: PointerWidth,
) -> Result<(Vec<Diagnostic>, usize), PlimsollError> {
    let mut diags = Vec::new();
    let Some(tc_spec) = spec.functions.iter().find(|f| f.name == tc_name) else {
        diags.push(
            Diagnostic::error(
                "proof",
                format!("FSM '- Terminal check: {tc_name}' not found in ## Behavior"),
            )
            .with_spec(spec_path)
            .with_target(tc_name),
        );
        return Ok((diags, 0));
    };
    let Some(tc_impl) = module.find_fn_or_trait_method(tc_name) else {
        diags.push(
            Diagnostic::error(
                "proof",
                format!("FSM '- Terminal check: {tc_name}' not found in Rust impl"),
            )
            .with_spec(spec_path)
            .with_target(tc_name),
        );
        return Ok((diags, 0));
    };
    if tc_spec.parameters.len() != 1 || tc_spec.return_type.trim() != "bool" {
        diags.push(
            Diagnostic::error(
                "proof",
                format!("FSM '- Terminal check: {tc_name}' must have signature `(State) -> bool`"),
            )
            .with_spec(spec_path)
            .with_target(tc_name),
        );
        return Ok((diags, 0));
    }

    let mut decls = Vec::new();
    let mut assumptions = Vec::new();
    let p_name = &tc_spec.parameters[0].name;
    let p_val =
        state_ty.declare_smt_vars(p_name, spec.limits.overflow, &mut decls, &mut assumptions);
    let mut env = BTreeMap::new();
    env.insert(p_name.clone(), p_val);
    let mut enum_var_types = BTreeMap::new();
    enum_var_types.insert(p_name.clone(), state_variants.to_vec());

    let mut ctx = build_fsm_ctx(
        spec,
        module,
        imported,
        tc_name,
        env,
        RustType::Bool,
        tc_impl.self_type.clone(),
        active_width,
    );
    let (ret_val, _) = match ctx
        .lower_block(&tc_impl.block, Some(&RustType::Bool))
        .and_then(|t| ctx.finalize_returns(t))
    {
        Ok(pair) => pair,
        Err(msg) => {
            diags.push(
                Diagnostic::error("proof", msg)
                    .with_spec(spec_path)
                    .with_target(tc_name),
            );
            return Ok((diags, 0));
        }
    };
    decls.extend(ctx.extra_decls.iter().cloned());
    let mut total_hits = 0usize;
    if !ctx.obligations.is_empty() {
        let obl_out = discharge_watermarked_obligations(
            &ctx,
            &decls,
            &assumptions,
            &enum_var_types,
            tc_spec,
            spec_path,
            z3_cfg,
        )?;
        total_hits += obl_out.cache_hits;
        if !obl_out.proved {
            diags.extend(obl_out.diagnostics);
            return Ok((diags, total_hits));
        }
    }
    let Ok((RustType::Bool, ret_expr)) = ret_val.as_scalar() else {
        diags.push(
            Diagnostic::error(
                "proof",
                format!("FSM terminal check '{tc_name}' did not return bool"),
            )
            .with_spec(spec_path)
            .with_target(tc_name),
        );
        return Ok((diags, total_hits));
    };

    let mut checks = Vec::new();
    for (idx, s_label) in state_variants.iter().enumerate() {
        let expect = if graph.terminals.contains(s_label) {
            ret_expr.to_string()
        } else {
            format!("(not {ret_expr})")
        };
        checks.push(format!("(=> (= {p_name} {idx}) {expect})"));
    }
    assumptions.extend(ctx.extra_assumptions.iter().cloned());
    let (tc_diags, tc_hits) = run_fsm_goal(
        &checks,
        &decls,
        &assumptions,
        &enum_var_types,
        tc_name,
        spec_path,
        z3_cfg,
    )?;
    total_hits += tc_hits;
    diags.extend(tc_diags);
    Ok((diags, total_hits))
}
