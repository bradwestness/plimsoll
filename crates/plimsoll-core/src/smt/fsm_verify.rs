//! Per-width FSM transition body lowering, obligation discharging, and `- Terminal check:` prover.

use std::collections::{BTreeMap, BTreeSet};

use crate::PlimsollError;
use crate::analyzer::ParsedModule;
use crate::analyzer::exports::CollectedFn;
use crate::smt::fsm::{FsmGraph, run_fsm_goal};
use crate::smt::fsm_match::{FsmSigKind, build_pair_assertions, verify_terminal_check};
use crate::smt::lower::LowerCtx;
use crate::smt::registry::ImportedScope;
use crate::smt::types::{RustType, SmtVal};
use crate::smt::verify::parse_int_constant;
use crate::smt::z3::{Z3Config, discharge_watermarked_obligations};
use crate::spec::{Diagnostic, PointerWidth, SpecDocument, SpecFunction, SpecStateMachine};

struct ResolvedFsmTarget<'a> {
    target_name: &'a str,
    spec_fn: &'a SpecFunction,
    impl_fn: &'a CollectedFn,
    state_ty: RustType,
    p1_ty: RustType,
    ret_ty: RustType,
    state_enum_name: String,
    state_variants: Vec<String>,
    p1_variants: Vec<String>,
    sig_kind: FsmSigKind,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn verify_fsm_at_width(
    fsm: &SpecStateMachine,
    graph: &FsmGraph,
    spec: &SpecDocument,
    module: &ParsedModule,
    imported: &ImportedScope,
    spec_path: &str,
    z3_cfg: &Z3Config,
    active_width: PointerWidth,
) -> Result<(Vec<Diagnostic>, usize), PlimsollError> {
    let mut diags = Vec::new();
    let Some(target) = resolve_fsm_target(
        fsm,
        graph,
        spec,
        module,
        spec_path,
        active_width,
        &mut diags,
    ) else {
        return Ok((diags, 0));
    };

    let mut decls = Vec::new();
    let mut assumptions = Vec::new();
    let s_name = &target.spec_fn.parameters[0].name;
    let e_name = &target.spec_fn.parameters[1].name;
    let s_val = target.state_ty.declare_smt_vars(
        s_name,
        spec.limits.overflow,
        &mut decls,
        &mut assumptions,
    );
    let e_val =
        target
            .p1_ty
            .declare_smt_vars(e_name, spec.limits.overflow, &mut decls, &mut assumptions);

    let mut env = BTreeMap::new();
    env.insert(s_name.clone(), s_val);
    env.insert(e_name.clone(), e_val);

    let mut enum_var_types = BTreeMap::new();
    enum_var_types.insert(s_name.clone(), target.state_variants.clone());
    enum_var_types.insert(e_name.clone(), target.p1_variants.clone());

    let mut ctx = build_fsm_ctx(
        spec,
        module,
        imported,
        target.target_name,
        env,
        target.ret_ty.clone(),
        target.impl_fn.self_type.clone(),
        active_width,
    );

    let (lowered_ret, post_env) = match ctx
        .lower_block(&target.impl_fn.block, Some(&target.ret_ty))
        .and_then(|t| ctx.finalize_returns(t))
    {
        Ok(pair) => pair,
        Err(msg) => {
            diags.push(
                Diagnostic::error("proof", msg)
                    .with_spec(spec_path)
                    .with_target(target.target_name),
            );
            return Ok((diags, 0));
        }
    };

    decls.extend(ctx.extra_decls.iter().cloned());
    discharge_fsm_and_terminal(
        &target,
        fsm,
        graph,
        spec,
        module,
        imported,
        &ctx,
        &decls,
        assumptions,
        &enum_var_types,
        s_name,
        e_name,
        &lowered_ret,
        &post_env,
        spec_path,
        z3_cfg,
        active_width,
        diags,
    )
}

#[allow(clippy::too_many_arguments)]
fn discharge_fsm_and_terminal(
    target: &ResolvedFsmTarget<'_>,
    fsm: &SpecStateMachine,
    graph: &FsmGraph,
    spec: &SpecDocument,
    module: &ParsedModule,
    imported: &ImportedScope,
    ctx: &LowerCtx<'_>,
    decls: &[String],
    mut assumptions: Vec<String>,
    enum_var_types: &BTreeMap<String, Vec<String>>,
    s_name: &str,
    e_name: &str,
    lowered_ret: &SmtVal,
    post_env: &BTreeMap<String, SmtVal>,
    spec_path: &str,
    z3_cfg: &Z3Config,
    active_width: PointerWidth,
    mut diags: Vec<Diagnostic>,
) -> Result<(Vec<Diagnostic>, usize), PlimsollError> {
    let mut total_hits = 0usize;
    if !ctx.obligations.is_empty() {
        let obl_out = discharge_watermarked_obligations(
            ctx,
            decls,
            &assumptions,
            enum_var_types,
            target.spec_fn,
            spec_path,
            z3_cfg,
        )?;
        total_hits += obl_out.cache_hits;
        if !obl_out.proved {
            diags.extend(obl_out.diagnostics);
            return Ok((diags, total_hits));
        }
    }

    let post_state_smt = post_env
        .get(s_name)
        .and_then(|v| v.as_scalar().ok())
        .map(|(_, expr)| expr.to_string());
    let pair_assertions = match build_pair_assertions(
        target.sig_kind,
        fsm,
        graph,
        &target.state_enum_name,
        &target.state_variants,
        &target.p1_variants,
        s_name,
        e_name,
        lowered_ret,
        post_state_smt.as_deref(),
        target.spec_fn,
    ) {
        Ok(list) => list,
        Err(msg) => {
            diags.push(
                Diagnostic::error("proof", msg)
                    .with_spec(spec_path)
                    .with_target(target.target_name),
            );
            return Ok((diags, total_hits));
        }
    };

    assumptions.extend(ctx.extra_assumptions.iter().cloned());
    let (eq_diags, eq_hits) = run_fsm_goal(
        &pair_assertions,
        decls,
        &assumptions,
        enum_var_types,
        target.target_name,
        spec_path,
        z3_cfg,
    )?;
    total_hits += eq_hits;
    diags.extend(eq_diags);

    if diags.is_empty()
        && let Some(tc_name) = &fsm.terminal_check
    {
        let (tc_diags, tc_hits) = verify_terminal_check(
            tc_name,
            &target.state_ty,
            &target.state_variants,
            graph,
            spec,
            module,
            imported,
            spec_path,
            z3_cfg,
            active_width,
        )?;
        total_hits += tc_hits;
        diags.extend(tc_diags);
    }

    Ok((diags, total_hits))
}

#[allow(clippy::too_many_lines)]
fn resolve_fsm_target<'a>(
    fsm: &'a SpecStateMachine,
    graph: &FsmGraph,
    spec: &'a SpecDocument,
    module: &'a ParsedModule,
    spec_path: &str,
    active_width: PointerWidth,
    diags: &mut Vec<Diagnostic>,
) -> Option<ResolvedFsmTarget<'a>> {
    let Some(target_name) = fsm.target_method.as_deref() else {
        diags.push(
            Diagnostic::error(
                "proof",
                "standalone '## State Machine' must specify '- Verify: `<fn>`' to bind a transition function (fail-closed)",
            )
            .with_spec(spec_path),
        );
        return None;
    };
    let Some(spec_fn) = spec.functions.iter().find(|f| f.name == target_name) else {
        diags.push(
            Diagnostic::error(
                "proof",
                format!("FSM target function '{target_name}' not in ## Behavior"),
            )
            .with_spec(spec_path)
            .with_target(target_name),
        );
        return None;
    };
    let Some(impl_fn) = module.find_fn_or_trait_method(target_name) else {
        diags.push(
            Diagnostic::error(
                "proof",
                format!("FSM target function '{target_name}' not found in Rust impl"),
            )
            .with_spec(spec_path)
            .with_target(target_name),
        );
        return None;
    };
    if spec_fn.parameters.len() != 2 {
        diags.push(
            Diagnostic::error(
                "proof",
                format!("FSM function '{target_name}' must take 2 parameters"),
            )
            .with_spec(spec_path)
            .with_target(target_name),
        );
        return None;
    }

    let p0_raw = if spec_fn.parameters[0].name == "self" {
        impl_fn
            .self_type
            .clone()
            .unwrap_or_else(|| spec_fn.parameters[0].ty.clone())
    } else {
        spec_fn.parameters[0].ty.clone()
    };
    let p0_is_mut = spec_fn.parameters[0].ty.trim().starts_with("&mut ");
    let state_ty = parse_fsm_ty(&p0_raw, module, active_width, spec_path, target_name, diags)?;
    let p1_ty = parse_fsm_ty(
        &spec_fn.parameters[1].ty,
        module,
        active_width,
        spec_path,
        target_name,
        diags,
    )?;
    let ret_ty = parse_fsm_ty(
        &spec_fn.return_type,
        module,
        active_width,
        spec_path,
        target_name,
        diags,
    )?;

    let (
        RustType::Enum {
            name: state_enum_name,
            variants: state_variants,
        },
        RustType::Enum {
            name: p1_enum_name,
            variants: p1_variants,
        },
    ) = (&state_ty, &p1_ty)
    else {
        diags.push(
            Diagnostic::error("proof", "FSM parameters must be Rust unit enums")
                .with_spec(spec_path)
                .with_target(target_name),
        );
        return None;
    };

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
        return None;
    }

    let sig_kind = if p0_is_mut {
        FsmSigKind::MutStateEventToBoolOrResult
    } else if state_enum_name == p1_enum_name && ret_ty == RustType::Bool {
        FsmSigKind::StateStateToBool
    } else {
        FsmSigKind::StateEventToReturn
    };

    if !matches!(sig_kind, FsmSigKind::StateStateToBool) {
        let impl_event_set: BTreeSet<&str> = p1_variants.iter().map(String::as_str).collect();
        let diag_event_set: BTreeSet<&str> = graph.events.iter().map(String::as_str).collect();
        if impl_event_set != diag_event_set {
            diags.push(
                Diagnostic::error(
                    "proof",
                    format!(
                        "FSM event enum mismatch: diagram has {:?}, Rust enum has {:?}",
                        graph.events, p1_variants
                    ),
                )
                .with_spec(spec_path)
                .with_target(target_name),
            );
            return None;
        }
    }

    Some(ResolvedFsmTarget {
        target_name,
        spec_fn,
        impl_fn,
        state_enum_name: state_enum_name.clone(),
        state_variants: state_variants.clone(),
        p1_variants: p1_variants.clone(),
        state_ty,
        p1_ty,
        ret_ty,
        sig_kind,
    })
}

fn parse_fsm_ty(
    raw: &str,
    module: &ParsedModule,
    active_width: PointerWidth,
    spec_path: &str,
    target_name: &str,
    diags: &mut Vec<Diagnostic>,
) -> Option<RustType> {
    match RustType::parse(raw, module, active_width) {
        Ok(t) => Some(t),
        Err(msg) => {
            diags.push(
                Diagnostic::error("proof", msg)
                    .with_spec(spec_path)
                    .with_target(target_name),
            );
            None
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_fsm_ctx<'a>(
    spec: &'a SpecDocument,
    module: &'a ParsedModule,
    imported: &'a ImportedScope,
    fn_name: &str,
    env: BTreeMap<String, SmtVal>,
    ret_type: RustType,
    self_type: Option<String>,
    active_width: PointerWidth,
) -> LowerCtx<'a> {
    let ptr_bits = match active_width {
        PointerWidth::Bits32 => 32,
        PointerWidth::Bits64 | PointerWidth::Portable => 64,
    };
    let mut constants = module.consts.clone();
    for c in &spec.constants {
        if let Ok(v) = parse_int_constant(&c.raw_value) {
            constants.insert(c.name.clone(), v);
        }
    }
    LowerCtx {
        overflow: spec.limits.overflow,
        panic_mode: spec.limits.panic,
        ptr_bits,
        module,
        spec,
        imported,
        current_fn: fn_name.to_string(),
        constants,
        old_env: env.clone(),
        env,
        ret_type,
        self_type,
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
        contract_aux: std::cell::RefCell::default(),
    }
}
