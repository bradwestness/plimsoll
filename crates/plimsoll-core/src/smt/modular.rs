//! Modular contract-summary call lowering for intra-module and cross-module verified pure specs.

use std::collections::BTreeMap;

use syn::Expr;

use crate::analyzer::ParsedModule;
use crate::limits::can_tighten_pointer_width;
use crate::manifest::compose::pointer_width_code;
use crate::smt::expr::parse_contract_expr;
use crate::smt::imports::intra_module_reaches;
use crate::smt::invariants::{
    DeferredAssumptions, collect_returned_invariants, discharge_arg_invariants,
};
use crate::smt::lower::LowerCtx;
use crate::smt::ops::{emit_congruence_axioms, guard_assumption, push_obligation};
use crate::smt::registry::ImportedScope;
use crate::smt::types::{RustType, SmtVal};
use crate::smt::value::same_rust_type;
use crate::spec::{PanicMode, SpecContractKind, SpecDocument, SpecFunction};

struct ResolvedCallee<'a> {
    canonical_id: String,
    is_same_module: bool,
    is_pure: bool,
    is_proved: bool,
    spec: &'a SpecDocument,
    spec_fn: &'a SpecFunction,
    module: &'a ParsedModule,
    constants: BTreeMap<String, i128>,
}

/// Attempts to lower a call to a verified pure function (intra-module or imported cross-module)
/// using modular assume-guarantee contract substitution.
///
/// Returns `Ok(None)` when `resolved_path` does not name any known verified function (allowing
/// the caller to emit its standard fail-closed unsupported-call error).
pub fn lower_verified_fn_call(
    ctx: &mut LowerCtx<'_>,
    resolved_path: &str,
    last_name: &str,
    args: &syn::punctuated::Punctuated<Expr, syn::Token![,]>,
) -> Result<Option<SmtVal>, String> {
    let Some(callee) = resolve_callee(
        ctx.spec,
        ctx.module,
        ctx.imported,
        &ctx.constants,
        resolved_path,
        last_name,
    )?
    else {
        return Ok(None);
    };

    validate_callee_soundness(ctx, &callee, resolved_path)?;

    if args.len() != callee.spec_fn.parameters.len() {
        return Err(format!(
            "wrong number of arguments for '{}' (expected {}, got {})",
            callee.spec_fn.name,
            callee.spec_fn.parameters.len(),
            args.len()
        ));
    }

    let callee_pw = ctx.pointer_width();
    let ret_ty = RustType::parse(&callee.spec_fn.return_type, callee.module, callee_pw)?;

    let mut param_types = Vec::with_capacity(args.len());
    let mut lowered_args = Vec::with_capacity(args.len());
    let mut callee_vars = BTreeMap::new();
    for (param, arg_expr) in callee.spec_fn.parameters.iter().zip(args.iter()) {
        if param.ty.starts_with("&mut ") {
            return Err(format!(
                "modular call to '{}' with `&mut` parameter '{}' is not supported (fail-closed)",
                callee.spec_fn.name, param.name
            ));
        }
        let param_ty = RustType::parse(&param.ty, callee.module, callee_pw)?;
        let arg_val = ctx.lower_rust_expr(arg_expr, Some(&param_ty))?;
        if ctx.terminated {
            return Ok(Some(ret_ty.default_smt_val(ctx.overflow)));
        }
        if !same_rust_type(&arg_val.rust_type(), &param_ty) {
            return Err(format!(
                "mismatched argument '{}' in call to '{}' (expected {:?}, got {:?})",
                param.name,
                callee.spec_fn.name,
                param_ty,
                arg_val.rust_type()
            ));
        }
        callee_vars.insert(param.name.clone(), arg_val.clone());
        param_types.push(param_ty);
        lowered_args.push(arg_val);
    }

    // Build a temporary contract-lowering view scoped to the callee's module & constants.
    let empty_imported = ImportedScope::default();
    let callee_contract_ctx =
        make_callee_contract_ctx(&callee, &empty_imported, ctx, &callee_vars, &ret_ty);

    // 1. Discharge callee's `- Given` preconditions and argument struct `## Invariants`
    //    BEFORE assuming any callee postconditions (anti-circularity watermark!).
    let callee_args: Vec<(&str, &RustType, &SmtVal)> = callee
        .spec_fn
        .parameters
        .iter()
        .zip(param_types.iter())
        .zip(lowered_args.iter())
        .map(|((p, ty), val)| (p.name.as_str(), ty, val))
        .collect();
    discharge_callee_preconditions(
        ctx,
        &callee,
        &callee_contract_ctx,
        &callee_vars,
        &callee_args,
    )?;

    // Record watermark: all obligations emitted up to here can ONLY see assumptions
    // that existed strictly BEFORE this call's postconditions are assumed.
    let pre_assump_len = ctx.extra_assumptions.len();
    let pre_obl_end = ctx.obligations.len();
    ctx.call_assumption_starts
        .push((pre_obl_end, pre_assump_len));

    // 2. Declare fresh symbolic return value for this call site.
    let call_id = ctx.call_counter;
    ctx.call_counter += 1;
    let ret_val = ret_ty.declare_smt_vars(
        &format!("__call_{call_id}_ret"),
        ctx.overflow,
        &mut ctx.extra_decls,
        &mut ctx.extra_assumptions,
    );

    // 3. Emit congruence axioms with earlier calls to the same pure callee.
    emit_congruence_axioms(
        &ctx.prior_calls,
        &callee.canonical_id,
        &lowered_args,
        &ret_val,
        ctx.overflow,
        &mut ctx.extra_assumptions,
    );
    ctx.prior_calls
        .push((callee.canonical_id.clone(), lowered_args, ret_val.clone()));

    // 4. Assume callee postconditions (`- When ... returns ...`, `- Returns ...`, and
    //    returned struct `## Invariants`), guarded by the active `ctx.path_cond`.
    assume_callee_postconditions(ctx, &callee, &callee_contract_ctx, &callee_vars, &ret_val)?;
    ctx.contract_aux
        .borrow_mut()
        .extend_from(&callee_contract_ctx.contract_aux.borrow());

    Ok(Some(ret_val))
}

fn make_callee_contract_ctx<'a>(
    callee: &ResolvedCallee<'a>,
    empty_imported: &'a ImportedScope,
    parent_ctx: &LowerCtx<'_>,
    callee_vars: &BTreeMap<String, SmtVal>,
    ret_ty: &RustType,
) -> LowerCtx<'a> {
    LowerCtx {
        overflow: callee.spec.limits.overflow,
        panic_mode: callee.spec.limits.panic,
        ptr_bits: parent_ctx.ptr_bits,
        module: callee.module,
        spec: callee.spec,
        imported: empty_imported,
        current_fn: callee.spec_fn.name.clone(),
        constants: callee.constants.clone(),
        env: callee_vars.clone(),
        old_env: callee_vars.clone(),
        ret_type: ret_ty.clone(),
        self_type: None,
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
        from_depth: parent_ctx.from_depth,
        contract_aux: std::cell::RefCell::default(),
    }
}

fn resolve_callee<'a>(
    spec: &'a SpecDocument,
    module: &'a ParsedModule,
    imported: &'a ImportedScope,
    constants: &BTreeMap<String, i128>,
    resolved_path: &str,
    last_name: &str,
) -> Result<Option<ResolvedCallee<'a>>, String> {
    let local_candidate = if !resolved_path.contains("::") {
        Some(resolved_path)
    } else if let Some(rest) = resolved_path.strip_prefix("self::")
        && !rest.contains("::")
    {
        Some(rest)
    } else {
        None
    };

    if let Some(name) = local_candidate
        && let Some(spec_fn) = spec.functions.iter().find(|f| f.name == name)
    {
        let is_proved = is_local_fn_proved(spec_fn, module);
        return Ok(Some(ResolvedCallee {
            canonical_id: format!("__local::{}", spec_fn.name),
            is_same_module: true,
            is_pure: spec.permissions.is_pure(),
            is_proved,
            spec,
            spec_fn,
            module,
            constants: constants.clone(),
        }));
    }

    if let Some((entry, spec_fn)) = imported.resolve_fn(resolved_path)? {
        let is_proved = entry.proved_fns.contains(&spec_fn.name);
        return Ok(Some(ResolvedCallee {
            canonical_id: format!("{}::{}", entry.spec_path.display(), spec_fn.name),
            is_same_module: false,
            is_pure: entry.is_pure,
            is_proved,
            spec: &entry.spec,
            spec_fn,
            module: &entry.module,
            constants: entry.constants.clone(),
        }));
    }

    // Bare imported function name when `resolved_path` differs from `last_name`.
    if resolved_path != last_name
        && let Some((entry, spec_fn)) = imported.resolve_fn(last_name)?
    {
        let is_proved = entry.proved_fns.contains(&spec_fn.name);
        return Ok(Some(ResolvedCallee {
            canonical_id: format!("{}::{}", entry.spec_path.display(), spec_fn.name),
            is_same_module: false,
            is_pure: entry.is_pure,
            is_proved,
            spec: &entry.spec,
            spec_fn,
            module: &entry.module,
            constants: entry.constants.clone(),
        }));
    }

    Ok(None)
}

fn is_local_fn_proved(spec_fn: &SpecFunction, module: &ParsedModule) -> bool {
    if !module.functions.contains_key(&spec_fn.name) {
        return false;
    }
    let has_exec_only = spec_fn.contracts.is_empty()
        && (!spec_fn.scenarios.is_empty()
            || !spec_fn.fuzz.is_empty()
            || !spec_fn.simulate.is_empty());
    !has_exec_only
}

fn validate_callee_soundness(
    ctx: &LowerCtx<'_>,
    callee: &ResolvedCallee<'_>,
    resolved_path: &str,
) -> Result<(), String> {
    if !callee.is_pure {
        return Err(format!(
            "cannot call non-pure function '{resolved_path}' from verified proof (fail-closed)"
        ));
    }
    if !callee.is_proved {
        return Err(format!(
            "cannot call unproved or exec-only function '{resolved_path}' from verified proof (fail-closed)"
        ));
    }
    if callee.is_same_module
        && (callee.spec_fn.name == ctx.current_fn
            || intra_module_reaches(ctx.module, &callee.spec_fn.name, &ctx.current_fn))
    {
        return Err(format!(
            "recursive or mutually recursive call to '{}' is not supported in SMT lowering (fail-closed)",
            callee.spec_fn.name
        ));
    }
    if callee.spec.limits.overflow != ctx.overflow {
        return Err(format!(
            "cannot call '{}' with incompatible overflow mode ({:?} vs caller {:?}; fail-closed)",
            resolved_path, callee.spec.limits.overflow, ctx.overflow
        ));
    }
    if !can_tighten_pointer_width(
        pointer_width_code(ctx.spec.limits.pointer_width),
        pointer_width_code(callee.spec.limits.pointer_width),
    ) {
        return Err(format!(
            "cannot call '{}' with incompatible pointer width ({:?} vs caller {:?}; fail-closed)",
            resolved_path, callee.spec.limits.pointer_width, ctx.spec.limits.pointer_width
        ));
    }
    if ctx.panic_mode == PanicMode::Forbid && callee.spec.limits.panic != PanicMode::Forbid {
        return Err(format!(
            "cannot call '{resolved_path}' with `- Panic: allow` from `- Panic: forbid` caller (fail-closed)"
        ));
    }
    Ok(())
}

fn discharge_callee_preconditions(
    ctx: &mut LowerCtx<'_>,
    callee: &ResolvedCallee<'_>,
    callee_ctx: &LowerCtx<'_>,
    callee_vars: &BTreeMap<String, SmtVal>,
    callee_args: &[(&str, &RustType, &SmtVal)],
) -> Result<(), String> {
    for contract in &callee.spec_fn.contracts {
        if contract.kind != SpecContractKind::Given {
            continue;
        }
        let parsed = parse_contract_expr(&contract.expression)?;
        let mut sub_obls = Vec::new();
        let val = callee_ctx.lower_contract(
            &parsed,
            callee_vars,
            Some(&RustType::Bool),
            &ctx.path_cond,
            &mut sub_obls,
        )?;
        let (ty, smt) = val.as_scalar()?;
        if *ty != RustType::Bool {
            return Err(format!(
                "callee '{}' precondition must evaluate to bool",
                callee.spec_fn.name
            ));
        }
        ctx.obligations.extend(sub_obls);
        push_obligation(
            &mut ctx.obligations,
            &ctx.path_cond,
            format!(
                "precondition of '{}' (`{}`)",
                callee.spec_fn.name, contract.expression
            ),
            smt.to_string(),
        );
    }

    discharge_arg_invariants(
        ctx,
        callee.spec,
        callee_ctx,
        &callee.spec_fn.name,
        callee.is_same_module,
        callee_args,
    )
}

fn assume_callee_postconditions(
    ctx: &mut LowerCtx<'_>,
    callee: &ResolvedCallee<'_>,
    callee_ctx: &LowerCtx<'_>,
    callee_vars: &BTreeMap<String, SmtVal>,
    ret_val: &SmtVal,
) -> Result<(), String> {
    let mut post_vars = callee_vars.clone();
    post_vars.insert("result".to_string(), ret_val.clone());

    let mut deferred: DeferredAssumptions = Vec::new();
    for contract in &callee.spec_fn.contracts {
        match contract.kind {
            SpecContractKind::Given => {}
            SpecContractKind::Returns => {
                let parsed = parse_contract_expr(&contract.expression)?;
                let mut post_obls = Vec::new();
                let val = callee_ctx.lower_contract(
                    &parsed,
                    &post_vars,
                    Some(&RustType::Bool),
                    &ctx.path_cond,
                    &mut post_obls,
                )?;
                let (_, smt) = val.as_scalar()?;
                let assumption = guard_assumption(&ctx.path_cond, smt);
                if post_obls.is_empty() {
                    ctx.extra_assumptions.push(assumption);
                } else {
                    deferred.push((assumption, post_obls));
                }
            }
            SpecContractKind::WhenReturns => {
                let cond_raw = contract.condition.as_deref().unwrap_or("true");
                let parsed_c = parse_contract_expr(cond_raw)?;
                let mut post_obls = Vec::new();
                // `result` is strictly out of scope inside `- When` conditions (`SPEC.md` §6.2).
                let cval = callee_ctx.lower_contract(
                    &parsed_c,
                    callee_vars,
                    Some(&RustType::Bool),
                    &ctx.path_cond,
                    &mut post_obls,
                )?;
                let (_, csmt) = cval.as_scalar()?;
                let full_guard = ctx.and_path(csmt);
                let parsed_p = parse_contract_expr(&contract.expression)?;
                let pval = callee_ctx.lower_contract(
                    &parsed_p,
                    &post_vars,
                    Some(&RustType::Bool),
                    &full_guard,
                    &mut post_obls,
                )?;
                let (_, psmt) = pval.as_scalar()?;
                let assumption = guard_assumption(&full_guard, psmt);
                if post_obls.is_empty() {
                    ctx.extra_assumptions.push(assumption);
                } else {
                    deferred.push((assumption, post_obls));
                }
            }
        }
    }

    // Collect `## Invariants` on returned structs (direct, `Option::Some`, or `Result::Ok`),
    // covering callee invariants (and resolved imported invariants for same-module callees).
    let path_cond = ctx.path_cond.clone();
    let mut inv_assumptions = Vec::new();
    collect_returned_invariants(
        ctx,
        callee.spec,
        callee_ctx,
        ret_val,
        &path_cond,
        &mut inv_assumptions,
        &mut deferred,
    )?;
    ctx.extra_assumptions.extend(inv_assumptions);

    for (assumption, obls) in deferred {
        ctx.obligations.extend(obls);
        ctx.call_assumption_starts
            .push((ctx.obligations.len(), ctx.extra_assumptions.len()));
        ctx.extra_assumptions.push(assumption);
    }
    Ok(())
}
