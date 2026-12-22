//! Struct `## Invariants` lowering, overflow-mode checks, and cross-module provenance resolution.

use std::collections::{BTreeMap, BTreeSet};

use crate::smt::expr::parse_contract_expr;
use crate::smt::lower::LowerCtx;
use crate::smt::ops::push_obligation;
use crate::smt::registry::{ImportedScope, VerifiedModuleEntry};
use crate::smt::types::{RustType, SmtVal};
use crate::smt::verify::lower_bool_contract;
use crate::spec::{OverflowMode, SpecDocument};

/// Type alias for deferred postcondition/invariant assumptions paired with their soundness obligations.
pub(crate) type DeferredAssumptions = Vec<(String, Vec<(String, String)>)>;

/// Verifies that an imported struct invariant's defining module matches the caller's overflow mode.
pub(crate) fn check_imported_invariant_overflow(
    mod_key: &str,
    type_name: &str,
    entry_overflow: OverflowMode,
    caller_overflow: OverflowMode,
) -> Result<(), String> {
    if entry_overflow != caller_overflow {
        return Err(format!(
            "imported invariant on '{type_name}' from '{mod_key}' uses incompatible overflow mode ({entry_overflow:?} vs {caller_overflow:?}; fail-closed)"
        ));
    }
    Ok(())
}

/// Target specification for an exit return-value struct invariant check.
#[derive(Clone, Copy)]
pub(crate) struct ReturnInvariantTarget<'a> {
    /// Struct type name in the invariant's defining module.
    pub type_name: &'a str,
    /// Raw boolean contract expression for the invariant.
    pub expr: &'a str,
    /// `Some((caller_overflow, mod_key))` for imported invariants; `None` for caller-local ones.
    pub imported: Option<(OverflowMode, &'a str)>,
}

/// Returns `true` when `name` in the caller scope resolves to `(mod_key, type_name)`.
pub(crate) fn matches_imported_type(
    imported: &ImportedScope,
    name: &str,
    mod_key: &str,
    type_name: &str,
) -> bool {
    resolve_imported_type_origin(imported, name) == Some((mod_key, type_name))
}

/// Pushes exit struct invariants on direct `Struct`, `Option::Some(Struct)`, and `Result::Ok(Struct)`
/// return values using `eval_ctx` (the struct's defining module context) and `expected_ty` (the
/// declared caller-scope return type, preserving module provenance).
pub(crate) fn push_return_invariant_with_ctx(
    eval_ctx: &LowerCtx<'_>,
    obligations: &mut Vec<(String, String)>,
    val: &SmtVal,
    expected_ty: &RustType,
    target: ReturnInvariantTarget<'_>,
    guard: &str,
) -> Result<(), String> {
    match (val, expected_ty) {
        (
            SmtVal::Struct { fields, .. },
            RustType::Struct {
                name: expected_name,
                ..
            },
        ) => {
            let matched = match target.imported {
                Some((_, mod_key)) => matches_imported_type(
                    eval_ctx.imported,
                    expected_name,
                    mod_key,
                    target.type_name,
                ),
                None => expected_name == target.type_name,
            };
            if !matched {
                return Ok(());
            }
            if let Some((caller_overflow, mod_key)) = target.imported {
                check_imported_invariant_overflow(
                    mod_key,
                    target.type_name,
                    eval_ctx.overflow,
                    caller_overflow,
                )?;
            }
            let mut inv_obls = Vec::new();
            let smt = lower_bool_contract(eval_ctx, target.expr, fields, guard, &mut inv_obls)?;
            obligations.extend(inv_obls);
            let guarded = if guard == "true" {
                smt
            } else {
                format!("(=> {guard} {smt})")
            };
            obligations.push((
                format!("exit invariant '{}' on return value", target.type_name),
                guarded,
            ));
            Ok(())
        }
        (SmtVal::Option { is_some, value, .. }, RustType::Option(inner_ty)) => {
            let sub = if guard == "true" {
                is_some.clone()
            } else {
                format!("(and {guard} {is_some})")
            };
            push_return_invariant_with_ctx(eval_ctx, obligations, value, inner_ty, target, &sub)
        }
        (SmtVal::Result { is_ok, ok, .. }, RustType::Result(ok_ty, _)) => {
            let sub = if guard == "true" {
                is_ok.clone()
            } else {
                format!("(and {guard} {is_ok})")
            };
            push_return_invariant_with_ctx(eval_ctx, obligations, ok, ok_ty, target, &sub)
        }
        _ => Ok(()),
    }
}

/// Pushes exit `## Invariants` obligations for imported structs on `&mut` parameters and the
/// return value, matching strictly by module provenance and failing closed on overflow mismatch.
pub(crate) fn push_imported_exit_invariants(
    ctx: &mut LowerCtx<'_>,
    mut_params: &[String],
    post_env: &BTreeMap<String, SmtVal>,
    result_val: &SmtVal,
    ret_type: &RustType,
) -> Result<(), (String, String)> {
    let imported = ctx.imported;
    for (mod_key, type_name, expr) in &imported.imported_invariants {
        let Some(entry) = imported.modules.get(mod_key) else {
            continue;
        };
        let entry_ctx = make_entry_contract_ctx(ctx, entry);
        for pname in mut_params {
            if let Some(SmtVal::Struct { name, fields }) = post_env.get(pname) {
                let declared = match ctx.old_env.get(pname) {
                    Some(SmtVal::Struct { name: decl, .. }) => decl.as_str(),
                    _ => name.as_str(),
                };
                if !matches_imported_type(imported, declared, mod_key, type_name) {
                    continue;
                }
                check_imported_invariant_overflow(
                    mod_key,
                    type_name,
                    entry.spec.limits.overflow,
                    ctx.overflow,
                )
                .map_err(|msg| (type_name.clone(), msg))?;
                let mut inv_obls = Vec::new();
                let smt = lower_bool_contract(&entry_ctx, expr, fields, "true", &mut inv_obls)
                    .map_err(|msg| (type_name.clone(), msg))?;
                ctx.obligations.extend(inv_obls);
                ctx.obligations.push((
                    format!("exit imported invariant '{type_name}' on &mut {pname}"),
                    smt,
                ));
            }
        }
        let target = ReturnInvariantTarget {
            type_name,
            expr,
            imported: Some((ctx.overflow, mod_key.as_str())),
        };
        push_return_invariant_with_ctx(
            &entry_ctx,
            &mut ctx.obligations,
            result_val,
            ret_type,
            target,
            "true",
        )
        .map_err(|msg| (type_name.clone(), msg))?;
    }
    Ok(())
}

/// Constructs a contract-evaluation [`LowerCtx`] scoped to an imported verified module's
/// types, spec, and constants.
pub(crate) fn make_entry_contract_ctx<'a>(
    caller: &LowerCtx<'a>,
    entry: &'a VerifiedModuleEntry,
) -> LowerCtx<'a> {
    LowerCtx {
        overflow: entry.spec.limits.overflow,
        panic_mode: entry.spec.limits.panic,
        ptr_bits: caller.ptr_bits,
        module: &entry.module,
        spec: &entry.spec,
        imported: caller.imported,
        current_fn: caller.current_fn.clone(),
        constants: entry.constants.clone(),
        env: BTreeMap::new(),
        old_env: BTreeMap::new(),
        ret_type: RustType::Bool,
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
        from_depth: 0,
        contract_aux: std::cell::RefCell::default(),
    }
}

/// Collects entry `## Invariants` assumptions from imported modules for matching parameters,
/// failing closed on incompatible overflow modes.
pub(crate) fn collect_imported_entry_invariants(
    ctx: &LowerCtx<'_>,
    assumptions: &mut Vec<String>,
    deferred: &mut DeferredAssumptions,
) -> Result<(), (String, String)> {
    for (mod_key, type_name, expr) in &ctx.imported.imported_invariants {
        let Some(entry) = ctx.imported.modules.get(mod_key) else {
            continue;
        };
        let entry_ctx = make_entry_contract_ctx(ctx, entry);
        for (pname, pval) in &ctx.old_env {
            if let SmtVal::Struct { name, fields } = pval
                && matches_imported_type(ctx.imported, name, mod_key, type_name)
            {
                check_imported_invariant_overflow(
                    mod_key,
                    type_name,
                    entry.spec.limits.overflow,
                    ctx.overflow,
                )
                .map_err(|msg| (type_name.clone(), msg))?;
                let mut pre_obls = Vec::new();
                let smt = lower_bool_contract(&entry_ctx, expr, fields, "true", &mut pre_obls)
                    .map_err(|msg| {
                        (
                            type_name.clone(),
                            format!("imported invariant on '{pname}': {msg}"),
                        )
                    })?;
                if pre_obls.is_empty() {
                    assumptions.push(smt);
                } else {
                    deferred.push((smt, pre_obls));
                }
            }
        }
        ctx.contract_aux
            .borrow_mut()
            .extend_from(&entry_ctx.contract_aux.borrow());
    }
    Ok(())
}

/// Resolves a struct type name in a caller scope to its canonical `(mod_key, original_type_name)`
/// when it was explicitly imported or module-qualified.
pub(crate) fn resolve_imported_type_origin<'a>(
    imported: &'a ImportedScope,
    name: &'a str,
) -> Option<(&'a str, &'a str)> {
    if let Some((prefix, orig)) = name.rsplit_once("::") {
        let mod_key = imported
            .mod_aliases
            .get(prefix)
            .map_or(prefix, String::as_str);
        return Some((mod_key, orig));
    }
    imported
        .item_aliases
        .get(name)
        .map(|(mod_key, orig)| (mod_key.as_str(), orig.as_str()))
}

/// Collects `## Invariants` assumptions for returned structs (direct, `Option::Some`, `Result::Ok`).
///
/// Cross-module calls assume only `callee_spec.invariants` (never unproved caller-local or
/// name-colliding imported invariants). Same-module calls also assume invariants from the
/// resolved defining module of an explicitly imported or qualified struct (`SPEC.md` §5.3 #4).
pub(crate) fn collect_returned_invariants(
    ctx: &LowerCtx<'_>,
    callee_spec: &SpecDocument,
    callee_ctx: &LowerCtx<'_>,
    val: &SmtVal,
    guard: &str,
    immediate: &mut Vec<String>,
    deferred: &mut DeferredAssumptions,
) -> Result<(), String> {
    match val {
        SmtVal::Struct { name, fields } => {
            let mut seen = BTreeSet::new();
            for inv in &callee_spec.invariants {
                if inv.type_name == *name
                    && seen.insert((inv.type_name.as_str(), inv.expression.as_str()))
                {
                    record_invariant_assumption(
                        callee_ctx,
                        &inv.expression,
                        fields,
                        guard,
                        immediate,
                        deferred,
                    )?;
                }
            }
            if std::ptr::eq(callee_spec, ctx.spec)
                && let Some((target_mod, target_type)) =
                    resolve_imported_type_origin(ctx.imported, name)
            {
                for (mod_key, type_name, expr) in &ctx.imported.imported_invariants {
                    if mod_key == target_mod
                        && type_name == target_type
                        && seen.insert((type_name.as_str(), expr.as_str()))
                        && let Some(entry) = ctx.imported.modules.get(mod_key)
                    {
                        check_imported_invariant_overflow(
                            mod_key,
                            type_name,
                            entry.spec.limits.overflow,
                            ctx.overflow,
                        )?;
                        let entry_ctx = make_entry_contract_ctx(ctx, entry);
                        record_invariant_assumption(
                            &entry_ctx, expr, fields, guard, immediate, deferred,
                        )?;
                    }
                }
            }
            Ok(())
        }
        SmtVal::Option { is_some, value, .. } => {
            let sub_guard = crate::smt::ops::conjoin_guard(guard, is_some);
            collect_returned_invariants(
                ctx,
                callee_spec,
                callee_ctx,
                value,
                &sub_guard,
                immediate,
                deferred,
            )
        }
        SmtVal::Result { is_ok, ok, .. } => {
            let sub_guard = crate::smt::ops::conjoin_guard(guard, is_ok);
            collect_returned_invariants(
                ctx,
                callee_spec,
                callee_ctx,
                ok,
                &sub_guard,
                immediate,
                deferred,
            )
        }
        _ => Ok(()),
    }
}

/// Discharges callee struct `## Invariants` on call-site arguments using each parameter's
/// callee-resolved type name (and provenance-matched imported invariants for same-module calls).
pub(crate) fn discharge_arg_invariants(
    ctx: &mut LowerCtx<'_>,
    callee_spec: &SpecDocument,
    callee_ctx: &LowerCtx<'_>,
    callee_name: &str,
    is_same_module: bool,
    callee_args: &[(&str, &RustType, &SmtVal)],
) -> Result<(), String> {
    let imported = ctx.imported;
    for &(pname, param_ty, pval) in callee_args {
        let (
            RustType::Struct {
                name: param_struct, ..
            },
            SmtVal::Struct { fields, .. },
        ) = (param_ty, pval)
        else {
            continue;
        };
        let mut seen = BTreeSet::new();
        for inv in &callee_spec.invariants {
            if inv.type_name == *param_struct
                && seen.insert((inv.type_name.as_str(), inv.expression.as_str()))
            {
                let label = format!(
                    "invariant '{}' on argument '{pname}' of '{callee_name}'",
                    inv.type_name
                );
                push_arg_invariant(
                    callee_ctx,
                    &inv.expression,
                    fields,
                    &ctx.path_cond,
                    label,
                    &mut ctx.obligations,
                )?;
            }
        }
        if is_same_module
            && let Some((target_mod, target_type)) =
                resolve_imported_type_origin(imported, param_struct)
        {
            for (mod_key, type_name, expr) in &imported.imported_invariants {
                if mod_key == target_mod
                    && type_name == target_type
                    && seen.insert((type_name.as_str(), expr.as_str()))
                    && let Some(entry) = imported.modules.get(mod_key)
                {
                    check_imported_invariant_overflow(
                        mod_key,
                        type_name,
                        entry.spec.limits.overflow,
                        ctx.overflow,
                    )?;
                    let entry_ctx = make_entry_contract_ctx(ctx, entry);
                    let label =
                        format!("invariant '{type_name}' on argument '{pname}' of '{callee_name}'");
                    push_arg_invariant(
                        &entry_ctx,
                        expr,
                        fields,
                        &ctx.path_cond,
                        label,
                        &mut ctx.obligations,
                    )?;
                }
            }
        }
    }
    Ok(())
}

fn push_arg_invariant(
    eval_ctx: &LowerCtx<'_>,
    expr: &str,
    fields: &BTreeMap<String, SmtVal>,
    path_cond: &str,
    label: String,
    obligations: &mut Vec<(String, String)>,
) -> Result<(), String> {
    let parsed = parse_contract_expr(expr)?;
    let mut sub_obls = Vec::new();
    let val = eval_ctx.lower_contract(
        &parsed,
        fields,
        Some(&RustType::Bool),
        path_cond,
        &mut sub_obls,
    )?;
    let (_, smt) = val.as_scalar()?;
    obligations.extend(sub_obls);
    push_obligation(obligations, path_cond, label, smt.to_string());
    Ok(())
}

fn record_invariant_assumption(
    eval_ctx: &LowerCtx<'_>,
    expr: &str,
    fields: &BTreeMap<String, SmtVal>,
    guard: &str,
    immediate: &mut Vec<String>,
    deferred: &mut DeferredAssumptions,
) -> Result<(), String> {
    let parsed = crate::smt::expr::parse_contract_expr(expr)?;
    let mut obls = Vec::new();
    let ival = eval_ctx.lower_contract(&parsed, fields, Some(&RustType::Bool), guard, &mut obls)?;
    let (_, smt) = ival.as_scalar()?;
    let assumption = crate::smt::ops::guard_assumption(guard, smt);
    if obls.is_empty() {
        immediate.push(assumption);
    } else {
        deferred.push((assumption, obls));
    }
    Ok(())
}
