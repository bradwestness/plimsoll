//! VerifiedMark Core `v0.5` parse-time syntax and spec-strength validators
//! (`SPEC.md` §6.1 `- Unchecked:` / no silent prose, §6.3 quantifier/permutation arity & binders,
//! and §6.5 balanced example-only `bool` coverage).

use std::collections::{BTreeMap, BTreeSet};

use crate::smt::expr::{ContractExpr, parse_contract_expr};
use crate::spec::model::{
    DocumentKind, SpecConstant, SpecContractKind, SpecFunction, SpecInvariant, SpecSequence,
    SpecStateMachine,
};
use crate::spec::syntax::{is_valid_ident, unwrap_backticks};

/// Parses `- Unchecked: <reason>` (`SPEC.md` §6.1 #4).
///
/// Returns `Ok(None)` if `body` is not an `Unchecked` bullet, `Ok(Some(reason))` if valid,
/// or `Err(msg)` if malformed, un-backticked, or empty.
pub fn parse_unchecked_bullet(body: &str) -> Result<Option<String>, String> {
    let is_unchecked = body == "Unchecked"
        || body.starts_with("Unchecked:")
        || body.starts_with("Unchecked ")
        || body.starts_with("Unchecked\t");
    if !is_unchecked {
        return Ok(None);
    }
    let Some(rest) = body.strip_prefix("Unchecked:") else {
        return Err(
            "malformed '- Unchecked:' directive; expected '- Unchecked: `<reason>`'".to_string(),
        );
    };
    let Some(reason) = unwrap_backticks(rest) else {
        return Err(
            "'- Unchecked:' requires a non-empty backtick-delimited reason ('- Unchecked: `<reason>`')"
                .to_string(),
        );
    };
    let trimmed = reason.trim();
    if trimmed.is_empty() {
        return Err("'- Unchecked:' reason must be non-empty".to_string());
    }
    Ok(Some(trimmed.to_string()))
}

/// Applies a `- Unchecked:` bullet onto `func` if present.
///
/// Returns `Ok(true)` if the bullet was consumed as `- Unchecked:`, `Ok(false)` if not an
/// `Unchecked` bullet, or `Err(msg)` on syntax error or duplicate `- Unchecked:`.
pub fn apply_unchecked_bullet(func: &mut SpecFunction, body: &str) -> Result<bool, String> {
    let Some(reason) = parse_unchecked_bullet(body)? else {
        return Ok(false);
    };
    if func.unchecked_reason.is_some() {
        return Err("duplicate '- Unchecked:' directive".to_string());
    }
    func.unchecked_reason = Some(reason);
    Ok(true)
}

/// Validates Core `v0.5` §6.3 primitive arity and binder rules (`forall`, `exists`, `count`,
/// `permutation`) inside a contract or invariant expression string.
pub fn validate_contract_primitives(raw: &str) -> Result<(), String> {
    let Ok(expr) = parse_contract_expr(raw) else {
        return Ok(());
    };
    validate_expr_primitives(&expr)
}

fn validate_expr_primitives(expr: &ContractExpr) -> Result<(), String> {
    match expr {
        ContractExpr::Call { name, args } => {
            match name.as_str() {
                "forall" | "exists" | "count" => {
                    if args.len() != 4 {
                        return Err(format!(
                            "`{name}` requires exactly 4 arguments `{name}(i, lo, hi, body)`, got {}",
                            args.len()
                        ));
                    }
                    let ContractExpr::Ident(var_name) = &args[0] else {
                        return Err(format!(
                            "first argument of `{name}(i, lo, hi, body)` must be a binder identifier"
                        ));
                    };
                    if !is_valid_ident(var_name) || var_name == "result" {
                        return Err(format!(
                            "invalid quantifier binder name '{var_name}' in `{name}`"
                        ));
                    }
                }
                "permutation" if args.len() != 2 => {
                    return Err(format!(
                        "`permutation` requires exactly 2 arguments `permutation(a, b)`, got {}",
                        args.len()
                    ));
                }
                _ => {}
            }
            for arg in args {
                validate_expr_primitives(arg)?;
            }
            Ok(())
        }
        ContractExpr::ByteList(elems) => {
            for elem in elems {
                validate_expr_primitives(elem)?;
            }
            Ok(())
        }
        ContractExpr::Field { base, .. }
        | ContractExpr::Unary { expr: base, .. }
        | ContractExpr::IsVariant { expr: base, .. } => validate_expr_primitives(base),
        ContractExpr::Binary { lhs, rhs, .. } => {
            validate_expr_primitives(lhs)?;
            validate_expr_primitives(rhs)
        }
        ContractExpr::IfThenElse {
            cond,
            then_expr,
            else_expr,
        } => {
            validate_expr_primitives(cond)?;
            validate_expr_primitives(then_expr)?;
            validate_expr_primitives(else_expr)
        }
        ContractExpr::Int(_)
        | ContractExpr::Str(_)
        | ContractExpr::Bytes(_)
        | ContractExpr::Bool(_)
        | ContractExpr::Ident(_) => Ok(()),
    }
}

/// Validates Core `v0.5` document-level rules after parsing all sections:
/// - `- Unchecked:` only allowed on `## Behavior` exports (§6.1)
/// - No silent prose on `## Behavior` exports (§6.1)
/// - Balanced `true`/`false` outcomes on concrete-example-only `bool` `## Behavior` exports (§6.5)
/// - Arity/binder validation of `forall`, `exists`, `count`, and `permutation` (§6.3)
pub fn validate_core05_document(
    doc_kind: Option<DocumentKind>,
    functions: &[SpecFunction],
    invariants: &[SpecInvariant],
    state_machines: &[SpecStateMachine],
    sequences: &[SpecSequence],
    constants: &[SpecConstant],
) -> Vec<(String, usize, Option<String>)> {
    let mut errs = Vec::new();

    for inv in invariants {
        if let Err(msg) = validate_contract_primitives(&inv.expression) {
            errs.push((msg, inv.line, Some(inv.type_name.clone())));
        }
    }
    for f in functions {
        for c in &f.contracts {
            if let Some(cond) = &c.condition
                && let Err(msg) = validate_contract_primitives(cond)
            {
                errs.push((msg, c.line, Some(f.name.clone())));
            }
            if let Err(msg) = validate_contract_primitives(&c.expression) {
                errs.push((msg, c.line, Some(f.name.clone())));
            }
        }
    }

    if doc_kind != Some(DocumentKind::Behavior) {
        for f in functions {
            if f.unchecked_reason.is_some() {
                errs.push((
                    "'- Unchecked:' is only allowed on '## Behavior' exports".to_string(),
                    f.line,
                    Some(f.name.clone()),
                ));
            }
        }
        return errs;
    }

    let diagram_fns = collect_diagram_functions(state_machines, sequences);
    let const_map: BTreeMap<&str, &str> = constants
        .iter()
        .map(|c| (c.name.as_str(), c.raw_value.as_str()))
        .collect();

    for f in functions {
        let has_post = f.contracts.iter().any(|c| {
            matches!(
                c.kind,
                SpecContractKind::Returns | SpecContractKind::WhenReturns
            )
        });
        let has_table_rows = f.examples.as_ref().is_some_and(|t| !t.rows.is_empty());
        let has_cases = !f.cases.is_empty();
        let has_exec = has_table_rows
            || has_cases
            || !f.scenarios.is_empty()
            || !f.fuzz.is_empty()
            || !f.simulate.is_empty();
        let in_diagram = fn_in_diagram(&f.name, &diagram_fns);
        let has_unchecked = f.unchecked_reason.is_some();

        if !has_post && !has_exec && !in_diagram && !has_unchecked {
            errs.push((
                format!(
                    "Behavior export '{}' must declare a postcondition, executable check, diagram, or '- Unchecked: `<reason>`' opt-out",
                    f.name
                ),
                f.line,
                Some(f.name.clone()),
            ));
            continue;
        }

        let is_concrete_only_bool = f.return_type.trim() == "bool"
            && !has_unchecked
            && !has_post
            && f.scenarios.is_empty()
            && f.fuzz.is_empty()
            && f.simulate.is_empty()
            && !in_diagram
            && (has_table_rows || has_cases);

        if is_concrete_only_bool && !bool_examples_balanced(f, &const_map) {
            errs.push((
                format!(
                    "bool-returning Behavior export '{}' verified solely by concrete examples must cover both 'true' and 'false' outcomes",
                    f.name
                ),
                f.line,
                Some(f.name.clone()),
            ));
        }
    }

    errs
}

/// Collects function names referenced by any `State Machine` or `Sequence` diagram.
pub fn collect_diagram_functions(
    state_machines: &[SpecStateMachine],
    sequences: &[SpecSequence],
) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for sm in state_machines {
        if let Some(target) = &sm.target_method {
            names.insert(target.clone());
        }
        if let Some(tc) = &sm.terminal_check {
            names.insert(tc.clone());
        }
    }
    for seq in sequences {
        for fn_name in extract_sequence_called_fns(&seq.mermaid) {
            names.insert(fn_name);
        }
    }
    names
}

/// Returns `true` if `fn_name` (or its unqualified method suffix) appears in `diagram_fns`.
pub fn fn_in_diagram(fn_name: &str, diagram_fns: &BTreeSet<String>) -> bool {
    if diagram_fns.contains(fn_name) {
        return true;
    }
    if let Some((_, method)) = fn_name.rsplit_once("::") {
        return diagram_fns.contains(method);
    }
    false
}

/// Extracts function names called on Mermaid `sequenceDiagram` call arrows (`->>` / `->`).
pub fn extract_sequence_called_fns(mermaid: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in mermaid.lines() {
        let line = raw.trim();
        if line.is_empty()
            || line.starts_with("%%")
            || line.starts_with("participant ")
            || line.starts_with("actor ")
            || line.starts_with("Note ")
            || line.contains("-->>")
            || line.contains("-->")
        {
            continue;
        }
        if !(line.contains("->>") || line.contains("->")) {
            continue;
        }
        let Some((_, rhs)) = line.split_once(':') else {
            continue;
        };
        let call = rhs.trim();
        let Some((head, _)) = call.split_once('(') else {
            continue;
        };
        let callee = head.trim();
        if !callee.is_empty() && callee.split("::").all(is_valid_ident) {
            out.push(callee.to_string());
        }
    }
    out
}

fn bool_examples_balanced(func: &SpecFunction, constants: &BTreeMap<&str, &str>) -> bool {
    let mut saw_true = false;
    let mut saw_false = false;
    let mut record = |raw: &str| {
        let trimmed = raw.trim();
        let unwrapped = unwrap_backticks(trimmed).unwrap_or(trimmed).trim();
        let resolved = constants
            .get(unwrapped)
            .copied()
            .unwrap_or(unwrapped)
            .trim();
        if resolved == "true" {
            saw_true = true;
        } else if resolved == "false" {
            saw_false = true;
        }
    };
    if let Some(table) = &func.examples
        && let Some(ret_col) = table.headers.iter().position(|h| h == "returns")
    {
        for row in &table.rows {
            if let Some(cell) = row.get(ret_col) {
                record(cell);
            }
        }
    }
    for case in &func.cases {
        if let Some(val) = case.bindings.get("returns") {
            record(val);
        }
    }
    saw_true && saw_false
}
