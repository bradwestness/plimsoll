//! Typed AST and validator for VerifiedMark Core §8.5 `#### Simulate` multi-seed blocks.

use std::collections::BTreeSet;

use crate::analyzer::exports::{CollectedFn, ParsedModule};
use crate::limits::is_valid_simulate_bounds;
use crate::runner::literals::{
    expr_mentions_ident, parse_quoted_literal, translate_core_expr_to_rust,
};
use crate::runner::scenario_ast::{GivenStep, HostParamKind, parse_given};
use crate::runner::scenario_call::classify_host_param;
use crate::spec::{SpecFunction, SpecSimulate, SpecSimulateItem};

/// An immutable `let <ident> = <expr>` binding inside a `#### Simulate` block (`SPEC.md` §8.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimulateBinding {
    /// Local binding identifier.
    pub name: String,
    /// Original Markdown initializer text.
    pub raw: String,
    /// Translated Rust initializer expression (with host arguments injected where needed).
    pub rust_expr: String,
}

/// Lexical item inside a validated `#### Simulate` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SimulateItem {
    /// Immutable local `let` binding evaluated once per seed.
    Binding(SimulateBinding),
    /// Boolean property assertion evaluated on each seed.
    Property(SimulateProperty),
}

/// A single validated property inside a `#### Simulate` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimulateProperty {
    /// Original Markdown property text for diagnostics.
    pub raw: String,
    /// Translated Rust expression (with host arguments injected where needed).
    pub rust_expr: String,
    /// Optional split `(lhs_expr, op, rhs_expr)` when the top-level expression is a comparison,
    /// allowing exact return-value capture during the first-seed replay determinism check.
    pub comparison: Option<(String, String, String)>,
}

/// Complete validated `#### Simulate` block ready for Stage 9 harness codegen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSimulate {
    /// Enclosing `###` function name.
    pub owner_fn: String,
    /// 1-based line number of the enclosing function.
    pub line: usize,
    /// 0-based index of this simulate block under `owner_fn`.
    pub block_index: usize,
    /// Number of sequential seeds (`1..=10_000`).
    pub seeds: u32,
    /// Starting seed (`seed_start >= 0`, `seed_start + seeds - 1 <= i64::MAX`).
    pub seed_start: u64,
    /// Validated `- Given` virtual host pre-state clauses applied before each seed.
    pub given: Vec<GivenStep>,
    /// Validated lexical sequence of `let` bindings and property assertions evaluated on each seed.
    pub items: Vec<SimulateItem>,
    /// Validated property assertions evaluated on each seed.
    pub properties: Vec<SimulateProperty>,
}

/// Parses and validates a `#### Simulate` block against `module` and `host_traits`.
pub fn parse_simulate_block(
    spec_fn: &SpecFunction,
    sim: &SpecSimulate,
    block_index: usize,
    module: &ParsedModule,
    host_traits: &BTreeSet<String>,
) -> Result<ParsedSimulate, String> {
    if !is_valid_simulate_bounds(u64::from(sim.seeds), sim.seed_start) {
        return Err(format!(
            "Simulate bounds (seeds={}, seed_start={}) for '{}' are out of valid range",
            sim.seeds, sim.seed_start, spec_fn.name
        ));
    }
    if sim.properties.is_empty() {
        return Err(format!(
            "Simulate block for '{}' must declare at least one property",
            spec_fn.name
        ));
    }

    let mut given = Vec::with_capacity(sim.given.len());
    for (idx, raw_g) in sim.given.iter().enumerate() {
        let step = parse_given(raw_g.trim())
            .map_err(|e| format!("Simulate Given #{} for '{}': {e}", idx + 1, spec_fn.name))?;
        if matches!(step, GivenStep::Seed { .. }) {
            return Err(format!(
                "Simulate Given for '{}' must not declare 'seed = ...'",
                spec_fn.name
            ));
        }
        given.push(step);
    }

    let raw_items: Vec<SpecSimulateItem> = if sim.items.is_empty() {
        let mut combined = Vec::with_capacity(sim.bindings.len() + sim.properties.len());
        for b in &sim.bindings {
            combined.push(SpecSimulateItem::Binding(b.clone()));
        }
        for p in &sim.properties {
            combined.push(SpecSimulateItem::Property(p.clone()));
        }
        combined
    } else {
        sim.items.clone()
    };

    let mut items = Vec::with_capacity(raw_items.len());
    let mut properties = Vec::with_capacity(sim.properties.len());
    for item in raw_items {
        match item {
            SpecSimulateItem::Binding(b) => {
                if expr_mentions_ident(&b.expression, "result") {
                    return Err(format!(
                        "Simulate binding '{}' for '{}' must not reference reserved identifier 'result'",
                        b.name, spec_fn.name
                    ));
                }
                let translated = translate_core_expr_to_rust(&b.expression)?;
                let injected = inject_host_args_in_expr(&translated, module, host_traits)?;
                syn::parse_str::<syn::Expr>(&injected).map_err(|err| {
                    format!(
                        "invalid Simulate binding 'let {} = {}' (lowered '{injected}'): {err}",
                        b.name, b.expression
                    )
                })?;
                items.push(SimulateItem::Binding(SimulateBinding {
                    name: b.name,
                    raw: b.expression,
                    rust_expr: injected,
                }));
            }
            SpecSimulateItem::Property(raw_prop) => {
                if expr_mentions_ident(&raw_prop, "result") {
                    return Err(format!(
                        "Simulate property '{raw_prop}' for '{}' should call the target function explicitly",
                        spec_fn.name
                    ));
                }
                let translated = translate_core_expr_to_rust(&raw_prop)?;
                let injected = inject_host_args_in_expr(&translated, module, host_traits)?;
                let parsed_expr = syn::parse_str::<syn::Expr>(&injected).map_err(|err| {
                    format!("invalid Simulate property '{raw_prop}' (lowered '{injected}'): {err}")
                })?;
                let comparison = split_top_level_comparison(&injected, &parsed_expr);
                let prop = SimulateProperty {
                    raw: raw_prop,
                    rust_expr: injected,
                    comparison,
                };
                properties.push(prop.clone());
                items.push(SimulateItem::Property(prop));
            }
        }
    }

    Ok(ParsedSimulate {
        owner_fn: spec_fn.name.clone(),
        line: spec_fn.line,
        block_index,
        seeds: sim.seeds,
        seed_start: sim.seed_start,
        given,
        items,
        properties,
    })
}

fn inject_host_args_in_expr(
    rust_expr: &str,
    module: &ParsedModule,
    host_traits: &BTreeSet<String>,
) -> Result<String, String> {
    let bytes = rust_expr.as_bytes();
    let mut out = String::with_capacity(rust_expr.len() + 32);
    let mut i = 0usize;
    while i < bytes.len() {
        let rest = &rust_expr[i..];
        if (rest.starts_with("b\"")
            || rest.starts_with("b'")
            || bytes[i] == b'"'
            || bytes[i] == b'\'')
            && let Ok((_, _, after)) = parse_quoted_literal(rest)
        {
            let consumed = rust_expr.len() - after.len();
            out.push_str(&rust_expr[i..consumed]);
            i = consumed;
            continue;
        }
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = &rust_expr[start..i];
            let prev = rust_expr[..start].trim_end();
            let after_ws = &rust_expr[i..];
            let ws_len = after_ws.len() - after_ws.trim_start().len();
            if !prev.ends_with('.')
                && after_ws[ws_len..].starts_with('(')
                && let Some(impl_fn) = module.functions.get(ident)
                && let Some(host_expr) = host_arg_expr_for_fn(impl_fn, host_traits)
            {
                let open_idx = i + ws_len;
                if let Some(close_idx) = find_matching_paren(rust_expr, open_idx) {
                    let inner = rust_expr[open_idx + 1..close_idx].trim();
                    let arg_count = count_top_level_args(inner);
                    let total_params = impl_fn.sig.inputs.len();
                    let inner_rewritten = inject_host_args_in_expr(inner, module, host_traits)?;
                    out.push_str(ident);
                    out.push('(');
                    if arg_count + 1 == total_params {
                        out.push_str(host_expr);
                        if !inner_rewritten.is_empty() {
                            out.push_str(", ");
                            out.push_str(&inner_rewritten);
                        }
                    } else if arg_count == total_params && first_arg_is_host(&inner_rewritten) {
                        out.push_str(host_expr);
                        if let Some((_, tail)) = inner_rewritten.split_once(',') {
                            out.push(',');
                            out.push_str(tail);
                        }
                    } else {
                        out.push_str(&inner_rewritten);
                    }
                    out.push(')');
                    i = close_idx + 1;
                    continue;
                }
            }
            out.push_str(ident);
            continue;
        }
        let ch = rest.chars().next().ok_or("unexpected end of expression")?;
        out.push(ch);
        i += ch.len_utf8();
    }
    Ok(out)
}

fn host_arg_expr_for_fn(
    impl_fn: &CollectedFn,
    host_traits: &BTreeSet<String>,
) -> Option<&'static str> {
    let first = impl_fn.sig.inputs.first()?;
    let (is_mut, kind) = classify_host_param(first, &impl_fn.sig.generics, host_traits)?;
    Some(match (is_mut, kind) {
        (true, HostParamKind::SimHost) => "&mut __host",
        (false, HostParamKind::SimHost) => "&__host",
        (true, HostParamKind::LocalTrait) => "&mut __PlimsollHostRef(&mut __host)",
        (false, HostParamKind::LocalTrait) => "&__PlimsollHostRef(&mut __host)",
    })
}

fn first_arg_is_host(inner: &str) -> bool {
    let first = inner.split(',').next().map_or("", str::trim);
    first == "host"
}

fn find_matching_paren(src: &str, open_idx: usize) -> Option<usize> {
    let bytes = src.as_bytes();
    let mut depth = 0usize;
    let mut i = open_idx;
    while i < bytes.len() {
        let rest = &src[i..];
        if (rest.starts_with("b\"")
            || rest.starts_with("b'")
            || bytes[i] == b'"'
            || bytes[i] == b'\'')
            && let Ok((_, _, after)) = parse_quoted_literal(rest)
        {
            i = src.len() - after.len();
            continue;
        }
        match bytes[i] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn count_top_level_args(inner: &str) -> usize {
    if inner.trim().is_empty() {
        return 0;
    }
    let bytes = inner.as_bytes();
    let mut count = 1usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let rest = &inner[i..];
        if (rest.starts_with("b\"")
            || rest.starts_with("b'")
            || bytes[i] == b'"'
            || bytes[i] == b'\'')
            && let Ok((_, _, after)) = parse_quoted_literal(rest)
        {
            i = inner.len() - after.len();
            continue;
        }
        match bytes[i] {
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b'{' => brace += 1,
            b'}' => brace = brace.saturating_sub(1),
            b',' if paren == 0 && bracket == 0 && brace == 0 => count += 1,
            _ => {}
        }
        i += 1;
    }
    count
}

fn split_top_level_comparison(src: &str, parsed: &syn::Expr) -> Option<(String, String, String)> {
    let syn::Expr::Binary(bin) = parsed else {
        return None;
    };
    let op = match bin.op {
        syn::BinOp::Eq(_) => "==",
        syn::BinOp::Ne(_) => "!=",
        syn::BinOp::Lt(_) => "<",
        syn::BinOp::Le(_) => "<=",
        syn::BinOp::Gt(_) => ">",
        syn::BinOp::Ge(_) => ">=",
        _ => return None,
    };
    // Find the matching top-level operator occurrence in `src`.
    let bytes = src.as_bytes();
    let op_bytes = op.as_bytes();
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut i = 0usize;
    while i + op_bytes.len() <= bytes.len() {
        let rest = &src[i..];
        if (rest.starts_with("b\"")
            || rest.starts_with("b'")
            || bytes[i] == b'"'
            || bytes[i] == b'\'')
            && let Ok((_, _, after)) = parse_quoted_literal(rest)
        {
            i = src.len() - after.len();
            continue;
        }
        match bytes[i] {
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b'{' => brace += 1,
            b'}' => brace = brace.saturating_sub(1),
            _ if paren == 0
                && bracket == 0
                && brace == 0
                && &bytes[i..i + op_bytes.len()] == op_bytes =>
            {
                // Avoid matching `<` inside `<=` or `>` inside `>=` or `==` inside `!=`.
                let next_is_eq = bytes.get(i + op_bytes.len()) == Some(&b'=');
                let prev_is_bang = i > 0 && bytes[i - 1] == b'!';
                if (op == "<" || op == ">") && next_is_eq {
                    i += 2;
                    continue;
                }
                if op == "==" && prev_is_bang {
                    i += 1;
                    continue;
                }
                let lhs = src[..i].trim().to_string();
                let rhs = src[i + op_bytes.len()..].trim().to_string();
                if syn::parse_str::<syn::Expr>(&lhs).is_ok()
                    && syn::parse_str::<syn::Expr>(&rhs).is_ok()
                {
                    return Some((lhs, op.to_string(), rhs));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}
