//! `- When` invocation parsing, host-injection resolution, and argument coercion for Stage 8.

use std::collections::BTreeSet;

use syn::{FnArg, ReturnType, Type};

use crate::analyzer::exports::{CollectedFn, ParsedModule, type_to_compact_string};
use crate::runner::literals::{
    emit_byte_slice_expr, emit_str_expr, parse_quoted_literal, translate_core_expr_to_rust,
    validate_duration_literal,
};
use crate::runner::scenario_ast::{HostInjection, HostParamKind, WhenStep};

/// Parses a `- When` clause (`advance_clock(...)` or `<fn>(arg1, ...)`).
pub fn parse_when(
    expr: &str,
    module: &ParsedModule,
    host_traits: &BTreeSet<String>,
) -> Result<WhenStep, String> {
    let open = expr
        .find('(')
        .ok_or_else(|| format!("expected function call '<fn>(...)' in When clause '{expr}'"))?;
    if !expr.ends_with(')') {
        return Err(format!("missing closing ')' in When clause '{expr}'"));
    }
    let callee = expr[..open].trim();
    let args_raw = expr[open + 1..expr.len() - 1].trim();
    if callee == "advance_clock" {
        let duration = validate_duration_literal(args_raw)?;
        return Ok(WhenStep::AdvanceClock { duration });
    }
    let Some(impl_fn) = module.functions.get(callee) else {
        return Err(format!("When callee '{callee}' not found in module"));
    };
    if !impl_fn.is_pub {
        return Err(format!("When callee '{callee}' must be `pub`"));
    }
    let raw_args = split_call_args(args_raw)?;
    let (inject_host, arg_offset) = resolve_host_injection(impl_fn, &raw_args, host_traits)?;
    let param_types = extract_param_types(impl_fn);
    let param_names = extract_param_names(impl_fn);
    let mut emitted_args = Vec::new();
    let mut emitted_param_names = Vec::new();
    for (idx, raw_arg) in raw_args.iter().enumerate() {
        if idx == 0
            && matches!(
                inject_host,
                HostInjection::ReplaceFirstMutRef(_) | HostInjection::ReplaceFirstSharedRef(_)
            )
        {
            continue;
        }
        let param_idx = idx + arg_offset;
        let param_ty = param_types.get(param_idx).map_or("", String::as_str);
        emitted_args.push(coerce_arg_expr(raw_arg, param_ty)?);
        if let Some(name) = param_names.get(param_idx) {
            emitted_param_names.push(name.clone());
        }
    }
    let return_type = match &impl_fn.sig.output {
        ReturnType::Default => "()".to_string(),
        ReturnType::Type(_, ty) => type_to_compact_string(ty),
    };
    Ok(WhenStep::Call {
        callee: callee.to_string(),
        inject_host,
        args: emitted_args,
        param_names: emitted_param_names,
        given_checks: Vec::new(),
        return_type,
    })
}

fn resolve_host_injection(
    impl_fn: &CollectedFn,
    raw_args: &[String],
    host_traits: &BTreeSet<String>,
) -> Result<(HostInjection, usize), String> {
    let total_params = impl_fn.sig.inputs.len();
    let first_host_ref = impl_fn
        .sig
        .inputs
        .first()
        .and_then(|arg| classify_host_param(arg, &impl_fn.sig.generics, host_traits));
    if let Some((is_mut, kind)) = first_host_ref {
        if raw_args.len() + 1 == total_params {
            return Ok((
                if is_mut {
                    HostInjection::PrependMutRef(kind)
                } else {
                    HostInjection::PrependSharedRef(kind)
                },
                1,
            ));
        }
        if raw_args.len() == total_params && raw_args.first().is_some_and(|a| a.trim() == "host") {
            return Ok((
                if is_mut {
                    HostInjection::ReplaceFirstMutRef(kind)
                } else {
                    HostInjection::ReplaceFirstSharedRef(kind)
                },
                0,
            ));
        }
    }
    if raw_args.len() == total_params {
        return Ok((HostInjection::None, 0));
    }
    Err(format!(
        "callee '{}' expects {} argument(s), got {}",
        impl_fn.sig.ident,
        total_params,
        raw_args.len()
    ))
}

pub(crate) fn classify_host_param(
    arg: &FnArg,
    generics: &syn::Generics,
    host_traits: &BTreeSet<String>,
) -> Option<(bool, HostParamKind)> {
    let FnArg::Typed(pt) = arg else {
        return None;
    };
    let Type::Reference(tr) = &*pt.ty else {
        return None;
    };
    let is_mut = tr.mutability.is_some();
    match &*tr.elem {
        Type::Path(tp) => {
            let last = tp.path.segments.last()?.ident.to_string();
            if last == "SimHost" {
                return Some((is_mut, HostParamKind::SimHost));
            }
            if generic_param_has_host_bound(&last, generics, host_traits) {
                return Some((is_mut, HostParamKind::LocalTrait));
            }
            None
        }
        Type::ImplTrait(it) => bounds_mention_host(&it.bounds, host_traits)
            .then_some((is_mut, HostParamKind::LocalTrait)),
        Type::TraitObject(to) => bounds_mention_host(&to.bounds, host_traits)
            .then_some((is_mut, HostParamKind::LocalTrait)),
        _ => None,
    }
}

fn generic_param_has_host_bound(
    param_ident: &str,
    generics: &syn::Generics,
    host_traits: &BTreeSet<String>,
) -> bool {
    for gp in &generics.params {
        if let syn::GenericParam::Type(tp) = gp
            && tp.ident == param_ident
            && bounds_mention_host(&tp.bounds, host_traits)
        {
            return true;
        }
    }
    if let Some(wc) = &generics.where_clause {
        for pred in &wc.predicates {
            if let syn::WherePredicate::Type(pt) = pred
                && type_to_compact_string(&pt.bounded_ty) == param_ident
                && bounds_mention_host(&pt.bounds, host_traits)
            {
                return true;
            }
        }
    }
    false
}

fn bounds_mention_host(
    bounds: &syn::punctuated::Punctuated<syn::TypeParamBound, syn::Token![+]>,
    host_traits: &BTreeSet<String>,
) -> bool {
    bounds.iter().any(|b| {
        if let syn::TypeParamBound::Trait(tb) = b
            && let Some(last) = tb.path.segments.last()
        {
            return host_traits.contains(&last.ident.to_string());
        }
        false
    })
}

fn extract_param_types(impl_fn: &CollectedFn) -> Vec<String> {
    impl_fn
        .sig
        .inputs
        .iter()
        .map(|arg| match arg {
            FnArg::Receiver(_) => "self".to_string(),
            FnArg::Typed(pt) => type_to_compact_string(&pt.ty),
        })
        .collect()
}

fn extract_param_names(impl_fn: &CollectedFn) -> Vec<String> {
    impl_fn
        .sig
        .inputs
        .iter()
        .map(|arg| match arg {
            FnArg::Receiver(_) => "self".to_string(),
            FnArg::Typed(pt) => match pt.pat.as_ref() {
                syn::Pat::Ident(pi) => pi.ident.to_string(),
                _ => "_".to_string(),
            },
        })
        .collect()
}

fn coerce_arg_expr(raw: &str, param_ty: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if let Ok((bytes, is_bytes, rest)) = parse_quoted_literal(trimmed)
        && rest.trim().is_empty()
    {
        return match param_ty {
            "String" if !is_bytes => {
                let s = String::from_utf8(bytes)
                    .map_err(|_| "string argument is not valid UTF-8".to_string())?;
                Ok(format!("String::from({})", emit_str_expr(&s)))
            }
            "&str" if !is_bytes => {
                let s = String::from_utf8(bytes)
                    .map_err(|_| "string argument is not valid UTF-8".to_string())?;
                Ok(emit_str_expr(&s))
            }
            "&[u8]" => Ok(emit_byte_slice_expr(&bytes)),
            "Vec<u8>" => Ok(format!("{}.to_vec()", emit_byte_slice_expr(&bytes))),
            _ if is_bytes => Ok(emit_byte_slice_expr(&bytes)),
            _ => {
                let s = String::from_utf8(bytes)
                    .map_err(|_| "string argument is not valid UTF-8".to_string())?;
                Ok(emit_str_expr(&s))
            }
        };
    }
    let rust = translate_core_expr_to_rust(trimmed)?;
    if trimmed.starts_with('[') && syn::parse_str::<syn::ExprArray>(&rust).is_ok() {
        if param_ty.starts_with("&[") {
            return Ok(format!("&{rust}"));
        }
        if param_ty.starts_with("Vec<") {
            return Ok(format!("::std::vec::Vec::from({rust})"));
        }
    }
    Ok(rust)
}

fn split_call_args(raw: &str) -> Result<Vec<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut depth_paren = 0usize;
    let mut depth_bracket = 0usize;
    let mut depth_brace = 0usize;
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let rest = &trimmed[i..];
        if rest.starts_with("b\"")
            || rest.starts_with("b'")
            || bytes[i] == b'"'
            || bytes[i] == b'\''
        {
            let (_, _, after) = parse_quoted_literal(rest)?;
            let consumed = trimmed.len() - after.len();
            cur.push_str(&trimmed[i..consumed]);
            i = consumed;
            continue;
        }
        let ch = rest.chars().next().ok_or("unexpected end of args")?;
        match ch {
            '(' => depth_paren += 1,
            ')' => depth_paren = depth_paren.saturating_sub(1),
            '[' => depth_bracket += 1,
            ']' => depth_bracket = depth_bracket.saturating_sub(1),
            '{' => depth_brace += 1,
            '}' => depth_brace = depth_brace.saturating_sub(1),
            ',' if depth_paren == 0 && depth_bracket == 0 && depth_brace == 0 => {
                args.push(cur.trim().to_string());
                cur.clear();
                i += 1;
                continue;
            }
            _ => {}
        }
        cur.push(ch);
        i += ch.len_utf8();
    }
    if !cur.trim().is_empty() {
        args.push(cur.trim().to_string());
    }
    Ok(args)
}
