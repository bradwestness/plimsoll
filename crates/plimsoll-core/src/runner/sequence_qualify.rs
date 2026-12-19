//! Enum/struct path qualification for Mermaid `sequenceDiagram` call arguments and return values.

use quote::ToTokens;
use syn::{Expr, ExprPath, PathArguments};

use crate::analyzer::exports::EnumVariantFields;
use crate::runner::literals::{
    emit_byte_slice_expr, parse_exact_bytes_literal, parse_quoted_literal,
    translate_core_expr_to_rust,
};
use crate::runner::sequence_ast::{SequenceModuleProvider, SequenceReturnExpect};

pub(super) fn parse_return_expect(
    raw: &str,
    return_type: &str,
    prov: &SequenceModuleProvider,
) -> Result<SequenceReturnExpect, String> {
    let trimmed = raw.trim();
    if matches!(trimmed, "_" | "any") {
        return Ok(SequenceReturnExpect::Any);
    }
    let is_bytes_ret = matches!(return_type, "&[u8]" | "Vec<u8>");
    if is_bytes_ret && let Ok(bytes) = parse_exact_bytes_literal(trimmed) {
        return Ok(SequenceReturnExpect::Exact {
            expected_rust: emit_byte_slice_expr(&bytes),
            is_bytes_return: true,
        });
    }
    if trimmed == "unit" {
        return Ok(SequenceReturnExpect::Exact {
            expected_rust: "()".to_string(),
            is_bytes_return: false,
        });
    }
    if let Ok((bytes, is_bytes, rest)) = parse_quoted_literal(trimmed)
        && rest.trim().is_empty()
    {
        let expected_rust = if return_type == "String" && !is_bytes {
            let s = String::from_utf8(bytes)
                .map_err(|_| "expected return string is not valid UTF-8".to_string())?;
            format!("String::from({s:?})")
        } else if is_bytes {
            emit_byte_slice_expr(&bytes)
        } else {
            let s = String::from_utf8(bytes)
                .map_err(|_| "expected return string is not valid UTF-8".to_string())?;
            format!("{s:?}")
        };
        return Ok(SequenceReturnExpect::Exact {
            expected_rust,
            is_bytes_return: false,
        });
    }
    let qualified = qualify_value_expr(trimmed, Some(return_type), prov)?;
    Ok(SequenceReturnExpect::Exact {
        expected_rust: qualified,
        is_bytes_return: is_bytes_ret,
    })
}

pub(super) fn qualify_call_args(
    fn_name: &str,
    args_raw: &str,
    prov: &SequenceModuleProvider,
) -> Result<String, String> {
    let Some(impl_fn) = prov.module.functions.get(fn_name) else {
        return Ok(format!("{fn_name}({args_raw})"));
    };
    let raw_args = split_top_level_args(args_raw)?;
    let param_types: Vec<String> = impl_fn
        .sig
        .inputs
        .iter()
        .map(|arg| match arg {
            syn::FnArg::Receiver(_) => "self".to_string(),
            syn::FnArg::Typed(pt) => crate::analyzer::exports::type_to_compact_string(&pt.ty),
        })
        .collect();
    let offset = usize::from(param_types.len() == raw_args.len() + 1);
    let mut qualified = Vec::with_capacity(raw_args.len());
    for (idx, raw_arg) in raw_args.iter().enumerate() {
        let ty_hint = param_types.get(idx + offset).map(String::as_str);
        if parse_quoted_literal(raw_arg.trim()).is_ok_and(|(_, _, rest)| rest.trim().is_empty()) {
            qualified.push(raw_arg.clone());
        } else {
            qualified.push(qualify_value_expr(raw_arg, ty_hint, prov)?);
        }
    }
    Ok(format!("{fn_name}({})", qualified.join(", ")))
}

fn qualify_value_expr(
    raw: &str,
    type_hint: Option<&str>,
    prov: &SequenceModuleProvider,
) -> Result<String, String> {
    let rust = translate_core_expr_to_rust(raw.trim())?;
    let mut expr: Expr = syn::parse_str(&rust)
        .map_err(|e| format!("invalid sequence value expression '{raw}': {e}"))?;
    qualify_expr_tree(&mut expr, type_hint, prov)?;
    Ok(expr.into_token_stream().to_string())
}

fn qualify_expr_tree(
    expr: &mut Expr,
    type_hint: Option<&str>,
    prov: &SequenceModuleProvider,
) -> Result<(), String> {
    match expr {
        Expr::Path(ep) => qualify_path(ep, type_hint, prov),
        Expr::Call(call) => {
            if let Expr::Path(ep) = call.func.as_mut() {
                if let Some(ident) = ep.path.get_ident() {
                    let name = ident.to_string();
                    if matches!(name.as_str(), "Some" | "Ok" | "Err") {
                        let inner_hint = unwrap_wrapper_hint(type_hint, &name);
                        for arg in &mut call.args {
                            qualify_expr_tree(arg, inner_hint.as_deref(), prov)?;
                        }
                        return Ok(());
                    }
                    if let Some((enum_name, field_types)) =
                        resolve_variant_constructor(&name, type_hint, prov)?
                    {
                        let path_str = format!("{}::{enum_name}::{name}", prov.crate_alias);
                        ep.path = syn::parse_str(&path_str).map_err(|e| e.to_string())?;
                        for (idx, arg) in call.args.iter_mut().enumerate() {
                            let fty = field_types.get(idx).map(String::as_str);
                            qualify_expr_tree(arg, fty, prov)?;
                        }
                        return Ok(());
                    }
                } else {
                    qualify_qualified_path(ep, prov)?;
                }
            }
            for arg in &mut call.args {
                qualify_expr_tree(arg, None, prov)?;
            }
            Ok(())
        }
        Expr::Struct(st) => {
            if let Some(ident) = st.path.get_ident() {
                let sname = ident.to_string();
                if prov.module.structs.contains_key(&sname) {
                    let path_str = format!("{}::{sname}", prov.crate_alias);
                    st.path = syn::parse_str(&path_str).map_err(|e| e.to_string())?;
                }
            }
            for f in &mut st.fields {
                qualify_expr_tree(&mut f.expr, None, prov)?;
            }
            Ok(())
        }
        Expr::Tuple(t) => {
            for elem in &mut t.elems {
                qualify_expr_tree(elem, None, prov)?;
            }
            Ok(())
        }
        Expr::Array(a) => {
            for elem in &mut a.elems {
                qualify_expr_tree(elem, None, prov)?;
            }
            Ok(())
        }
        Expr::Paren(p) => qualify_expr_tree(&mut p.expr, type_hint, prov),
        Expr::Unary(u) => qualify_expr_tree(&mut u.expr, type_hint, prov),
        Expr::Reference(r) => qualify_expr_tree(&mut r.expr, type_hint, prov),
        _ => Ok(()),
    }
}

fn qualify_path(
    ep: &mut ExprPath,
    type_hint: Option<&str>,
    prov: &SequenceModuleProvider,
) -> Result<(), String> {
    if ep.qself.is_some() {
        return Ok(());
    }
    if let Some(ident) = ep.path.get_ident() {
        let name = ident.to_string();
        if matches!(name.as_str(), "None" | "true" | "false") {
            return Ok(());
        }
        if let Some((enum_name, _)) = resolve_variant_constructor(&name, type_hint, prov)? {
            let path_str = format!("{}::{enum_name}::{name}", prov.crate_alias);
            ep.path = syn::parse_str(&path_str).map_err(|e| e.to_string())?;
        }
        return Ok(());
    }
    qualify_qualified_path(ep, prov)
}

fn qualify_qualified_path(ep: &mut ExprPath, prov: &SequenceModuleProvider) -> Result<(), String> {
    if ep.path.leading_colon.is_some()
        || ep
            .path
            .segments
            .iter()
            .any(|s| !matches!(s.arguments, PathArguments::None))
    {
        return Ok(());
    }
    let segs: Vec<String> = ep
        .path
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect();
    if segs.len() == 2
        && (prov.module.enums.contains_key(&segs[0])
            || prov.module.enum_defs.contains_key(&segs[0]))
    {
        let path_str = format!("{}::{}::{}", prov.crate_alias, segs[0], segs[1]);
        ep.path = syn::parse_str(&path_str).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn resolve_variant_constructor(
    variant: &str,
    type_hint: Option<&str>,
    prov: &SequenceModuleProvider,
) -> Result<Option<(String, Vec<String>)>, String> {
    if let Some(hint) = type_hint {
        let clean = hint
            .trim_start_matches('&')
            .trim_start_matches("mut ")
            .trim();
        if let Some(def) = prov.module.enum_defs.get(clean)
            && let Some(v) = def.iter().find(|v| v.name == variant)
        {
            return Ok(Some((clean.to_string(), variant_field_types(&v.fields))));
        }
        if let Some(vars) = prov.module.enums.get(clean)
            && vars.iter().any(|v| v == variant)
        {
            return Ok(Some((clean.to_string(), Vec::new())));
        }
    }
    let mut matches: Vec<(String, Vec<String>)> = Vec::new();
    for (ename, def) in &prov.module.enum_defs {
        if let Some(v) = def.iter().find(|v| v.name == variant) {
            matches.push((ename.clone(), variant_field_types(&v.fields)));
        }
    }
    for (ename, vars) in &prov.module.enums {
        if !prov.module.enum_defs.contains_key(ename) && vars.iter().any(|v| v == variant) {
            matches.push((ename.clone(), Vec::new()));
        }
    }
    match matches.len() {
        0 => Ok(None),
        1 => Ok(matches.into_iter().next()),
        _ => Err(format!(
            "ambiguous enum variant '{variant}' in sequence expression"
        )),
    }
}

fn variant_field_types(fields: &EnumVariantFields) -> Vec<String> {
    match fields {
        EnumVariantFields::Unit => Vec::new(),
        EnumVariantFields::Tuple(ts) => ts.clone(),
        EnumVariantFields::Struct(fs) => fs.iter().map(|(_, ty)| ty.clone()).collect(),
    }
}

fn unwrap_wrapper_hint(hint: Option<&str>, ctor: &str) -> Option<String> {
    let h = hint?;
    if ctor == "Some" {
        return h
            .strip_prefix("Option<")
            .and_then(|s| s.strip_suffix('>'))
            .map(ToString::to_string);
    }
    if let Some(inner) = h.strip_prefix("Result<").and_then(|s| s.strip_suffix('>'))
        && let Some((ok_ty, err_ty)) = inner.split_once(',')
    {
        return Some(if ctor == "Ok" { ok_ty } else { err_ty }.trim().to_string());
    }
    None
}

fn split_top_level_args(raw: &str) -> Result<Vec<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut depth = 0usize;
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
        let ch = rest
            .chars()
            .next()
            .ok_or("unexpected end of sequence args")?;
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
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
