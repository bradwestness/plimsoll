//! `syn::Pat` destructuring into SMT-LIB2 predicates and local bindings for payload `enum`s,
//! structs, tuples, ranges, literals, and `|` or-patterns.

use std::collections::BTreeMap;

use syn::{Pat, PatOr, PatStruct, PatTupleStruct};

use crate::smt::lower::LowerCtx;
use crate::smt::pattern::{conjoin, join_and, join_syn_path, match_range_pat};
use crate::smt::payload::{PayloadVariant, VariantPayloadType};
use crate::smt::types::RustType;
use crate::smt::value::{SmtVal, validate_int_literal};

pub(crate) fn match_pat(
    ctx: &mut LowerCtx<'_>,
    pat: &Pat,
    scrutinees: &[SmtVal],
) -> Result<Option<String>, String> {
    match pat {
        Pat::Wild(_) => Ok(Some("true".to_string())),
        Pat::Paren(p) => match_pat(ctx, &p.pat, scrutinees),
        Pat::Or(or_pat) => match_or_pat(ctx, or_pat, scrutinees),
        Pat::Tuple(pt) => {
            if pt.elems.len() != scrutinees.len() {
                return Ok(None);
            }
            let mut conds = Vec::new();
            for (sub_pat, scrut) in pt.elems.iter().zip(scrutinees.iter()) {
                let Some(c) = match_single_pat(ctx, sub_pat, scrut)? else {
                    return Ok(None);
                };
                if c != "true" {
                    conds.push(c);
                }
            }
            Ok(Some(join_and(conds)))
        }
        _ if scrutinees.len() == 1 => match_single_pat(ctx, pat, &scrutinees[0]),
        _ => Ok(None),
    }
}

fn match_or_pat(
    ctx: &mut LowerCtx<'_>,
    or_pat: &PatOr,
    scrutinees: &[SmtVal],
) -> Result<Option<String>, String> {
    if or_pat.cases.is_empty() {
        return Ok(None);
    }
    let mut cases: Vec<(String, BTreeMap<String, SmtVal>)> = Vec::with_capacity(or_pat.cases.len());
    for case in &or_pat.cases {
        ctx.push_scope();
        let matched = match_pat(ctx, case, scrutinees)?;
        let frame_keys: Vec<String> = ctx
            .shadow_stack
            .last()
            .map(|f| f.keys().cloned().collect())
            .unwrap_or_default();
        let mut bound = BTreeMap::new();
        for k in frame_keys {
            if let Some(v) = ctx.env.get(&k) {
                bound.insert(k, v.clone());
            }
        }
        ctx.pop_scope();
        let Some(c) = matched else {
            return Ok(None);
        };
        cases.push((c, bound));
    }

    let expected_keys: Vec<String> = cases[0].1.keys().cloned().collect();
    for (_, bmap) in &cases[1..] {
        if bmap.len() != expected_keys.len() || !expected_keys.iter().all(|k| bmap.contains_key(k))
        {
            return Err("mismatched bindings across `|` or-pattern alternatives".to_string());
        }
    }

    for key in expected_keys {
        let mut iter = cases.iter().rev();
        let Some((_, last_map)) = iter.next() else {
            continue;
        };
        let mut acc = last_map[&key].clone();
        for (cond, bmap) in iter {
            acc = SmtVal::ite(cond, &bmap[&key], &acc, ctx.overflow)?;
        }
        ctx.bind_local(key, acc);
    }

    let alts: Vec<String> = cases.into_iter().map(|(c, _)| c).collect();
    if alts.len() == 1 {
        Ok(Some(alts.into_iter().next().unwrap_or_default()))
    } else {
        Ok(Some(format!("(or {})", alts.join(" "))))
    }
}

fn match_single_pat(
    ctx: &mut LowerCtx<'_>,
    pat: &Pat,
    scrut: &SmtVal,
) -> Result<Option<String>, String> {
    match pat {
        Pat::Wild(_) => Ok(Some("true".to_string())),
        Pat::Paren(p) => match_single_pat(ctx, &p.pat, scrut),
        Pat::Reference(r) => match_single_pat(ctx, &r.pat, scrut),
        Pat::Or(or_pat) => match_or_pat(ctx, or_pat, std::slice::from_ref(scrut)),
        Pat::Ident(pi) => match_ident_pat(ctx, pi, scrut),
        Pat::Path(pp) => {
            let joined = join_syn_path(&pp.path);
            if let Some(cond) = try_match_unit_variant(ctx, &joined, scrut)? {
                return Ok(Some(cond));
            }
            try_match_const_pat(ctx, &joined, scrut)
        }
        Pat::TupleStruct(ts) => match_tuple_struct_pat(ctx, ts, scrut),
        Pat::Struct(ps) => match_struct_pat(ctx, ps, scrut),
        Pat::Range(pr) => match_range_pat(ctx, pr, scrut),
        Pat::Lit(lit) => {
            let hint = match scrut {
                SmtVal::Scalar { ty, .. } => Some(ty.clone()),
                _ => None,
            };
            let lval = crate::smt::calls::lower_lit(ctx, lit, hint.as_ref())?;
            Ok(Some(SmtVal::eq_smt(scrut, &lval, ctx.overflow)?))
        }
        _ => Ok(None),
    }
}

fn match_ident_pat(
    ctx: &mut LowerCtx<'_>,
    pi: &syn::PatIdent,
    scrut: &SmtVal,
) -> Result<Option<String>, String> {
    let name = pi.ident.to_string();
    if pi.subpat.is_none() && pi.by_ref.is_none() && pi.mutability.is_none() {
        if let Some(cond) = try_match_unit_variant(ctx, &name, scrut)? {
            return Ok(Some(cond));
        }
        if let Some(cond) = try_match_const_pat(ctx, &name, scrut)? {
            return Ok(Some(cond));
        }
    }
    if ctx.constants.contains_key(&name) || ctx.module.const_names.contains(&name) {
        return Err(format!(
            "constant '{name}' cannot be bound as a match variable in SMT lowering (fail-closed)"
        ));
    }
    let cond = if let Some((_, sub)) = &pi.subpat {
        let Some(c) = match_single_pat(ctx, sub, scrut)? else {
            return Ok(None);
        };
        c
    } else {
        "true".to_string()
    };
    ctx.bind_local(name, scrut.clone());
    Ok(Some(cond))
}

fn try_match_const_pat(
    ctx: &LowerCtx<'_>,
    joined: &str,
    scrut: &SmtVal,
) -> Result<Option<String>, String> {
    if let Some(&cval) = ctx.constants.get(joined) {
        let (RustType::Int(kind), _) = scrut.as_scalar()? else {
            return Err(format!(
                "constant pattern '{joined}' does not match non-integer scrutinee (fail-closed)"
            ));
        };
        validate_int_literal(*kind, cval)?;
        let c_val = SmtVal::Scalar {
            ty: RustType::Int(*kind),
            expr: kind.smt_literal(cval, ctx.overflow),
        };
        return Ok(Some(SmtVal::eq_smt(scrut, &c_val, ctx.overflow)?));
    }
    if ctx.module.const_names.contains(joined) {
        return Err(format!(
            "unsupported constant pattern '{joined}' in SMT lowering (fail-closed)"
        ));
    }
    Ok(None)
}

fn try_match_unit_variant(
    ctx: &LowerCtx<'_>,
    joined: &str,
    scrut: &SmtVal,
) -> Result<Option<String>, String> {
    let resolved = if let Some(rest) = joined.strip_prefix("Self::") {
        ctx.self_type
            .as_deref()
            .map_or_else(|| joined.to_string(), |st| format!("{st}::{rest}"))
    } else {
        joined.to_string()
    };
    if (resolved == "None" || resolved == "Option::None")
        && let SmtVal::Option { is_some, .. } = scrut
    {
        return Ok(Some(format!("(not {is_some})")));
    }
    if let SmtVal::PayloadEnum {
        name: enum_name,
        variants,
        tag,
        ..
    } = scrut
        && let Some((idx, variant)) = find_enum_variant(enum_name, variants, &resolved)
        && matches!(variant.payload, VariantPayloadType::Unit)
    {
        return Ok(Some(format!("(= {tag} {idx})")));
    }
    if let SmtVal::Scalar {
        ty: RustType::Enum {
            name: enum_name,
            variants,
        },
        expr,
    } = scrut
    {
        let var_name = match resolved.split_once("::") {
            Some((en, vn)) if en == enum_name => Some(vn),
            Some(_) => None,
            None => Some(resolved.as_str()),
        };
        if let Some(vn) = var_name
            && let Some(idx) = variants.iter().position(|v| v == vn)
        {
            return Ok(Some(format!("(= {expr} {idx})")));
        }
    }
    if let Some(ev) = ctx.resolve_enum_variant(&resolved) {
        return Ok(Some(SmtVal::eq_smt(scrut, &ev, ctx.overflow)?));
    }
    Ok(None)
}

fn match_tuple_struct_pat(
    ctx: &mut LowerCtx<'_>,
    ts: &PatTupleStruct,
    scrut: &SmtVal,
) -> Result<Option<String>, String> {
    let joined = join_syn_path(&ts.path);
    let last = ts
        .path
        .segments
        .last()
        .map(|s| s.ident.to_string())
        .unwrap_or_default();

    if last == "Some"
        && ts.elems.len() == 1
        && let SmtVal::Option { is_some, value, .. } = scrut
    {
        let Some(inner) = match_single_pat(ctx, &ts.elems[0], value)? else {
            return Ok(None);
        };
        return Ok(Some(conjoin(is_some, &inner)));
    }
    if last == "Ok"
        && ts.elems.len() == 1
        && let SmtVal::Result { is_ok, ok, .. } = scrut
    {
        let Some(inner) = match_single_pat(ctx, &ts.elems[0], ok)? else {
            return Ok(None);
        };
        return Ok(Some(conjoin(is_ok, &inner)));
    }
    if last == "Err"
        && ts.elems.len() == 1
        && let SmtVal::Result { is_ok, err, .. } = scrut
    {
        let Some(inner) = match_single_pat(ctx, &ts.elems[0], err)? else {
            return Ok(None);
        };
        return Ok(Some(conjoin(&format!("(not {is_ok})"), &inner)));
    }

    if let SmtVal::PayloadEnum {
        name: enum_name,
        variants,
        tag,
        payloads,
    } = scrut
        && let Some((idx, variant)) = find_enum_variant(enum_name, variants, &joined)
        && let VariantPayloadType::Tuple(tys) = &variant.payload
    {
        let vfields = payloads
            .get(&variant.name)
            .ok_or_else(|| format!("missing payload fields for variant '{}'", variant.name))?;
        let Some(elems_cond) = match_positional_elems(ctx, &ts.elems, tys.len(), vfields)? else {
            return Ok(None);
        };
        return Ok(Some(conjoin(&format!("(= {tag} {idx})"), &elems_cond)));
    }

    if let SmtVal::Struct { name, fields } = scrut
        && (joined == *name || last == *name)
    {
        let Some(elems_cond) = match_positional_elems(ctx, &ts.elems, fields.len(), fields)? else {
            return Ok(None);
        };
        return Ok(Some(elems_cond));
    }

    Ok(None)
}

fn match_positional_elems(
    ctx: &mut LowerCtx<'_>,
    elems: &syn::punctuated::Punctuated<Pat, syn::Token![,]>,
    arity: usize,
    fields: &BTreeMap<String, SmtVal>,
) -> Result<Option<String>, String> {
    let mut conds = Vec::new();
    if let Some(rp) = elems.iter().position(|p| matches!(p, Pat::Rest(_))) {
        let trailing = elems.len().saturating_sub(rp + 1);
        if rp + trailing > arity {
            return Ok(None);
        }
        for (i, pat) in elems.iter().take(rp).enumerate() {
            if !match_indexed_field(ctx, fields, i, pat, &mut conds)? {
                return Ok(None);
            }
        }
        for (offset, pat) in elems.iter().skip(rp + 1).enumerate() {
            if !match_indexed_field(ctx, fields, arity - trailing + offset, pat, &mut conds)? {
                return Ok(None);
            }
        }
        return Ok(Some(join_and(conds)));
    }
    if elems.len() != arity {
        return Ok(None);
    }
    for (i, pat) in elems.iter().enumerate() {
        if !match_indexed_field(ctx, fields, i, pat, &mut conds)? {
            return Ok(None);
        }
    }
    Ok(Some(join_and(conds)))
}

fn match_indexed_field(
    ctx: &mut LowerCtx<'_>,
    fields: &BTreeMap<String, SmtVal>,
    idx: usize,
    pat: &Pat,
    conds: &mut Vec<String>,
) -> Result<bool, String> {
    let Some(val) = fields.get(&idx.to_string()) else {
        return Ok(false);
    };
    let Some(c) = match_single_pat(ctx, pat, val)? else {
        return Ok(false);
    };
    if c != "true" {
        conds.push(c);
    }
    Ok(true)
}

fn match_struct_pat(
    ctx: &mut LowerCtx<'_>,
    ps: &PatStruct,
    scrut: &SmtVal,
) -> Result<Option<String>, String> {
    let joined = join_syn_path(&ps.path);
    let last = ps
        .path
        .segments
        .last()
        .map(|s| s.ident.to_string())
        .unwrap_or_default();

    let (tag_cond, fields) = match scrut {
        SmtVal::PayloadEnum {
            name: enum_name,
            variants,
            tag,
            payloads,
        } => {
            let Some((idx, variant)) = find_enum_variant(enum_name, variants, &joined) else {
                return Ok(None);
            };
            if !matches!(variant.payload, VariantPayloadType::Struct(_)) {
                return Ok(None);
            }
            let vfields = payloads
                .get(&variant.name)
                .ok_or_else(|| format!("missing payload fields for variant '{}'", variant.name))?;
            (Some(format!("(= {tag} {idx})")), vfields)
        }
        SmtVal::Struct { name, fields } if joined == *name || last == *name => (None, fields),
        _ => return Ok(None),
    };

    if ps.rest.is_none() && ps.fields.len() != fields.len() {
        return Err(format!(
            "struct pattern '{joined}' is missing fields (expected {}, got {})",
            fields.len(),
            ps.fields.len()
        ));
    }

    let mut conds = Vec::new();
    if let Some(tc) = tag_cond {
        conds.push(tc);
    }
    for fp in &ps.fields {
        let fname = match &fp.member {
            syn::Member::Named(id) => id.to_string(),
            syn::Member::Unnamed(idx) => idx.index.to_string(),
        };
        let Some(fval) = fields.get(&fname) else {
            return Err(format!("unknown field '{fname}' in pattern '{joined}'"));
        };
        let Some(c) = match_single_pat(ctx, &fp.pat, fval)? else {
            return Ok(None);
        };
        if c != "true" {
            conds.push(c);
        }
    }
    Ok(Some(join_and(conds)))
}

fn find_enum_variant<'a>(
    enum_name: &str,
    variants: &'a [PayloadVariant],
    joined: &str,
) -> Option<(usize, &'a PayloadVariant)> {
    let var_name = if let Some((en, vn)) = joined.split_once("::") {
        if en != enum_name {
            return None;
        }
        vn
    } else {
        joined
    };
    variants
        .iter()
        .enumerate()
        .find(|(_, v)| v.name == var_name)
}
