//! AST scanner for inductive `for` loop bodies: collects the set of outer variables modified
//! inside the loop and rejects unsupported control-flow or aliasing constructs fail-closed.

use std::collections::{BTreeMap, BTreeSet};

use syn::{BinOp as SynBinOp, Block, Expr, Macro, Pat, Stmt};

use crate::smt::lower::LowerCtx;
use crate::smt::rust_ops::is_untyped_rust_expr;
use crate::smt::types::{IntKind, RustType};
use crate::smt::value::SmtVal;

/// Scans `body` to find all identifiers in `outer_env` mutated by assignment or compound assignment,
/// rejecting `break`, `continue`, `&mut`, unsupported assignment targets, and mutation of loop vars.
pub(crate) fn scan_modified_vars(
    body: &Block,
    loop_var: Option<&str>,
    elem_var: Option<&str>,
    outer_env: &BTreeMap<String, SmtVal>,
    line: usize,
) -> Result<BTreeSet<String>, String> {
    let mut scanner = BodyScanner {
        loop_var,
        elem_var,
        outer_env,
        line,
        modified: BTreeSet::new(),
    };
    scanner.scan_block(body, &BTreeSet::new())?;
    Ok(scanner.modified)
}

struct BodyScanner<'a> {
    loop_var: Option<&'a str>,
    elem_var: Option<&'a str>,
    outer_env: &'a BTreeMap<String, SmtVal>,
    line: usize,
    modified: BTreeSet<String>,
}

impl BodyScanner<'_> {
    fn scan_block(&mut self, block: &Block, shadowed: &BTreeSet<String>) -> Result<(), String> {
        let mut local_shadowed = shadowed.clone();
        for stmt in &block.stmts {
            match stmt {
                Stmt::Local(local) => {
                    if let Some(init) = &local.init {
                        self.scan_expr(&init.expr, &local_shadowed)?;
                        if let Some((_, diverge)) = &init.diverge {
                            self.scan_expr(diverge, &local_shadowed)?;
                        }
                    }
                    collect_pat_idents(&local.pat, &mut local_shadowed);
                }
                Stmt::Expr(expr, _) => self.scan_expr(expr, &local_shadowed)?,
                Stmt::Macro(m) => self.scan_macro(&m.mac, &local_shadowed)?,
                Stmt::Item(_) => {
                    return Err(format!(
                        "nested item inside inductive `for` loop at line {} is not supported (fail-closed)",
                        self.line
                    ));
                }
            }
        }
        Ok(())
    }

    fn scan_macro(&mut self, mac: &Macro, shadowed: &BTreeSet<String>) -> Result<(), String> {
        let name = mac
            .path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_default();
        match name.as_str() {
            "panic" | "unreachable" | "todo" | "unimplemented" => Ok(()),
            "assert" => {
                let expr: Expr = mac
                    .parse_body()
                    .map_err(|e| format!("failed to parse `assert!` inside loop: {e}"))?;
                self.scan_expr(&expr, shadowed)
            }
            "matches" => {
                let tokens = mac.tokens.clone();
                if let Ok(parsed) = syn::parse2::<MatchesTarget>(tokens) {
                    self.scan_expr(&parsed.expr, shadowed)?;
                }
                Ok(())
            }
            _ => Err(format!(
                "unsupported macro `{name}!` inside inductive `for` loop at line {} (fail-closed)",
                self.line
            )),
        }
    }

    fn record_target(&mut self, target: &Expr, shadowed: &BTreeSet<String>) -> Result<(), String> {
        let Some(root) = extract_root_ident(target) else {
            return Err(format!(
                "unsupported assignment target inside inductive `for` loop at line {} (fail-closed)",
                self.line
            ));
        };
        if (self.loop_var == Some(root.as_str()) || self.elem_var == Some(root.as_str()))
            && !shadowed.contains(&root)
        {
            return Err(format!(
                "assigning to loop variable `{root}` inside inductive `for` loop at line {} is not supported (fail-closed)",
                self.line
            ));
        }
        if !shadowed.contains(&root) && self.outer_env.contains_key(&root) {
            self.modified.insert(root);
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn scan_expr(&mut self, expr: &Expr, shadowed: &BTreeSet<String>) -> Result<(), String> {
        match expr {
            Expr::Break(_) => Err(format!(
                "`break` inside inductive `for` loop at line {} is not supported (fail-closed)",
                self.line
            )),
            Expr::Continue(_) => Err(format!(
                "`continue` inside inductive `for` loop at line {} is not supported (fail-closed)",
                self.line
            )),
            Expr::Reference(r) if r.mutability.is_some() => Err(format!(
                "mutable reference `&mut` inside inductive `for` loop at line {} is not supported (fail-closed)",
                self.line
            )),
            Expr::Assign(a) => {
                self.scan_expr(&a.right, shadowed)?;
                self.record_target(&a.left, shadowed)
            }
            Expr::Binary(b) => {
                if is_compound_assign(&b.op) {
                    self.scan_expr(&b.right, shadowed)?;
                    self.record_target(&b.left, shadowed)
                } else {
                    self.scan_expr(&b.left, shadowed)?;
                    self.scan_expr(&b.right, shadowed)
                }
            }
            Expr::Block(b) => self.scan_block(&b.block, shadowed),
            Expr::If(i) => {
                self.scan_expr(&i.cond, shadowed)?;
                self.scan_block(&i.then_branch, shadowed)?;
                if let Some((_, eb)) = &i.else_branch {
                    self.scan_expr(eb, shadowed)?;
                }
                Ok(())
            }
            Expr::Match(m) => {
                self.scan_expr(&m.expr, shadowed)?;
                for arm in &m.arms {
                    let mut arm_shadow = shadowed.clone();
                    let (inner_pat, guard) = match &arm.pat {
                        Pat::Guard(pg) => (&*pg.pat, Some(&*pg.guard)),
                        other => (other, None),
                    };
                    collect_pat_idents(inner_pat, &mut arm_shadow);
                    if let Some(g) = guard {
                        self.scan_expr(g, &arm_shadow)?;
                    }
                    self.scan_expr(&arm.body, &arm_shadow)?;
                }
                Ok(())
            }
            Expr::ForLoop(fl) => {
                self.scan_expr(&fl.expr, shadowed)?;
                let mut inner = shadowed.clone();
                collect_pat_idents(&fl.pat, &mut inner);
                self.scan_block(&fl.body, &inner)
            }
            Expr::Paren(p) => self.scan_expr(&p.expr, shadowed),
            Expr::Group(g) => self.scan_expr(&g.expr, shadowed),
            Expr::Reference(r) => self.scan_expr(&r.expr, shadowed),
            Expr::Unary(u) => self.scan_expr(&u.expr, shadowed),
            Expr::Try(t) => self.scan_expr(&t.expr, shadowed),
            Expr::Range(r) => {
                if let Some(s) = &r.start {
                    self.scan_expr(s, shadowed)?;
                }
                if let Some(e) = &r.end {
                    self.scan_expr(e, shadowed)?;
                }
                Ok(())
            }
            Expr::Return(r) => r
                .expr
                .as_deref()
                .map_or(Ok(()), |e| self.scan_expr(e, shadowed)),
            Expr::Call(c) => {
                self.scan_expr(&c.func, shadowed)?;
                c.args.iter().try_for_each(|a| self.scan_expr(a, shadowed))
            }
            Expr::MethodCall(mc) => {
                self.scan_expr(&mc.receiver, shadowed)?;
                mc.args.iter().try_for_each(|a| self.scan_expr(a, shadowed))
            }
            Expr::Index(ix) => {
                self.scan_expr(&ix.expr, shadowed)?;
                self.scan_expr(&ix.index, shadowed)
            }
            Expr::Field(f) => self.scan_expr(&f.base, shadowed),
            Expr::Array(a) => a.elems.iter().try_for_each(|e| self.scan_expr(e, shadowed)),
            Expr::Struct(s) => {
                for f in &s.fields {
                    self.scan_expr(&f.expr, shadowed)?;
                }
                s.rest
                    .as_deref()
                    .map_or(Ok(()), |e| self.scan_expr(e, shadowed))
            }
            Expr::Macro(m) => self.scan_macro(&m.mac, shadowed),
            Expr::Let(l) => self.scan_expr(&l.expr, shadowed),
            Expr::Lit(_) | Expr::Path(_) => Ok(()),
            _ => Err(format!(
                "unsupported expression inside inductive `for` loop at line {} (fail-closed)",
                self.line
            )),
        }
    }
}

struct MatchesTarget {
    expr: Expr,
}

impl syn::parse::Parse for MatchesTarget {
    fn parse(input: syn::parse::ParseStream<'_>) -> syn::Result<Self> {
        let expr: Expr = input.parse()?;
        // Drain remaining `, pat [if guard]` tokens without error.
        let _: proc_macro2::TokenStream = input.parse()?;
        Ok(Self { expr })
    }
}

fn is_compound_assign(op: &SynBinOp) -> bool {
    matches!(
        op,
        SynBinOp::AddAssign(_)
            | SynBinOp::SubAssign(_)
            | SynBinOp::MulAssign(_)
            | SynBinOp::DivAssign(_)
            | SynBinOp::RemAssign(_)
            | SynBinOp::BitAndAssign(_)
            | SynBinOp::BitOrAssign(_)
            | SynBinOp::BitXorAssign(_)
            | SynBinOp::ShlAssign(_)
            | SynBinOp::ShrAssign(_)
    )
}

fn extract_root_ident(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Paren(p) => extract_root_ident(&p.expr),
        Expr::Group(g) => extract_root_ident(&g.expr),
        Expr::Unary(u) if matches!(u.op, syn::UnOp::Deref(_)) => extract_root_ident(&u.expr),
        Expr::Path(p) => Some(p.path.get_ident()?.to_string()),
        Expr::Field(f) => extract_root_ident(&f.base),
        _ => None,
    }
}

fn collect_pat_idents(pat: &Pat, out: &mut BTreeSet<String>) {
    match pat {
        Pat::Ident(pi) => {
            out.insert(pi.ident.to_string());
            if let Some((_, sub)) = &pi.subpat {
                collect_pat_idents(sub, out);
            }
        }
        Pat::Guard(pg) => collect_pat_idents(&pg.pat, out),
        Pat::Type(pt) => collect_pat_idents(&pt.pat, out),
        Pat::Reference(pr) => collect_pat_idents(&pr.pat, out),
        Pat::Tuple(pt) => pt.elems.iter().for_each(|p| collect_pat_idents(p, out)),
        Pat::TupleStruct(pts) => pts.elems.iter().for_each(|p| collect_pat_idents(p, out)),
        Pat::Struct(ps) => ps
            .fields
            .iter()
            .for_each(|fp| collect_pat_idents(&fp.pat, out)),
        Pat::Or(po) => po.cases.iter().for_each(|p| collect_pat_idents(p, out)),
        Pat::Slice(ps) => ps.elems.iter().for_each(|p| collect_pat_idents(p, out)),
        _ => {}
    }
}

pub(crate) fn lower_range_pair(
    ctx: &mut LowerCtx<'_>,
    start_expr: &Expr,
    end_expr: &Expr,
) -> Result<(IntKind, String, String), String> {
    let usize_ty = RustType::Int(IntKind {
        signed: false,
        bits: ctx.ptr_bits,
    });
    let start_untyped = is_untyped_rust_expr(start_expr, &ctx.env, &ctx.constants);
    let end_untyped = is_untyped_rust_expr(end_expr, &ctx.env, &ctx.constants);
    let (lo_val, hi_val) = if start_untyped && !end_untyped {
        let hi = ctx.lower_rust_expr(end_expr, None)?;
        let hint = hi.rust_type();
        let lo = ctx.lower_rust_expr(start_expr, Some(&hint))?;
        (lo, hi)
    } else if !start_untyped {
        let lo = ctx.lower_rust_expr(start_expr, None)?;
        let hint = lo.rust_type();
        let hi = ctx.lower_rust_expr(end_expr, Some(&hint))?;
        (lo, hi)
    } else {
        let lo = ctx.lower_rust_expr(start_expr, Some(&usize_ty))?;
        let hi = ctx.lower_rust_expr(end_expr, Some(&usize_ty))?;
        (lo, hi)
    };
    let (RustType::Int(lk), lo_smt) = lo_val.as_scalar()? else {
        return Err("`for` loop lower bound must be an integer".to_string());
    };
    let (RustType::Int(rk), hi_smt) = hi_val.as_scalar()? else {
        return Err("`for` loop upper bound must be an integer".to_string());
    };
    if lk != rk {
        return Err(format!(
            "mismatched integer types in `for` loop range ({lk:?} vs {rk:?})"
        ));
    }
    Ok((*lk, lo_smt.to_string(), hi_smt.to_string()))
}

pub(crate) fn static_rust_bound(
    ctx: &LowerCtx<'_>,
    expr: &Expr,
) -> Option<(i128, Option<IntKind>)> {
    let mut cur = expr;
    loop {
        match cur {
            Expr::Paren(p) => cur = &p.expr,
            Expr::Group(g) => cur = &g.expr,
            Expr::Reference(r) => cur = &r.expr,
            _ => break,
        }
    }
    match cur {
        Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Int(i),
            ..
        }) => {
            let val = i.base10_parse::<i128>().ok()?;
            let kind = (!i.suffix().is_empty())
                .then(|| crate::smt::types::infer_int_kind(i.suffix(), None, ctx.ptr_bits));
            Some((val, kind))
        }
        Expr::Unary(u) if matches!(u.op, syn::UnOp::Neg(_)) => {
            let (v, k) = static_rust_bound(ctx, &u.expr)?;
            Some((v.checked_neg()?, k))
        }
        Expr::Path(p) => {
            let ident = p.path.get_ident()?.to_string();
            if ctx.env.contains_key(&ident) {
                return None;
            }
            ctx.constants.get(&ident).map(|&v| (v, None))
        }
        Expr::MethodCall(mc) if mc.method == "len" && mc.args.is_empty() => {
            let mut recv = &*mc.receiver;
            loop {
                match recv {
                    Expr::Paren(p) => recv = &p.expr,
                    Expr::Group(g) => recv = &g.expr,
                    Expr::Reference(r) => recv = &r.expr,
                    _ => break,
                }
            }
            let Expr::Path(p) = recv else {
                return None;
            };
            let ident = p.path.get_ident()?.to_string();
            if let Some(SmtVal::Scalar {
                ty: RustType::Seq {
                    fixed_len: Some(n), ..
                },
                ..
            }) = ctx.env.get(&ident)
            {
                let usize_kind = IntKind {
                    signed: false,
                    bits: ctx.ptr_bits,
                };
                return i128::try_from(*n).ok().map(|v| (v, Some(usize_kind)));
            }
            None
        }
        _ => None,
    }
}
