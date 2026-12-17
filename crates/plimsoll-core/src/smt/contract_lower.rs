//! Lowering of VerifiedMark [`ContractExpr`] expressions into [`SmtVal`].

use std::collections::BTreeMap;

use crate::smt::expr::{BinOp, ContractExpr, UnaryOp};
use crate::smt::lower::LowerCtx;
use crate::smt::ops::{emit_contract_int_binop, push_obligation};
use crate::smt::types::{
    IntKind, RustType, infer_int_kind, is_bv_mode, smt_is_ascii_expr, smt_string_literal,
};
use crate::smt::value::{SmtVal, types_compatible};

/// Lowers a parsed VerifiedMark [`ContractExpr`] into an [`SmtVal`] under `guard`, collecting
/// any soundness obligations (such as `is_ascii` requirements for `len(str)`).
pub fn lower_contract(
    ctx: &LowerCtx<'_>,
    expr: &ContractExpr,
    env: &BTreeMap<String, SmtVal>,
    expected: Option<&RustType>,
    guard: &str,
    obligations: &mut Vec<(String, String)>,
) -> Result<SmtVal, String> {
    let mut scope = ContractScope {
        ctx,
        guard: guard.to_string(),
        obligations,
    };
    scope.lower(expr, env, expected)
}

struct ContractScope<'a, 'b> {
    ctx: &'a LowerCtx<'a>,
    guard: String,
    obligations: &'b mut Vec<(String, String)>,
}

impl ContractScope<'_, '_> {
    fn with_guard<T>(
        &mut self,
        extra: &str,
        f: impl FnOnce(&mut Self) -> Result<T, String>,
    ) -> Result<T, String> {
        let saved = self.guard.clone();
        self.guard = if saved == "true" {
            extra.to_string()
        } else {
            format!("(and {saved} {extra})")
        };
        let res = f(self);
        self.guard = saved;
        res
    }

    fn lower(
        &mut self,
        expr: &ContractExpr,
        env: &BTreeMap<String, SmtVal>,
        expected: Option<&RustType>,
    ) -> Result<SmtVal, String> {
        match expr {
            ContractExpr::Bool(b) => Ok(SmtVal::Scalar {
                ty: RustType::Bool,
                expr: if *b { "true" } else { "false" }.to_string(),
            }),
            ContractExpr::Int(v) => {
                let kind = infer_int_kind("", expected);
                Ok(SmtVal::Scalar {
                    ty: RustType::Int(kind),
                    expr: kind.smt_literal(*v, self.ctx.overflow),
                })
            }
            ContractExpr::Str(s) => Ok(SmtVal::Scalar {
                ty: RustType::Str,
                expr: smt_string_literal(s)?,
            }),
            ContractExpr::Ident(name) => self.lower_ident(name, env, expected),
            ContractExpr::Field { base, field } => match self.lower(base, env, None)? {
                SmtVal::Struct { fields, .. } => fields
                    .get(field)
                    .cloned()
                    .ok_or_else(|| format!("unknown field '.{field}' in contract")),
                _ => Err(format!("field '.{field}' on non-struct in contract")),
            },
            ContractExpr::Call { name, args } => self.lower_call(name, args, env, expected),
            ContractExpr::Unary { op, expr } => {
                let inner = self.lower(expr, env, expected)?;
                let (ty, smt) = inner.as_scalar()?;
                match op {
                    UnaryOp::Not => Ok(SmtVal::Scalar {
                        ty: RustType::Bool,
                        expr: format!("(not {smt})"),
                    }),
                    UnaryOp::Neg => match ty {
                        RustType::Int(kind) => Ok(SmtVal::Scalar {
                            ty: RustType::Int(*kind),
                            expr: if is_bv_mode(self.ctx.overflow) {
                                format!("(bvneg {smt})")
                            } else {
                                format!("(- {smt})")
                            },
                        }),
                        _ => Err("unary `-` on non-integer in contract".to_string()),
                    },
                }
            }
            ContractExpr::IsVariant {
                expr,
                negated,
                variant,
            } => {
                let target = self.lower(expr, env, None)?;
                let raw = match (&target, variant.as_str()) {
                    (SmtVal::Option { is_some, .. }, "Some") => is_some.clone(),
                    (SmtVal::Option { is_some, .. }, "None") => format!("(not {is_some})"),
                    (SmtVal::Result { is_ok, .. }, "Ok") => is_ok.clone(),
                    (SmtVal::Result { is_ok, .. }, "Err") => format!("(not {is_ok})"),
                    _ => {
                        let ev = self
                            .ctx
                            .resolve_enum_variant(variant)
                            .ok_or_else(|| format!("unknown variant '{variant}' in 'is' check"))?;
                        SmtVal::eq_smt(&target, &ev, self.ctx.overflow)?
                    }
                };
                Ok(SmtVal::Scalar {
                    ty: RustType::Bool,
                    expr: if *negated {
                        format!("(not {raw})")
                    } else {
                        raw
                    },
                })
            }
            ContractExpr::IfThenElse {
                cond,
                then_expr,
                else_expr,
            } => {
                let c = self.lower(cond, env, Some(&RustType::Bool))?;
                let (_, c_smt) = c.as_scalar()?;
                let c_smt = c_smt.to_string();
                let t = self.with_guard(&c_smt, |s| s.lower(then_expr, env, expected))?;
                let e = self.with_guard(&format!("(not {c_smt})"), |s| {
                    s.lower(else_expr, env, expected)
                })?;
                SmtVal::ite(&c_smt, &t, &e, self.ctx.overflow)
            }
            ContractExpr::Binary { op, lhs, rhs } => self.lower_binop(*op, lhs, rhs, env, expected),
        }
    }

    fn lower_ident(
        &self,
        name: &str,
        env: &BTreeMap<String, SmtVal>,
        expected: Option<&RustType>,
    ) -> Result<SmtVal, String> {
        if name == "None" {
            let inner = match expected {
                Some(RustType::Option(t)) => (**t).clone(),
                _ => match &self.ctx.ret_type {
                    RustType::Option(t) => (**t).clone(),
                    _ => return Err("cannot infer type of `None` in contract".to_string()),
                },
            };
            return Ok(SmtVal::Option {
                is_some: "false".to_string(),
                value: Box::new(inner.default_smt_val(self.ctx.overflow)),
                inner_ty: inner,
            });
        }
        if let Some(v) = env.get(name) {
            return Ok(v.clone());
        }
        if let Some(&cval) = self.ctx.constants.get(name) {
            let kind = infer_int_kind("", expected);
            return Ok(SmtVal::Scalar {
                ty: RustType::Int(kind),
                expr: kind.smt_literal(cval, self.ctx.overflow),
            });
        }
        if let Some(ev) = self.ctx.resolve_enum_variant(name) {
            return Ok(ev);
        }
        Err(format!(
            "unknown identifier '{name}' in contract expression"
        ))
    }

    fn lower_call(
        &mut self,
        name: &str,
        args: &[ContractExpr],
        env: &BTreeMap<String, SmtVal>,
        expected: Option<&RustType>,
    ) -> Result<SmtVal, String> {
        match name {
            "old" if args.len() == 1 => self.lower(&args[0], &self.ctx.old_env, expected),
            "Some" if args.len() == 1 => {
                let inner_hint = match expected {
                    Some(RustType::Option(t)) => Some((**t).clone()),
                    _ => None,
                };
                let val = self.lower(&args[0], env, inner_hint.as_ref())?;
                if let Some(ref exp_inner) = inner_hint
                    && !types_compatible(&val.rust_type(), exp_inner, self.ctx.overflow)
                {
                    return Err(format!(
                        "mismatched `Some(...)` payload type in contract (expected {exp_inner:?}, got {:?})",
                        val.rust_type()
                    ));
                }
                let inner_ty = val.rust_type();
                Ok(SmtVal::Option {
                    inner_ty,
                    is_some: "true".to_string(),
                    value: Box::new(val),
                })
            }
            "Ok" | "Err" if args.len() == 1 => {
                self.lower_result_ctor(name == "Ok", &args[0], env, expected)
            }
            "unwrap" if args.len() == 1 => match self.lower(&args[0], env, None)? {
                SmtVal::Option { value, .. } => Ok(*value),
                SmtVal::Result { ok, .. } => Ok(*ok),
                _ => Err("`unwrap(...)` requires Option or Result in contract".to_string()),
            },
            "unwrap_or" if args.len() == 2 => match self.lower(&args[0], env, None)? {
                SmtVal::Option {
                    inner_ty: ty,
                    is_some: tag,
                    value: inner,
                }
                | SmtVal::Result {
                    ok_ty: ty,
                    is_ok: tag,
                    ok: inner,
                    ..
                } => {
                    let def = self.with_guard(&format!("(not {tag})"), |s| {
                        s.lower(&args[1], env, Some(&ty))
                    })?;
                    SmtVal::ite(&tag, &inner, &def, self.ctx.overflow)
                }
                _ => Err("`unwrap_or(...)` requires Option or Result in contract".to_string()),
            },
            "starts_with" | "ends_with" | "contains" | "is_empty" | "is_ascii" | "len" => {
                self.lower_str_call(name, args, env)
            }
            _ => Err(format!("unsupported contract function '{name}'")),
        }
    }

    fn lower_result_ctor(
        &mut self,
        is_ok: bool,
        arg: &ContractExpr,
        env: &BTreeMap<String, SmtVal>,
        expected: Option<&RustType>,
    ) -> Result<SmtVal, String> {
        let label = if is_ok { "Ok" } else { "Err" };
        let Some(RustType::Result(o, e)) = expected else {
            return Err(format!(
                "cannot infer `Result` type for `{label}(...)` in contract"
            ));
        };
        let expected_ok = (**o).clone();
        let expected_err = (**e).clone();
        let (ok, err, ok_ty, err_ty) = if is_ok {
            let ok_val = self.lower(arg, env, Some(&expected_ok))?;
            let actual_ok = ok_val.rust_type();
            if !types_compatible(&actual_ok, &expected_ok, self.ctx.overflow) {
                return Err(format!(
                    "mismatched `Ok(...)` payload type in contract (expected {expected_ok:?}, got {actual_ok:?})"
                ));
            }
            (
                ok_val,
                expected_err.default_smt_val(self.ctx.overflow),
                actual_ok,
                expected_err,
            )
        } else {
            let err_val = self.lower(arg, env, Some(&expected_err))?;
            let actual_err = err_val.rust_type();
            if !types_compatible(&actual_err, &expected_err, self.ctx.overflow) {
                return Err(format!(
                    "mismatched `Err(...)` payload type in contract (expected {expected_err:?}, got {actual_err:?})"
                ));
            }
            (
                expected_ok.default_smt_val(self.ctx.overflow),
                err_val,
                expected_ok,
                actual_err,
            )
        };
        Ok(SmtVal::Result {
            is_ok: if is_ok { "true" } else { "false" }.to_string(),
            ok: Box::new(ok),
            err: Box::new(err),
            ok_ty,
            err_ty,
        })
    }

    fn lower_str_call(
        &mut self,
        name: &str,
        args: &[ContractExpr],
        env: &BTreeMap<String, SmtVal>,
    ) -> Result<SmtVal, String> {
        match name {
            "starts_with" | "ends_with" | "contains" if args.len() == 2 => {
                let target = self.lower(&args[0], env, Some(&RustType::Str))?;
                let pat = self.lower(&args[1], env, Some(&RustType::Str))?;
                let (RustType::Str, t_smt) = target.as_scalar()? else {
                    return Err(format!("`{name}(s, p)` requires a string first argument"));
                };
                let (RustType::Str, p_smt) = pat.as_scalar()? else {
                    return Err(format!("`{name}(s, p)` requires a string second argument"));
                };
                let expr = match name {
                    "starts_with" => format!("(str.prefixof {p_smt} {t_smt})"),
                    "ends_with" => format!("(str.suffixof {p_smt} {t_smt})"),
                    _ => format!("(str.contains {t_smt} {p_smt})"),
                };
                Ok(SmtVal::Scalar {
                    ty: RustType::Bool,
                    expr,
                })
            }
            "is_empty" | "is_ascii" if args.len() == 1 => {
                let target = self.lower(&args[0], env, Some(&RustType::Str))?;
                let (RustType::Str, t_smt) = target.as_scalar()? else {
                    return Err(format!("`{name}(s)` requires a string argument"));
                };
                let expr = if name == "is_empty" {
                    format!("(= {t_smt} \"\")")
                } else {
                    smt_is_ascii_expr(t_smt)
                };
                Ok(SmtVal::Scalar {
                    ty: RustType::Bool,
                    expr,
                })
            }
            "len" if args.len() == 1 => {
                if is_bv_mode(self.ctx.overflow) {
                    return Err(
                        "`len(str)` is not supported in bit-vector overflow mode (fail-closed)"
                            .to_string(),
                    );
                }
                let target = self.lower(&args[0], env, Some(&RustType::Str))?;
                let (RustType::Str, t_smt) = target.as_scalar()? else {
                    return Err("`len(s)` requires a string argument".to_string());
                };
                push_obligation(
                    self.obligations,
                    &self.guard,
                    "contract len(str) UTF-8 byte-length soundness (requires is_ascii)",
                    smt_is_ascii_expr(t_smt),
                );
                Ok(SmtVal::Scalar {
                    ty: RustType::Int(IntKind {
                        signed: false,
                        bits: self.ctx.ptr_bits,
                    }),
                    expr: format!("(str.len {t_smt})"),
                })
            }
            _ => Err(format!(
                "wrong arity ({}) for string contract predicate '{name}'",
                args.len()
            )),
        }
    }

    fn lower_binop(
        &mut self,
        op: BinOp,
        lhs: &ContractExpr,
        rhs: &ContractExpr,
        env: &BTreeMap<String, SmtVal>,
        expected: Option<&RustType>,
    ) -> Result<SmtVal, String> {
        if matches!(op, BinOp::And | BinOp::Or | BinOp::Implies) {
            let l = self.lower(lhs, env, Some(&RustType::Bool))?;
            let (_, ls) = l.as_scalar()?;
            let ls = ls.to_string();
            let rhs_extra = if op == BinOp::Or {
                format!("(not {ls})")
            } else {
                ls.clone()
            };
            let r = self.with_guard(&rhs_extra, |s| s.lower(rhs, env, Some(&RustType::Bool)))?;
            let (_, rs) = r.as_scalar()?;
            let smt_op = match op {
                BinOp::And => "and",
                BinOp::Or => "or",
                _ => "=>",
            };
            return Ok(SmtVal::Scalar {
                ty: RustType::Bool,
                expr: format!("({smt_op} {ls} {rs})"),
            });
        }
        let is_arith = matches!(
            op,
            BinOp::Add
                | BinOp::Sub
                | BinOp::Mul
                | BinOp::Div
                | BinOp::Rem
                | BinOp::BitAnd
                | BinOp::BitOr
                | BinOp::BitXor
                | BinOp::Shl
                | BinOp::Shr
        );
        let operand_expected = if is_arith {
            expected.filter(|t| matches!(t, RustType::Int(_)))
        } else {
            None
        };
        let (l, r) = if operand_expected.is_none()
            && is_untyped_contract_expr(lhs, self.ctx, env)
            && !is_untyped_contract_expr(rhs, self.ctx, env)
        {
            let rv = self.lower(rhs, env, None)?;
            let lhs_hint = rv.rust_type();
            (self.lower(lhs, env, Some(&lhs_hint))?, rv)
        } else {
            let lv = self.lower(lhs, env, operand_expected)?;
            let rhs_hint = lv.rust_type();
            (lv, self.lower(rhs, env, Some(&rhs_hint))?)
        };
        if matches!(op, BinOp::Eq | BinOp::Ne) {
            let eq = SmtVal::eq_smt(&l, &r, self.ctx.overflow)?;
            return Ok(SmtVal::Scalar {
                ty: RustType::Bool,
                expr: if op == BinOp::Ne {
                    format!("(not {eq})")
                } else {
                    eq
                },
            });
        }
        emit_contract_int_binop(op, &l, &r, self.ctx.overflow)
    }
}

fn is_untyped_contract_expr(
    expr: &ContractExpr,
    ctx: &LowerCtx<'_>,
    env: &BTreeMap<String, SmtVal>,
) -> bool {
    match expr {
        ContractExpr::Int(_) => true,
        ContractExpr::Ident(name) => {
            name == "None" || (!env.contains_key(name) && ctx.constants.contains_key(name))
        }
        ContractExpr::Unary {
            op: UnaryOp::Neg,
            expr,
        } => is_untyped_contract_expr(expr, ctx, env),
        ContractExpr::Binary {
            op:
                BinOp::Add
                | BinOp::Sub
                | BinOp::Mul
                | BinOp::Div
                | BinOp::Rem
                | BinOp::BitAnd
                | BinOp::BitOr
                | BinOp::BitXor
                | BinOp::Shl
                | BinOp::Shr,
            lhs,
            rhs,
        } => is_untyped_contract_expr(lhs, ctx, env) && is_untyped_contract_expr(rhs, ctx, env),
        ContractExpr::Call { name, args } if args.len() == 1 => {
            matches!(name.as_str(), "Ok" | "Err")
                || (name == "Some" && is_untyped_contract_expr(&args[0], ctx, env))
        }
        _ => false,
    }
}
