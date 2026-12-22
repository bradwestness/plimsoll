//! Lowering of VerifiedMark [`ContractExpr`] expressions into [`SmtVal`].

use std::collections::{BTreeMap, BTreeSet};

/// Auxiliary SMT-LIB2 declarations and sound axioms generated while lowering contract
/// quantifiers (`count`, `permutation`).
#[derive(Debug, Default)]
pub struct ContractAux {
    /// Ordered helper declarations (`define-fun`, `define-fun-rec`).
    pub decls: Vec<String>,
    /// Deduplication set for shared declarations (e.g. `__plimsoll_seq_count_*`).
    pub declared_names: BTreeSet<String>,
    /// Sound mathematical axioms paired with recursive `count` helpers.
    pub assumptions: Vec<String>,
    /// Globally unique counter across all contract lowering calls on a `LowerCtx`.
    pub quant_counter: usize,
}

impl ContractAux {
    /// Registers a named declaration at most once.
    pub fn push_unique_decl(&mut self, key: &str, decl: String) {
        if self.declared_names.insert(key.to_string()) {
            self.decls.push(decl);
        }
    }

    /// Allocates a fresh quantifier/helper identifier.
    pub fn next_id(&mut self) -> usize {
        let id = self.quant_counter;
        self.quant_counter += 1;
        id
    }

    /// Merges declarations and assumptions from a child `LowerCtx` into `self`.
    pub fn extend_from(&mut self, other: &Self) {
        for d in &other.decls {
            if !self.decls.contains(d) {
                self.decls.push(d.clone());
            }
        }
        self.declared_names
            .extend(other.declared_names.iter().cloned());
        for a in &other.assumptions {
            if !self.assumptions.contains(a) {
                self.assumptions.push(a.clone());
            }
        }
        self.quant_counter = self.quant_counter.max(other.quant_counter);
    }
}

use crate::smt::contract_calls::lower_contract_call;
use crate::smt::expr::{BinOp, ContractExpr, UnaryOp};
use crate::smt::lower::LowerCtx;
use crate::smt::ops::emit_contract_int_binop;
use crate::smt::slices::{lower_contract_u8_byte, smt_bytes_from_u8_vals, smt_bytes_literal};
use crate::smt::types::{RustType, infer_int_kind, is_bv_mode, smt_string_literal};
use crate::smt::value::{SmtVal, validate_int_literal};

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
        bound_vars: Vec::new(),
    };
    scope.lower(expr, env, expected)
}

pub(crate) struct ContractScope<'a, 'b> {
    pub(crate) ctx: &'a LowerCtx<'a>,
    pub(crate) guard: String,
    pub(crate) obligations: &'b mut Vec<(String, String)>,
    pub(crate) bound_vars: Vec<(String, String)>,
}

impl ContractScope<'_, '_> {
    pub(crate) fn with_guard<T>(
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

    pub(crate) fn lower(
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
                let kind = infer_int_kind("", expected, self.ctx.ptr_bits);
                if is_bv_mode(self.ctx.overflow) {
                    validate_int_literal(kind, *v)?;
                }
                Ok(SmtVal::Scalar {
                    ty: RustType::Int(kind),
                    expr: kind.smt_literal(*v, self.ctx.overflow),
                })
            }
            ContractExpr::Str(s) => Ok(SmtVal::Scalar {
                ty: RustType::Str,
                expr: smt_string_literal(s)?,
            }),
            ContractExpr::Bytes(b) => Ok(SmtVal::Scalar {
                ty: RustType::Bytes,
                expr: smt_bytes_literal(b),
            }),
            ContractExpr::ByteList(elems) => {
                let mut vals = Vec::with_capacity(elems.len());
                for elem in elems {
                    vals.push(lower_contract_u8_byte(self, elem, env)?);
                }
                Ok(SmtVal::Scalar {
                    ty: RustType::Bytes,
                    expr: smt_bytes_from_u8_vals(&vals, self.ctx.overflow)?,
                })
            }
            ContractExpr::Ident(name) => self.lower_ident(name, env, expected),
            ContractExpr::Field { base, field } => match self.lower(base, env, None)? {
                SmtVal::Struct { fields, .. } => fields
                    .get(field)
                    .cloned()
                    .ok_or_else(|| format!("unknown field '.{field}' in contract")),
                _ => Err(format!("field '.{field}' on non-struct in contract")),
            },
            ContractExpr::Call { name, args } => {
                lower_contract_call(self, name, args, env, expected)
            }
            ContractExpr::Unary { op, expr } => self.lower_unary(*op, expr, env, expected),
            ContractExpr::IsVariant {
                expr,
                negated,
                variant,
            } => self.lower_is_variant(expr, *negated, variant, env),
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

    fn lower_unary(
        &mut self,
        op: UnaryOp,
        expr: &ContractExpr,
        env: &BTreeMap<String, SmtVal>,
        expected: Option<&RustType>,
    ) -> Result<SmtVal, String> {
        if op == UnaryOp::Neg
            && let ContractExpr::Int(v) = expr
        {
            let kind = infer_int_kind("", expected, self.ctx.ptr_bits);
            let neg = v
                .checked_neg()
                .ok_or_else(|| format!("integer literal -{v} overflows i128"))?;
            if is_bv_mode(self.ctx.overflow) {
                validate_int_literal(kind, neg)?;
            }
            return Ok(SmtVal::Scalar {
                ty: RustType::Int(kind),
                expr: kind.smt_literal(neg, self.ctx.overflow),
            });
        }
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

    fn lower_is_variant(
        &mut self,
        expr: &ContractExpr,
        negated: bool,
        variant: &str,
        env: &BTreeMap<String, SmtVal>,
    ) -> Result<SmtVal, String> {
        let target = self.lower(expr, env, None)?;
        let raw = match (&target, variant) {
            (SmtVal::Option { is_some, .. }, "Some") => is_some.clone(),
            (SmtVal::Option { is_some, .. }, "None") => format!("(not {is_some})"),
            (SmtVal::Result { is_ok, .. }, "Ok") => is_ok.clone(),
            (SmtVal::Result { is_ok, .. }, "Err") => format!("(not {is_ok})"),
            (
                SmtVal::PayloadEnum {
                    name: enum_name,
                    variants,
                    tag,
                    ..
                },
                v,
            ) => {
                let var_name = if let Some((en, vn)) = v.split_once("::") {
                    if en != enum_name {
                        return Err(format!(
                            "variant '{v}' does not belong to enum '{enum_name}'"
                        ));
                    }
                    vn
                } else {
                    v
                };
                let idx = variants
                    .iter()
                    .position(|pv| pv.name == var_name)
                    .ok_or_else(|| {
                        format!("unknown variant '{v}' for enum '{enum_name}' in 'is' check")
                    })?;
                format!("(= {tag} {idx})")
            }
            (
                SmtVal::Scalar {
                    ty:
                        RustType::Enum {
                            name: enum_name,
                            variants,
                        },
                    expr: tag,
                },
                v,
            ) => {
                let var_name = if let Some((en, vn)) = v.split_once("::") {
                    if en != enum_name {
                        return Err(format!(
                            "variant '{v}' does not belong to enum '{enum_name}'"
                        ));
                    }
                    vn
                } else {
                    v
                };
                let idx = variants
                    .iter()
                    .position(|vn| vn == var_name)
                    .ok_or_else(|| {
                        format!("unknown variant '{v}' for enum '{enum_name}' in 'is' check")
                    })?;
                format!("(= {tag} {idx})")
            }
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
            expr: if negated { format!("(not {raw})") } else { raw },
        })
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
            let kind = infer_int_kind("", expected, self.ctx.ptr_bits);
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
