//! Lowering of `syn` Rust function bodies into SMT-LIB2 with path-sensitive safety obligations.

use std::collections::BTreeMap;

use syn::{BinOp as SynBinOp, Block, Expr, ExprIf, ExprLit, Lit, Pat, Stmt, UnOp};

use crate::analyzer::ParsedModule;
use crate::smt::expr::ContractExpr;
use crate::smt::ops::{emit_int_binop, emit_int_cmp, push_obligation};
use crate::smt::types::{RustType, SmtVal, infer_int_kind, is_bv_mode};
use crate::smt::{calls, contract_lower, pattern};
use crate::spec::{OverflowMode, PanicMode};

/// Lowering context carrying active bindings, path condition, and collected obligations.
pub struct LowerCtx<'a> {
    /// Overflow checking mode.
    pub overflow: OverflowMode,
    /// Panic-freedom mode.
    pub panic_mode: PanicMode,
    /// Parsed Rust module (enums & structs).
    pub module: &'a ParsedModule,
    /// Constant integer values from `## Constants`.
    pub constants: BTreeMap<String, i128>,
    /// Active variable environment.
    pub env: BTreeMap<String, SmtVal>,
    /// Pre-state snapshot for `old(...)`.
    pub old_env: BTreeMap<String, SmtVal>,
    /// Expected return type of the current function.
    pub ret_type: RustType,
    /// Conjunction of branch conditions reaching the current point.
    pub path_cond: String,
    /// Proof obligations `(description, smt_bool_formula)`.
    pub obligations: Vec<(String, String)>,
    /// Early `return` values `(guard_cond, val, env_at_return)`.
    pub early_returns: Vec<(String, SmtVal, BTreeMap<String, SmtVal>)>,
    /// `true` if the current branch already unconditionally exited.
    pub terminated: bool,
}

impl LowerCtx<'_> {
    /// Joins the current path condition with an additional guard.
    pub fn and_path(&self, extra: &str) -> String {
        if self.path_cond == "true" {
            extra.to_string()
        } else {
            format!("(and {} {extra})", self.path_cond)
        }
    }

    /// Resolves an enum variant (`Enum::Variant` or unique bare `Variant`) to its discriminant `SmtVal`.
    pub fn resolve_enum_variant(&self, name: &str) -> Option<SmtVal> {
        if let Some((enum_name, var_name)) = name.split_once("::") {
            let variants = self.module.enums.get(enum_name)?;
            let idx = variants.iter().position(|v| v == var_name)?;
            return Some(SmtVal::Scalar {
                ty: RustType::Enum {
                    name: enum_name.to_string(),
                    variants: variants.clone(),
                },
                expr: idx.to_string(),
            });
        }
        let mut found = None;
        for (enum_name, variants) in &self.module.enums {
            if let Some(idx) = variants.iter().position(|v| v == name) {
                if found.is_some() {
                    return None;
                }
                found = Some(SmtVal::Scalar {
                    ty: RustType::Enum {
                        name: enum_name.clone(),
                        variants: variants.clone(),
                    },
                    expr: idx.to_string(),
                });
            }
        }
        found
    }

    /// Lowers a VerifiedMark contract expression in `env`.
    pub fn lower_contract(
        &self,
        expr: &ContractExpr,
        env: &BTreeMap<String, SmtVal>,
        expected: Option<&RustType>,
    ) -> Result<SmtVal, String> {
        contract_lower::lower_contract(self, expr, env, expected)
    }

    /// Lowers a Rust [`Block`] into its final return [`SmtVal`].
    pub fn lower_block(
        &mut self,
        block: &Block,
        expected: Option<&RustType>,
    ) -> Result<SmtVal, String> {
        let mut last_val = SmtVal::Unit;
        for (idx, stmt) in block.stmts.iter().enumerate() {
            if self.terminated {
                break;
            }
            let is_last = idx + 1 == block.stmts.len();
            match stmt {
                Stmt::Local(local) => {
                    let Some(init) = &local.init else {
                        return Err(
                            "uninitialized `let` binding not supported in SMT lowering".to_string()
                        );
                    };
                    let val = self.lower_rust_expr(&init.expr, None)?;
                    if let Pat::Ident(pi) = &local.pat {
                        self.env.insert(pi.ident.to_string(), val);
                    } else if let Pat::Type(pt) = &local.pat
                        && let Pat::Ident(pi) = &*pt.pat
                    {
                        self.env.insert(pi.ident.to_string(), val);
                    } else {
                        return Err(
                            "unsupported pattern in `let` binding (fail-closed)".to_string()
                        );
                    }
                }
                Stmt::Expr(expr, semi) => {
                    let hint = if is_last && semi.is_none() {
                        expected
                    } else {
                        None
                    };
                    let val = self.lower_rust_expr(expr, hint)?;
                    if is_last && semi.is_none() {
                        last_val = val;
                    }
                }
                Stmt::Macro(m) => calls::lower_macro(self, &m.mac)?,
                Stmt::Item(_) => {
                    return Err(
                        "nested item inside function body not supported in SMT lowering"
                            .to_string(),
                    );
                }
            }
        }
        Ok(last_val)
    }

    /// Finalizes a function body by folding early `return` values AND post-state envs over `tail`.
    pub fn finalize_returns(
        &self,
        tail: SmtVal,
    ) -> Result<(SmtVal, BTreeMap<String, SmtVal>), String> {
        let mut acc_val = tail;
        let mut acc_env = self.env.clone();
        for (guard, ret_val, ret_env) in self.early_returns.iter().rev() {
            acc_val = SmtVal::ite(guard, ret_val, &acc_val)?;
            let mut merged_env = BTreeMap::new();
            for (k, av) in &acc_env {
                if let Some(rv) = ret_env.get(k) {
                    merged_env.insert(k.clone(), SmtVal::ite(guard, rv, av)?);
                } else {
                    merged_env.insert(k.clone(), av.clone());
                }
            }
            acc_env = merged_env;
        }
        Ok((acc_val, acc_env))
    }

    /// Lowers a Rust `syn::Expr` into an [`SmtVal`].
    pub fn lower_rust_expr(
        &mut self,
        expr: &Expr,
        expected: Option<&RustType>,
    ) -> Result<SmtVal, String> {
        match expr {
            Expr::Paren(p) => self.lower_rust_expr(&p.expr, expected),
            Expr::Group(g) => self.lower_rust_expr(&g.expr, expected),
            Expr::Block(b) => self.lower_block(&b.block, expected),
            Expr::Lit(lit) => self.lower_lit(lit, expected),
            Expr::Path(p) => self.lower_path(p, expected),
            Expr::Unary(u) => self.lower_unary(u, expected),
            Expr::Binary(b) => self.lower_binary(b, expected),
            Expr::If(if_expr) => self.lower_if(if_expr, expected),
            Expr::Match(m) => pattern::lower_match(self, m, expected),
            Expr::Call(call) => calls::lower_call(self, call, expected),
            Expr::MethodCall(mc) => calls::lower_method_call(self, mc, expected),
            Expr::Field(f) => {
                let base = self.lower_rust_expr(&f.base, None)?;
                let fname = match &f.member {
                    syn::Member::Named(id) => id.to_string(),
                    syn::Member::Unnamed(idx) => idx.index.to_string(),
                };
                match base {
                    SmtVal::Struct { fields, .. } => fields
                        .get(&fname)
                        .cloned()
                        .ok_or_else(|| format!("unknown struct field '.{fname}'")),
                    _ => Err(format!("field access '.{fname}' on non-struct value")),
                }
            }
            Expr::Return(ret) => {
                let val = if let Some(inner) = &ret.expr {
                    self.lower_rust_expr(inner, Some(&self.ret_type.clone()))?
                } else {
                    SmtVal::Unit
                };
                self.early_returns
                    .push((self.path_cond.clone(), val.clone(), self.env.clone()));
                self.terminated = true;
                Ok(val)
            }
            Expr::Assign(assign) => calls::lower_assign(self, assign),
            Expr::Macro(m) => {
                calls::lower_macro(self, &m.mac)?;
                Ok(expected.map_or(SmtVal::Unit, |t| t.default_smt_val(self.overflow)))
            }
            Expr::Reference(r) => self.lower_rust_expr(&r.expr, expected),
            _ => Err("unsupported Rust expression in SMT lowering (fail-closed)".to_string()),
        }
    }

    /// Lowers a Rust literal expression.
    pub fn lower_lit(&self, lit: &ExprLit, expected: Option<&RustType>) -> Result<SmtVal, String> {
        match &lit.lit {
            Lit::Bool(b) => Ok(SmtVal::Scalar {
                ty: RustType::Bool,
                expr: if b.value { "true" } else { "false" }.to_string(),
            }),
            Lit::Int(i) => {
                let val: i128 = i
                    .base10_parse()
                    .map_err(|e| format!("invalid integer literal: {e}"))?;
                let kind = infer_int_kind(i.suffix(), expected);
                Ok(SmtVal::Scalar {
                    ty: RustType::Int(kind),
                    expr: kind.smt_literal(val, self.overflow),
                })
            }
            _ => Err("unsupported literal kind in SMT lowering (fail-closed)".to_string()),
        }
    }

    fn lower_path(
        &self,
        path: &syn::ExprPath,
        expected: Option<&RustType>,
    ) -> Result<SmtVal, String> {
        let joined = path
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect::<Vec<_>>()
            .join("::");
        if joined == "None" {
            let inner = match expected {
                Some(RustType::Option(inner)) => (**inner).clone(),
                _ => match &self.ret_type {
                    RustType::Option(inner) => (**inner).clone(),
                    _ => return Err("cannot infer type of `None`".to_string()),
                },
            };
            return Ok(SmtVal::Option {
                is_some: "false".to_string(),
                value: Box::new(inner.default_smt_val(self.overflow)),
                inner_ty: inner,
            });
        }
        if let Some(val) = self.env.get(&joined) {
            return Ok(val.clone());
        }
        if let Some(&cval) = self.constants.get(&joined) {
            let kind = infer_int_kind("", expected);
            return Ok(SmtVal::Scalar {
                ty: RustType::Int(kind),
                expr: kind.smt_literal(cval, self.overflow),
            });
        }
        if let Some(ev) = self.resolve_enum_variant(&joined) {
            return Ok(ev);
        }
        Err(format!(
            "unknown identifier or path '{joined}' in SMT lowering"
        ))
    }

    fn lower_unary(
        &mut self,
        u: &syn::ExprUnary,
        expected: Option<&RustType>,
    ) -> Result<SmtVal, String> {
        let inner = self.lower_rust_expr(&u.expr, expected)?;
        let (ty, smt) = inner.as_scalar()?;
        match u.op {
            UnOp::Not(_) => match ty {
                RustType::Bool => Ok(SmtVal::Scalar {
                    ty: RustType::Bool,
                    expr: format!("(not {smt})"),
                }),
                RustType::Int(kind) if is_bv_mode(self.overflow) => Ok(SmtVal::Scalar {
                    ty: RustType::Int(*kind),
                    expr: format!("(bvnot {smt})"),
                }),
                _ => Err("bitwise `!` on integer requires `- Overflow: bv`".to_string()),
            },
            UnOp::Neg(_) => match ty {
                RustType::Int(kind) if kind.signed => {
                    if is_bv_mode(self.overflow) {
                        Ok(SmtVal::Scalar {
                            ty: RustType::Int(*kind),
                            expr: format!("(bvneg {smt})"),
                        })
                    } else {
                        let expr = format!("(- {smt})");
                        if self.overflow == OverflowMode::Checked {
                            push_obligation(
                                &mut self.obligations,
                                &self.path_cond,
                                "checked unary negation overflow",
                                kind.int_range_assertion(&expr),
                            );
                        }
                        Ok(SmtVal::Scalar {
                            ty: RustType::Int(*kind),
                            expr,
                        })
                    }
                }
                _ => Err("unary `-` requires signed integer".to_string()),
            },
            _ => Err("unsupported unary operator (fail-closed)".to_string()),
        }
    }

    fn lower_binary(
        &mut self,
        b: &syn::ExprBinary,
        expected: Option<&RustType>,
    ) -> Result<SmtVal, String> {
        if let Some(op) = match b.op {
            SynBinOp::AddAssign(_) => Some("+"),
            SynBinOp::SubAssign(_) => Some("-"),
            SynBinOp::MulAssign(_) => Some("*"),
            _ => None,
        } {
            return calls::lower_compound_assign(self, op, &b.left, &b.right);
        }
        if matches!(b.op, SynBinOp::And(_) | SynBinOp::Or(_)) {
            let lhs = self.lower_rust_expr(&b.left, Some(&RustType::Bool))?;
            let (_, l_smt) = lhs.as_scalar()?;
            let l_smt = l_smt.to_string();
            let saved = self.path_cond.clone();
            self.path_cond = if matches!(b.op, SynBinOp::And(_)) {
                self.and_path(&l_smt)
            } else {
                self.and_path(&format!("(not {l_smt})"))
            };
            let rhs = self.lower_rust_expr(&b.right, Some(&RustType::Bool))?;
            self.path_cond = saved;
            let (_, r_smt) = rhs.as_scalar()?;
            let op = if matches!(b.op, SynBinOp::And(_)) {
                "and"
            } else {
                "or"
            };
            return Ok(SmtVal::Scalar {
                ty: RustType::Bool,
                expr: format!("({op} {l_smt} {r_smt})"),
            });
        }
        let lhs = self.lower_rust_expr(&b.left, expected)?;
        let rhs_hint = Some(lhs.rust_type());
        let rhs = self.lower_rust_expr(&b.right, rhs_hint.as_ref())?;
        match b.op {
            SynBinOp::Eq(_) => Ok(SmtVal::Scalar {
                ty: RustType::Bool,
                expr: SmtVal::eq_smt(&lhs, &rhs)?,
            }),
            SynBinOp::Ne(_) => Ok(SmtVal::Scalar {
                ty: RustType::Bool,
                expr: format!("(not {})", SmtVal::eq_smt(&lhs, &rhs)?),
            }),
            SynBinOp::Lt(_) | SynBinOp::Le(_) | SynBinOp::Gt(_) | SynBinOp::Ge(_) => {
                let (RustType::Int(kind), l_smt) = lhs.as_scalar()? else {
                    return Err("ordering comparison on non-integer".to_string());
                };
                let (_, r_smt) = rhs.as_scalar()?;
                let op = match b.op {
                    SynBinOp::Lt(_) => "<",
                    SynBinOp::Le(_) => "<=",
                    SynBinOp::Gt(_) => ">",
                    _ => ">=",
                };
                emit_int_cmp(op, *kind, l_smt, r_smt, self.overflow)
            }
            _ => {
                let (RustType::Int(kind), l_smt) = lhs.as_scalar()? else {
                    return Err("arithmetic/bitwise op on non-integer".to_string());
                };
                let (_, r_smt) = rhs.as_scalar()?;
                let op = match b.op {
                    SynBinOp::Add(_) => "+",
                    SynBinOp::Sub(_) => "-",
                    SynBinOp::Mul(_) => "*",
                    SynBinOp::Div(_) => "/",
                    SynBinOp::Rem(_) => "%",
                    SynBinOp::BitAnd(_) => "&",
                    SynBinOp::BitOr(_) => "|",
                    SynBinOp::BitXor(_) => "^",
                    SynBinOp::Shl(_) => "<<",
                    SynBinOp::Shr(_) => ">>",
                    _ => return Err("unsupported binary operator (fail-closed)".to_string()),
                };
                emit_int_binop(
                    op,
                    *kind,
                    l_smt,
                    r_smt,
                    self.overflow,
                    &self.path_cond,
                    &mut self.obligations,
                )
            }
        }
    }

    fn lower_if(
        &mut self,
        if_expr: &ExprIf,
        expected: Option<&RustType>,
    ) -> Result<SmtVal, String> {
        let cond_val = self.lower_rust_expr(&if_expr.cond, Some(&RustType::Bool))?;
        let (_, cond_smt) = cond_val.as_scalar()?;
        let cond_smt = cond_smt.to_string();

        let saved_path = self.path_cond.clone();
        let saved_env = self.env.clone();

        self.path_cond = self.and_path(&cond_smt);
        self.terminated = false;
        let then_val = self.lower_block(&if_expr.then_branch, expected)?;
        let then_term = self.terminated;
        let then_env = self.env.clone();

        self.path_cond = saved_path.clone();
        self.env = saved_env.clone();
        self.path_cond = self.and_path(&format!("(not {cond_smt})"));
        self.terminated = false;

        let (else_val, else_term, else_env) = if let Some((_, else_branch)) = &if_expr.else_branch {
            let v = self.lower_rust_expr(else_branch, expected)?;
            (v, self.terminated, self.env.clone())
        } else {
            (SmtVal::Unit, false, saved_env)
        };

        self.path_cond = if then_term && !else_term {
            if saved_path == "true" {
                format!("(not {cond_smt})")
            } else {
                format!("(and {saved_path} (not {cond_smt}))")
            }
        } else if else_term && !then_term {
            if saved_path == "true" {
                cond_smt.clone()
            } else {
                format!("(and {saved_path} {cond_smt})")
            }
        } else {
            saved_path
        };
        self.terminated = then_term && else_term;

        let mut merged_env = BTreeMap::new();
        for (k, tv) in &then_env {
            if let Some(ev) = else_env.get(k) {
                let merged = if then_term && !else_term {
                    ev.clone()
                } else if else_term && !then_term {
                    tv.clone()
                } else {
                    SmtVal::ite(&cond_smt, tv, ev)?
                };
                merged_env.insert(k.clone(), merged);
            }
        }
        self.env = merged_env;

        if then_term && !else_term {
            Ok(else_val)
        } else if else_term && !then_term {
            Ok(then_val)
        } else {
            SmtVal::ite(&cond_smt, &then_val, &else_val)
        }
    }
}
