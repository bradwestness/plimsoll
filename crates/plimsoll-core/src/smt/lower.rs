//! Lowering of `syn` Rust function bodies into SMT-LIB2 with path-sensitive safety obligations.

use std::cell::RefCell;
use std::collections::BTreeMap;

use syn::{Block, Expr, ExprIf, Pat, Stmt};

use crate::analyzer::ParsedModule;
use crate::analyzer::exports::type_to_compact_string;
use crate::smt::expr::ContractExpr;
use crate::smt::payload::resolve_enum_variant_in_module;
use crate::smt::registry::ImportedScope;
use crate::smt::types::{RustType, SmtVal, infer_int_kind, is_bv_mode};
use crate::smt::value::validate_int_literal;
use crate::smt::{calls, contract_lower, loops, pattern, rust_ops, seq, structs};
use crate::spec::{OverflowMode, PanicMode, PointerWidth, SpecDocument};
pub use contract_lower::ContractAux;

/// Lowering context carrying active bindings, path condition, and collected obligations.
pub struct LowerCtx<'a> {
    /// Overflow checking mode.
    pub overflow: OverflowMode,
    /// Panic-freedom mode.
    pub panic_mode: PanicMode,
    /// Target pointer width in bits (`32` or `64`).
    pub ptr_bits: u32,
    /// Parsed Rust module (enums & structs, merged with imported verified types).
    pub module: &'a ParsedModule,
    /// Current specification document (for intra-module verified calls).
    pub spec: &'a SpecDocument,
    /// Imported verified modules (cross-module pure calls, types, `From` impls, invariants).
    pub imported: &'a ImportedScope,
    /// Name of the function currently being verified (for recursion/cycle detection).
    pub current_fn: String,
    /// Constant integer values from `## Constants`.
    pub constants: BTreeMap<String, i128>,
    /// Active variable environment.
    pub env: BTreeMap<String, SmtVal>,
    /// Pre-state snapshot for `old(...)`.
    pub old_env: BTreeMap<String, SmtVal>,
    /// Expected return type of the current function.
    pub ret_type: RustType,
    /// Enclosing `impl Type` name when lowering an inherent method or `From` impl.
    pub self_type: Option<String>,
    /// Conjunction of branch conditions reaching the current point.
    pub path_cond: String,
    /// Proof obligations `(description, smt_bool_formula)`.
    pub obligations: Vec<(String, String)>,
    /// Watermark pairs `(obligations_end, extra_assumptions_len)` preventing callee postconditions
    /// from being assumed while discharging earlier obligations or the callee's own preconditions.
    pub call_assumption_starts: Vec<(usize, usize)>,
    /// Fresh SMT declarations emitted during modular call lowering.
    pub extra_decls: Vec<String>,
    /// Callee postcondition, range, and congruence assumptions emitted during modular calls.
    pub extra_assumptions: Vec<String>,
    /// Monotonic counter for fresh modular call return symbols.
    pub call_counter: usize,
    /// Earlier pure calls `(canonical_callee_id, arg_vals, ret_val)` for congruence axioms.
    pub prior_calls: Vec<(String, Vec<SmtVal>, SmtVal)>,
    /// Early `return` values `(guard_cond, val, env_at_return)`.
    pub early_returns: Vec<(String, SmtVal, BTreeMap<String, SmtVal>)>,
    /// Stack of lexical block frames mapping shadowed names to their prior outer binding.
    pub shadow_stack: Vec<BTreeMap<String, Option<SmtVal>>>,
    /// `true` if the current branch already unconditionally exited.
    pub terminated: bool,
    /// Current nested `From::from` lowering depth (cycle guard).
    pub from_depth: usize,
    /// Auxiliary SMT declarations/axioms emitted by `count`/`permutation` contract lowering.
    pub contract_aux: RefCell<ContractAux>,
}

impl LowerCtx<'_> {
    /// Returns the prefix length of `self.extra_assumptions` visible to obligation at `obl_idx`.
    pub fn assumption_limit_for_obligation(&self, obl_idx: usize) -> usize {
        for &(obl_end, assump_len) in &self.call_assumption_starts {
            if obl_idx < obl_end {
                return assump_len;
            }
        }
        self.extra_assumptions.len()
    }
    /// Returns the configured [`PointerWidth`] matching `self.ptr_bits`.
    pub fn pointer_width(&self) -> PointerWidth {
        if self.ptr_bits == 32 {
            PointerWidth::Bits32
        } else {
            PointerWidth::Bits64
        }
    }

    /// Joins the current path condition with an additional guard.
    pub fn and_path(&self, extra: &str) -> String {
        if self.path_cond == "true" {
            extra.to_string()
        } else {
            format!("(and {} {extra})", self.path_cond)
        }
    }

    /// Resolves a unit enum variant or a unit variant of a payload enum (`Enum::Variant` or unique bare `Variant`).
    pub fn resolve_enum_variant(&self, name: &str) -> Option<SmtVal> {
        resolve_enum_variant_in_module(
            self.module,
            self.self_type.as_deref(),
            self.pointer_width(),
            self.overflow,
            name,
        )
    }

    /// Lowers a VerifiedMark contract expression in `env` under `guard`, recording soundness obligations.
    pub fn lower_contract(
        &self,
        expr: &ContractExpr,
        env: &BTreeMap<String, SmtVal>,
        expected: Option<&RustType>,
        guard: &str,
        obligations: &mut Vec<(String, String)>,
    ) -> Result<SmtVal, String> {
        contract_lower::lower_contract(self, expr, env, expected, guard, obligations)
    }

    /// Pushes a lexical block scope frame onto `shadow_stack`.
    pub fn push_scope(&mut self) {
        self.shadow_stack.push(BTreeMap::new());
    }

    /// Pops the innermost lexical block scope frame, restoring any shadowed outer bindings.
    pub fn pop_scope(&mut self) {
        if let Some(frame) = self.shadow_stack.pop() {
            restore_frame(&mut self.env, &frame);
        }
    }

    /// Introduces a block-scoped `let` or pattern binding without mutating shadowed outer bindings.
    pub fn bind_local(&mut self, name: String, val: SmtVal) {
        if let Some(frame) = self.shadow_stack.last_mut() {
            frame
                .entry(name.clone())
                .or_insert_with(|| self.env.get(&name).cloned());
        }
        self.env.insert(name, val);
    }

    /// Returns a snapshot of `self.env` with all active local shadow frames unwound to outer scope.
    pub fn unwound_env(&self) -> BTreeMap<String, SmtVal> {
        let mut out = self.env.clone();
        for frame in self.shadow_stack.iter().rev() {
            restore_frame(&mut out, frame);
        }
        out
    }

    /// Lowers a Rust [`Block`] into its final return [`SmtVal`].
    pub fn lower_block(
        &mut self,
        block: &Block,
        expected: Option<&RustType>,
    ) -> Result<SmtVal, String> {
        self.push_scope();
        let res = self.lower_block_stmts(block, expected);
        self.pop_scope();
        res
    }

    fn lower_block_stmts(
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
                    let (name, hint) = match &local.pat {
                        Pat::Wild(_) => (None, None),
                        Pat::Ident(pi) => (Some(pi.ident.to_string()), None),
                        Pat::Type(pt) if matches!(&*pt.pat, Pat::Ident(_) | Pat::Wild(_)) => {
                            let binding = match &*pt.pat {
                                Pat::Ident(pi) => Some(pi.ident.to_string()),
                                _ => None,
                            };
                            let ptr_width = if self.ptr_bits == 32 {
                                PointerWidth::Bits32
                            } else {
                                PointerWidth::Bits64
                            };
                            let parsed = RustType::parse(
                                &type_to_compact_string(&pt.ty),
                                self.module,
                                ptr_width,
                            )
                            .ok();
                            (binding, parsed)
                        }
                        _ => {
                            return Err(
                                "unsupported pattern in `let` binding (fail-closed)".to_string()
                            );
                        }
                    };
                    let val = self.lower_rust_expr(&init.expr, hint.as_ref())?;
                    if let Some(binding) = name {
                        self.bind_local(binding, val);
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
        if self.terminated
            && matches!(last_val, SmtVal::Unit)
            && let Some(ty) = expected
        {
            return Ok(ty.default_smt_val(self.overflow));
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
            acc_val = SmtVal::ite(guard, ret_val, &acc_val, self.overflow)?;
            let mut merged_env = BTreeMap::new();
            for (k, av) in &acc_env {
                if let Some(rv) = ret_env.get(k) {
                    merged_env.insert(k.clone(), SmtVal::ite(guard, rv, av, self.overflow)?);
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
            Expr::Lit(lit) => calls::lower_lit(self, lit, expected),
            Expr::Path(p) => self.lower_path(p, expected),
            Expr::Unary(u) => rust_ops::lower_unary(self, u, expected),
            Expr::Binary(b) => rust_ops::lower_binary(self, b, expected),
            Expr::If(if_expr) => self.lower_if(if_expr, expected),
            Expr::Match(m) => pattern::lower_match(self, m, expected),
            Expr::Call(call) => calls::lower_call(self, call, expected),
            Expr::MethodCall(mc) => calls::lower_method_call(self, mc, expected),
            Expr::Struct(es) => structs::lower_struct_expr(self, es, expected),
            Expr::Try(t) => structs::lower_try_expr(self, t),
            Expr::Array(arr) => seq::lower_array_expr(self, &arr.elems, expected),
            Expr::Index(idx) => seq::lower_index_expr(self, &idx.expr, &idx.index),
            Expr::ForLoop(fl) => loops::lower_for_loop(self, fl),
            Expr::While(_) | Expr::Loop(_) => Err(
                "`while` and `loop` are not supported in SMT lowering; use a bounded `for i in lo..hi` loop (with `// @invariant:` if symbolic) (fail-closed)"
                    .to_string(),
            ),
            Expr::Break(_) | Expr::Continue(_) => {
                Err("`break` and `continue` are not supported in SMT lowering (fail-closed)".to_string())
            }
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
                    .push((self.path_cond.clone(), val.clone(), self.unwound_env()));
                self.terminated = true;
                Ok(val)
            }
            Expr::Assign(assign) => structs::lower_assign(self, assign),
            Expr::Macro(m) => {
                let mac_path = m
                    .mac
                    .path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect::<Vec<_>>()
                    .join("::");
                if matches!(
                    mac_path.as_str(),
                    "matches" | "core::matches" | "std::matches"
                ) {
                    pattern::lower_matches_macro(self, &m.mac)
                } else {
                    calls::lower_macro(self, &m.mac)?;
                    Ok(expected.map_or(SmtVal::Unit, |t| t.default_smt_val(self.overflow)))
                }
            }
            Expr::Reference(r) => self.lower_rust_expr(&r.expr, expected),
            Expr::Tuple(t) if t.elems.is_empty() => Ok(SmtVal::Unit),
            _ => Err("unsupported Rust expression in SMT lowering (fail-closed)".to_string()),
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
            let kind = infer_int_kind("", expected, self.ptr_bits);
            if expected.is_some() || is_bv_mode(self.overflow) {
                validate_int_literal(kind, cval)?;
            }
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
        let early_start = self.early_returns.len();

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

        let mut post_path = if then_term && !else_term {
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
        for (early_guard, _, _) in &self.early_returns[early_start..] {
            post_path = if post_path == "true" {
                format!("(not {early_guard})")
            } else {
                format!("(and {post_path} (not {early_guard}))")
            };
        }
        self.path_cond = post_path;
        self.terminated = then_term && else_term;

        let mut merged_env = BTreeMap::new();
        for (k, tv) in &then_env {
            if let Some(ev) = else_env.get(k) {
                let merged = if then_term && !else_term {
                    ev.clone()
                } else if else_term && !then_term {
                    tv.clone()
                } else {
                    SmtVal::ite(&cond_smt, tv, ev, self.overflow)?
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
            SmtVal::ite(&cond_smt, &then_val, &else_val, self.overflow)
        }
    }
}

fn restore_frame(env: &mut BTreeMap<String, SmtVal>, frame: &BTreeMap<String, Option<SmtVal>>) {
    for (name, prev) in frame {
        match prev {
            Some(v) => {
                env.insert(name.clone(), v.clone());
            }
            None => {
                env.remove(name);
            }
        }
    }
}
