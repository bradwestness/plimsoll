//! Deterministic AST-level mutant generation and single-site application for Stage 11 (`mutation`).

use std::collections::BTreeSet;

use syn::spanned::Spanned;
use syn::{BinOp, Block, Expr, Lit, Stmt, Token, UnOp};

use crate::analyzer::ParsedModule;
use crate::completeness::visit_target_fns_mut;

/// Specific AST mutation operator applied at a single expression site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutantOp {
    /// Replace a binary operator (`orig_sym` -> `mut_sym`).
    ReplaceBinOp {
        /// Original operator symbol (for diagnostics).
        orig: &'static str,
        /// Mutated operator symbol.
        replacement: &'static str,
    },
    /// Remove unary logical/bitwise negation (`!x` -> `x`).
    RemoveNot,
    /// Remove unary arithmetic negation (`-x` -> `x`).
    RemoveNeg,
    /// Flip a boolean literal (`true` <-> `false`).
    FlipBool {
        /// Replacement boolean value.
        to: bool,
    },
}

impl MutantOp {
    /// Human-readable description of the mutation (e.g. `"'<' -> '<='"`).
    pub fn describe(self) -> String {
        match self {
            Self::ReplaceBinOp { orig, replacement } => format!("'{orig}' -> '{replacement}'"),
            Self::RemoveNot => "'!expr' -> 'expr'".to_string(),
            Self::RemoveNeg => "'-expr' -> 'expr'".to_string(),
            Self::FlipBool { to: true } => "'false' -> 'true'".to_string(),
            Self::FlipBool { to: false } => "'true' -> 'false'".to_string(),
        }
    }
}

/// Deterministic descriptor for a single candidate mutant in a verified function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutantSpec {
    /// Canonical target function name (`foo` or `Type::bar`).
    pub function: String,
    /// Deterministic 0-based AST mutable-node index within `function`.
    pub node_index: usize,
    /// 1-based source line number of the mutated token.
    pub line: usize,
    /// Mutation operator applied at `node_index`.
    pub op: MutantOp,
}

/// Enumerates all deterministic AST mutants for target functions in `syn_file`.
pub fn generate_mutants(syn_file: &syn::File, targets: &BTreeSet<String>) -> Vec<MutantSpec> {
    let mut cloned = syn_file.clone();
    let mut out = Vec::new();
    visit_target_fns_mut(&mut cloned, targets, |fn_name, _sig, block| {
        let mut node_counter = 0usize;
        let mut mode = VisitMode::Collect {
            function: fn_name,
            out: &mut out,
        };
        visit_block(block, &mut node_counter, &mut mode);
    });
    out
}

/// Applies `mutant` to a fresh clone of `syn_file`, returning `(mutated_file, mutated_block)` if found.
pub fn apply_mutant_to_file(
    syn_file: &syn::File,
    mutant: &MutantSpec,
) -> Option<(syn::File, Block)> {
    let mut cloned = syn_file.clone();
    let mut single_target = BTreeSet::new();
    single_target.insert(mutant.function.clone());
    let mut applied_block = None;

    visit_target_fns_mut(&mut cloned, &single_target, |_fn_name, _sig, block| {
        let mut node_counter = 0usize;
        let mut applied = false;
        let mut mode = VisitMode::Apply {
            target_node: mutant.node_index,
            op: mutant.op,
            applied: &mut applied,
        };
        visit_block(block, &mut node_counter, &mut mode);
        if applied {
            applied_block = Some(block.clone());
        }
    });

    applied_block.map(|blk| (cloned, blk))
}

/// Returns a cloned [`ParsedModule`] with `fn_name`'s function body replaced by `new_block`.
pub fn replace_module_fn_block(
    module: &ParsedModule,
    fn_name: &str,
    new_block: Block,
) -> ParsedModule {
    let mut cloned = module.clone();
    if let Some(f) = cloned.functions.get_mut(fn_name) {
        f.block = new_block;
        return cloned;
    }
    if let Some((ty_name, method_name)) = fn_name.split_once("::") {
        for ti in &mut cloned.trait_impls {
            if ti.self_ty == ty_name
                && let Some(m) = ti.methods.get_mut(method_name)
            {
                m.block = new_block;
                break;
            }
        }
    }
    cloned
}

enum VisitMode<'a> {
    Collect {
        function: &'a str,
        out: &'a mut Vec<MutantSpec>,
    },
    Apply {
        target_node: usize,
        op: MutantOp,
        applied: &'a mut bool,
    },
}

fn visit_block(block: &mut Block, counter: &mut usize, mode: &mut VisitMode<'_>) {
    for stmt in &mut block.stmts {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &mut local.init {
                    visit_expr(&mut init.expr, counter, mode);
                    if let Some((_, diverge)) = &mut init.diverge {
                        visit_expr(diverge, counter, mode);
                    }
                }
            }
            Stmt::Expr(expr, _) => visit_expr(expr, counter, mode),
            Stmt::Item(_) | Stmt::Macro(_) => {}
        }
    }
}

fn visit_expr(expr: &mut Expr, counter: &mut usize, mode: &mut VisitMode<'_>) {
    // Handle node-level mutation opportunity first (pre-order).
    let mut mutated_self = false;
    match expr {
        Expr::Binary(bin) => {
            if let Some((orig, replacements)) = bin_op_mutations(bin) {
                let idx = *counter;
                *counter += 1;
                let line = bin.op.span().start().line.max(1);
                match mode {
                    VisitMode::Collect { function, out } => {
                        for &replacement in replacements {
                            out.push(MutantSpec {
                                function: (*function).to_string(),
                                node_index: idx,
                                line,
                                op: MutantOp::ReplaceBinOp { orig, replacement },
                            });
                        }
                    }
                    VisitMode::Apply {
                        target_node,
                        op: MutantOp::ReplaceBinOp { replacement, .. },
                        applied,
                    } if idx == *target_node => {
                        bin.op = make_bin_op(replacement, bin.op.span());
                        **applied = true;
                        mutated_self = true;
                    }
                    VisitMode::Apply { .. } => {}
                }
            }
        }
        Expr::Unary(un) if matches!(un.op, UnOp::Not(_) | UnOp::Neg(_)) => {
            let idx = *counter;
            *counter += 1;
            let line = un.op.span().start().line.max(1);
            let op_kind = match un.op {
                UnOp::Not(_) => MutantOp::RemoveNot,
                _ => MutantOp::RemoveNeg,
            };
            match mode {
                VisitMode::Collect { function, out } => {
                    out.push(MutantSpec {
                        function: (*function).to_string(),
                        node_index: idx,
                        line,
                        op: op_kind,
                    });
                }
                VisitMode::Apply {
                    target_node,
                    op,
                    applied,
                } if idx == *target_node && *op == op_kind => {
                    let inner = (*un.expr).clone();
                    *expr = inner;
                    **applied = true;
                    mutated_self = true;
                }
                VisitMode::Apply { .. } => {}
            }
        }
        Expr::Lit(lit) if matches!(lit.lit, Lit::Bool(_)) => {
            let idx = *counter;
            *counter += 1;
            if let Lit::Bool(b) = &mut lit.lit {
                let line = b.span.start().line.max(1);
                let flipped = !b.value;
                match mode {
                    VisitMode::Collect { function, out } => {
                        out.push(MutantSpec {
                            function: (*function).to_string(),
                            node_index: idx,
                            line,
                            op: MutantOp::FlipBool { to: flipped },
                        });
                    }
                    VisitMode::Apply {
                        target_node,
                        op: MutantOp::FlipBool { to },
                        applied,
                    } if idx == *target_node => {
                        b.value = *to;
                        **applied = true;
                        mutated_self = true;
                    }
                    VisitMode::Apply { .. } => {}
                }
            }
        }
        _ => {}
    }

    if mutated_self {
        return;
    }

    // Recurse into child expressions (deterministic pre-order; skip `const { ... }`).
    visit_expr_children(expr, counter, mode);
}

fn visit_expr_children(expr: &mut Expr, counter: &mut usize, mode: &mut VisitMode<'_>) {
    match expr {
        Expr::If(eif) => {
            visit_expr(&mut eif.cond, counter, mode);
            visit_block(&mut eif.then_branch, counter, mode);
            if let Some((_, else_expr)) = &mut eif.else_branch {
                visit_expr(else_expr, counter, mode);
            }
        }
        Expr::Match(em) => {
            visit_expr(&mut em.expr, counter, mode);
            for arm in &mut em.arms {
                if let syn::Pat::Guard(pg) = &mut arm.pat {
                    visit_expr(&mut pg.guard, counter, mode);
                }
                visit_expr(&mut arm.body, counter, mode);
            }
        }
        Expr::ForLoop(fl) => {
            visit_expr(&mut fl.expr, counter, mode);
            visit_block(&mut fl.body, counter, mode);
        }
        Expr::While(wl) => {
            visit_expr(&mut wl.cond, counter, mode);
            visit_block(&mut wl.body, counter, mode);
        }
        Expr::Loop(lp) => visit_block(&mut lp.body, counter, mode),
        Expr::Block(eb) => visit_block(&mut eb.block, counter, mode),
        Expr::Closure(cl) => visit_expr(&mut cl.body, counter, mode),
        Expr::Binary(b) => {
            visit_expr(&mut b.left, counter, mode);
            visit_expr(&mut b.right, counter, mode);
        }
        Expr::Unary(u) => visit_expr(&mut u.expr, counter, mode),
        Expr::Paren(p) => visit_expr(&mut p.expr, counter, mode),
        Expr::Group(g) => visit_expr(&mut g.expr, counter, mode),
        Expr::Assign(a) => {
            visit_expr(&mut a.left, counter, mode);
            visit_expr(&mut a.right, counter, mode);
        }
        Expr::Call(c) => {
            visit_expr(&mut c.func, counter, mode);
            for arg in &mut c.args {
                visit_expr(arg, counter, mode);
            }
        }
        Expr::MethodCall(m) => {
            visit_expr(&mut m.receiver, counter, mode);
            for arg in &mut m.args {
                visit_expr(arg, counter, mode);
            }
        }
        Expr::Return(r) => {
            if let Some(v) = &mut r.expr {
                visit_expr(v, counter, mode);
            }
        }
        Expr::Break(b) => {
            if let Some(v) = &mut b.expr {
                visit_expr(v, counter, mode);
            }
        }
        Expr::Tuple(t) => {
            for elem in &mut t.elems {
                visit_expr(elem, counter, mode);
            }
        }
        Expr::Array(a) => {
            for elem in &mut a.elems {
                visit_expr(elem, counter, mode);
            }
        }
        Expr::Repeat(r) => visit_expr(&mut r.expr, counter, mode),
        Expr::Struct(s) => {
            for field in &mut s.fields {
                visit_expr(&mut field.expr, counter, mode);
            }
            if let Some(rest) = &mut s.rest {
                visit_expr(rest, counter, mode);
            }
        }
        Expr::Field(f) => visit_expr(&mut f.base, counter, mode),
        Expr::Index(i) => {
            visit_expr(&mut i.expr, counter, mode);
            visit_expr(&mut i.index, counter, mode);
        }
        Expr::Cast(c) => visit_expr(&mut c.expr, counter, mode),
        Expr::Reference(r) => visit_expr(&mut r.expr, counter, mode),
        Expr::Try(t) => visit_expr(&mut t.expr, counter, mode),
        Expr::Let(l) => visit_expr(&mut l.expr, counter, mode),
        Expr::Range(r) => {
            if let Some(start) = &mut r.start {
                visit_expr(start, counter, mode);
            }
            if let Some(end) = &mut r.end {
                visit_expr(end, counter, mode);
            }
        }
        _ => {}
    }
}

fn bin_op_mutations(bin: &syn::ExprBinary) -> Option<(&'static str, &'static [&'static str])> {
    match bin.op {
        BinOp::Lt(_) => Some(("<", &["<=", ">"])),
        BinOp::Le(_) => Some(("<=", &["<", ">"])),
        BinOp::Gt(_) => Some((">", &[">=", "<"])),
        BinOp::Ge(_) => Some((">=", &[">", "<"])),
        BinOp::Eq(_) => Some(("==", &["!="])),
        BinOp::Ne(_) => Some(("!=", &["=="])),
        BinOp::Add(_) if !is_str_lit(&bin.left) && !is_str_lit(&bin.right) => Some(("+", &["-"])),
        BinOp::Sub(_) => Some(("-", &["+"])),
        BinOp::Mul(_) => Some(("*", &["+"])),
        BinOp::AddAssign(_) => Some(("+=", &["-="])),
        BinOp::SubAssign(_) => Some(("-=", &["+="])),
        BinOp::And(_) if !expr_contains_let(&bin.left) && !expr_contains_let(&bin.right) => {
            Some(("&&", &["||"]))
        }
        BinOp::Or(_) => Some(("||", &["&&"])),
        _ => None,
    }
}

fn make_bin_op(sym: &str, span: proc_macro2::Span) -> BinOp {
    match sym {
        "<" => BinOp::Lt(Token![<](span)),
        "<=" => BinOp::Le(Token![<=](span)),
        ">" => BinOp::Gt(Token![>](span)),
        ">=" => BinOp::Ge(Token![>=](span)),
        "!=" => BinOp::Ne(Token![!=](span)),
        "+" => BinOp::Add(Token![+](span)),
        "-" => BinOp::Sub(Token![-](span)),
        "*" => BinOp::Mul(Token![*](span)),
        "+=" => BinOp::AddAssign(Token![+=](span)),
        "-=" => BinOp::SubAssign(Token![-=](span)),
        "&&" => BinOp::And(Token![&&](span)),
        "||" => BinOp::Or(Token![||](span)),
        _ => BinOp::Eq(Token![==](span)),
    }
}

fn is_str_lit(expr: &Expr) -> bool {
    matches!(expr, Expr::Lit(l) if matches!(l.lit, Lit::Str(_)))
}

fn expr_contains_let(expr: &Expr) -> bool {
    match expr {
        Expr::Let(_) => true,
        Expr::Binary(b) => expr_contains_let(&b.left) || expr_contains_let(&b.right),
        Expr::Paren(p) => expr_contains_let(&p.expr),
        Expr::Group(g) => expr_contains_let(&g.expr),
        _ => false,
    }
}
