//! Stage 10 (`coverage`): deterministic AST branch instrumentation and coverage measurement.

use std::collections::BTreeSet;
use std::path::Path;

use syn::spanned::Spanned;
use syn::{Block, Expr, ExprIf, ExprMatch, Stmt};

use crate::analyzer::ParsedModule;
use crate::completeness::{has_concrete_checks, target_function_names, visit_target_fns_mut};
use crate::pipeline::VerifyOptions;
use crate::runner::compile::CompiledTargetExtra;
use crate::runner::sequence_exec::run_sequences_with_extra;
use crate::runner::{run_scenarios_and_fuzz_with_extra, run_simulate_with_extra};
use crate::spec::{CompletenessMetric, Diagnostic, SpecDocument};

const COVERAGE_PREFIX: &str = "__PLIMSOLL_COV__:";
const COVERAGE_EPILOGUE: &str = r#"
    {
        let mut __cov_ids: Vec<String> = Vec::new();
        for (__idx, __slot) in plimsoll_target::__PLIMSOLL_COV_HITS.iter().enumerate() {
            if __slot.load(std::sync::atomic::Ordering::Relaxed) {
                __cov_ids.push(__idx.to_string());
            }
        }
        println!("__PLIMSOLL_COV__:{}", __cov_ids.join(","));
    }
"#;

/// A single instrumented branch point inside a verified Rust function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchPoint {
    /// Deterministic 0-based branch identifier.
    pub id: usize,
    /// Enclosing verified function name.
    pub function: String,
    /// 1-based source line of the branch.
    pub line: usize,
    /// Short branch kind (`"if-then"`, `"if-else"`, `"match-arm"`, `"for-body"`, `"while-body"`, `"fn-entry"`).
    pub kind: &'static str,
}

/// Outcome of running Stage 10 (`coverage`) on a single specification.
#[derive(Debug, Clone, Default)]
pub struct CoverageOutcome {
    /// Covered vs total branch points (`count <= total`).
    pub metric: CompletenessMetric,
    /// All instrumented branch points in deterministic order.
    pub branches: Vec<BranchPoint>,
    /// Set of branch IDs executed by at least one concrete check.
    pub covered_ids: BTreeSet<usize>,
    /// Failure diagnostics (e.g. instrumentation compile failure), if any.
    pub diagnostics: Vec<Diagnostic>,
}

/// Instruments every target verified function in `syn_file` with deterministic `#![no_std]`-safe
/// `AtomicBool` branch probes and returns `(instrumented_rust_source, branch_points)`.
pub fn instrument_file_for_coverage(
    syn_file: &syn::File,
    targets: &BTreeSet<String>,
) -> (String, Vec<BranchPoint>) {
    let mut cloned = syn_file.clone();
    let mut ctx = CovInstrCtx::default();

    visit_target_fns_mut(&mut cloned, targets, |fn_name, sig, block| {
        if sig.constness.is_some() {
            return;
        }
        let before = ctx.branches.len();
        ctx.current_fn = fn_name.to_string();
        instrument_block(block, &mut ctx);
        if ctx.branches.len() == before {
            let line = sig.ident.span().start().line.max(1);
            let id = ctx.alloc(line, "fn-entry");
            block.stmts.insert(0, make_hit_stmt(id));
        }
    });

    if !ctx.branches.is_empty() {
        let n = ctx.branches.len();
        let injected: syn::File = syn::parse_quote! {
            /// Plimsoll branch coverage hit table.
            #[doc(hidden)]
            #[allow(dead_code, missing_docs, non_upper_case_globals)]
            pub static __PLIMSOLL_COV_HITS: [::core::sync::atomic::AtomicBool; #n] =
                [const { ::core::sync::atomic::AtomicBool::new(false) }; #n];

            /// Plimsoll branch coverage probe.
            #[doc(hidden)]
            #[allow(dead_code, missing_docs)]
            #[inline]
            pub fn __plimsoll_cov_hit(id: usize) {
                if id < __PLIMSOLL_COV_HITS.len() {
                    __PLIMSOLL_COV_HITS[id]
                        .store(true, ::core::sync::atomic::Ordering::Relaxed);
                }
            }
        };
        cloned.items.extend(injected.items);
    }

    (quote::quote!(#cloned).to_string(), ctx.branches)
}

/// Executes Stage 10 (`coverage`) for `spec` by instrumenting verified functions and running all
/// declared concrete checks (examples, `#### Case`, `#### Fuzz`, `#### Scenario`, `## Sequence`,
/// and `#### Simulate`).
#[allow(clippy::too_many_arguments)]
pub fn run_coverage_stage(
    spec: &SpecDocument,
    module: &ParsedModule,
    syn_file: &syn::File,
    rs_src: &str,
    impl_path: &Path,
    spec_path: &Path,
    opts: &VerifyOptions,
) -> CoverageOutcome {
    let targets = target_function_names(spec, opts.function_filter.as_ref());
    let (instrumented_src, branches) = instrument_file_for_coverage(syn_file, &targets);
    let total = branches.len();
    if total == 0 || !has_concrete_checks(spec) {
        return CoverageOutcome {
            metric: CompletenessMetric { count: 0, total },
            branches,
            covered_ids: BTreeSet::new(),
            diagnostics: Vec::new(),
        };
    }

    let mut covered_ids = BTreeSet::new();
    let mut diagnostics = Vec::new();
    let mut extra = CompiledTargetExtra::default();
    extra.override_target_source = Some(instrumented_src.clone());
    extra.harness_epilogue = Some(COVERAGE_EPILOGUE.to_string());

    if spec.functions.iter().any(|f| {
        f.examples.is_some() || !f.cases.is_empty() || !f.scenarios.is_empty() || !f.fuzz.is_empty()
    }) {
        let (out, stdout) = run_scenarios_and_fuzz_with_extra(
            spec,
            module,
            syn_file,
            rs_src,
            Some(impl_path),
            spec_path,
            opts.z3.cache_dir.as_deref(),
            opts.z3.timeout_secs,
            opts.seed_override,
            &extra,
        );
        if let Some(s) = stdout {
            parse_coverage_stdout(&s, total, &mut covered_ids);
        }
        for mut d in out.diagnostics {
            d.stage = "coverage".to_string();
            diagnostics.push(d);
        }
    }

    if diagnostics.is_empty() && !spec.sequences.is_empty() {
        let (out, stdout) = run_sequences_with_extra(
            spec,
            module,
            syn_file,
            rs_src,
            Some(impl_path),
            spec_path,
            opts.z3.cache_dir.as_deref(),
            opts.z3.timeout_secs,
            opts.seed_override,
            Some(instrumented_src),
            Some(COVERAGE_EPILOGUE.to_string()),
        );
        if let Some(s) = stdout {
            parse_coverage_stdout(&s, total, &mut covered_ids);
        }
        for mut d in out.diagnostics {
            d.stage = "coverage".to_string();
            diagnostics.push(d);
        }
    }

    if diagnostics.is_empty() && spec.functions.iter().any(|f| !f.simulate.is_empty()) {
        let (out, stdout) = run_simulate_with_extra(
            spec,
            module,
            syn_file,
            rs_src,
            Some(impl_path),
            &spec_path.to_string_lossy(),
            opts.z3.cache_dir.as_deref(),
            opts.z3.timeout_secs,
            opts.seed_override,
            &extra,
        );
        if let Some(s) = stdout {
            parse_coverage_stdout(&s, total, &mut covered_ids);
        }
        for mut d in out.diagnostics {
            d.stage = "coverage".to_string();
            diagnostics.push(d);
        }
    }

    let count = covered_ids.len().min(total);
    CoverageOutcome {
        metric: CompletenessMetric { count, total },
        branches,
        covered_ids,
        diagnostics,
    }
}

fn parse_coverage_stdout(stdout: &str, total: usize, covered: &mut BTreeSet<usize>) {
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix(COVERAGE_PREFIX) {
            for tok in rest.split(',') {
                if let Ok(id) = tok.trim().parse::<usize>()
                    && id < total
                {
                    covered.insert(id);
                }
            }
        }
    }
}

#[derive(Default)]
struct CovInstrCtx {
    current_fn: String,
    branches: Vec<BranchPoint>,
}

impl CovInstrCtx {
    fn alloc(&mut self, line: usize, kind: &'static str) -> usize {
        let id = self.branches.len();
        self.branches.push(BranchPoint {
            id,
            function: self.current_fn.clone(),
            line: line.max(1),
            kind,
        });
        id
    }
}

fn make_hit_stmt(id: usize) -> Stmt {
    syn::parse_quote! { __plimsoll_cov_hit(#id); }
}

fn wrap_expr_with_hit(expr: &mut Expr, id: usize) {
    if let Expr::Block(eb) = expr {
        eb.block.stmts.insert(0, make_hit_stmt(id));
        return;
    }
    let inner = std::mem::replace(expr, syn::parse_quote! { () });
    *expr = syn::parse_quote! { { __plimsoll_cov_hit(#id); #inner } };
}

fn instrument_block(block: &mut Block, ctx: &mut CovInstrCtx) {
    for stmt in &mut block.stmts {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &mut local.init {
                    instrument_expr(&mut init.expr, ctx);
                    if let Some((_, diverge)) = &mut init.diverge {
                        instrument_expr(diverge, ctx);
                    }
                }
            }
            Stmt::Expr(expr, _) => instrument_expr(expr, ctx),
            Stmt::Item(_) | Stmt::Macro(_) => {}
        }
    }
}

fn instrument_expr(expr: &mut Expr, ctx: &mut CovInstrCtx) {
    match expr {
        Expr::If(eif) => instrument_if(eif, ctx),
        Expr::Match(em) => instrument_match(em, ctx),
        Expr::ForLoop(fl) => {
            instrument_expr(&mut fl.expr, ctx);
            let id = ctx.alloc(fl.for_token.span.start().line, "for-body");
            instrument_block(&mut fl.body, ctx);
            fl.body.stmts.insert(0, make_hit_stmt(id));
        }
        Expr::While(wl) => {
            instrument_expr(&mut wl.cond, ctx);
            let id = ctx.alloc(wl.while_token.span.start().line, "while-body");
            instrument_block(&mut wl.body, ctx);
            wl.body.stmts.insert(0, make_hit_stmt(id));
        }
        Expr::Loop(lp) => instrument_block(&mut lp.body, ctx),
        Expr::Block(eb) => instrument_block(&mut eb.block, ctx),
        Expr::Closure(cl) => instrument_expr(&mut cl.body, ctx),
        Expr::Binary(b) => {
            instrument_expr(&mut b.left, ctx);
            instrument_expr(&mut b.right, ctx);
        }
        Expr::Unary(u) => instrument_expr(&mut u.expr, ctx),
        Expr::Paren(p) => instrument_expr(&mut p.expr, ctx),
        Expr::Group(g) => instrument_expr(&mut g.expr, ctx),
        Expr::Assign(a) => {
            instrument_expr(&mut a.left, ctx);
            instrument_expr(&mut a.right, ctx);
        }
        Expr::Call(c) => {
            instrument_expr(&mut c.func, ctx);
            for arg in &mut c.args {
                instrument_expr(arg, ctx);
            }
        }
        Expr::MethodCall(m) => {
            instrument_expr(&mut m.receiver, ctx);
            for arg in &mut m.args {
                instrument_expr(arg, ctx);
            }
        }
        Expr::Return(r) => {
            if let Some(v) = &mut r.expr {
                instrument_expr(v, ctx);
            }
        }
        Expr::Break(b) => {
            if let Some(v) = &mut b.expr {
                instrument_expr(v, ctx);
            }
        }
        Expr::Tuple(t) => {
            for elem in &mut t.elems {
                instrument_expr(elem, ctx);
            }
        }
        Expr::Array(a) => {
            for elem in &mut a.elems {
                instrument_expr(elem, ctx);
            }
        }
        Expr::Repeat(r) => instrument_expr(&mut r.expr, ctx),
        Expr::Struct(s) => {
            for field in &mut s.fields {
                instrument_expr(&mut field.expr, ctx);
            }
            if let Some(rest) = &mut s.rest {
                instrument_expr(rest, ctx);
            }
        }
        Expr::Field(f) => instrument_expr(&mut f.base, ctx),
        Expr::Index(i) => {
            instrument_expr(&mut i.expr, ctx);
            instrument_expr(&mut i.index, ctx);
        }
        Expr::Cast(c) => instrument_expr(&mut c.expr, ctx),
        Expr::Reference(r) => instrument_expr(&mut r.expr, ctx),
        Expr::Try(t) => instrument_expr(&mut t.expr, ctx),
        Expr::Let(l) => instrument_expr(&mut l.expr, ctx),
        Expr::Range(r) => {
            if let Some(start) = &mut r.start {
                instrument_expr(start, ctx);
            }
            if let Some(end) = &mut r.end {
                instrument_expr(end, ctx);
            }
        }
        // Never instrument `const { ... }` or other atomic/unsupported expressions.
        _ => {}
    }
}

fn instrument_if(eif: &mut ExprIf, ctx: &mut CovInstrCtx) {
    instrument_expr(&mut eif.cond, ctx);
    let if_line = eif.if_token.span.start().line;
    let then_id = ctx.alloc(if_line, "if-then");
    instrument_block(&mut eif.then_branch, ctx);
    eif.then_branch.stmts.insert(0, make_hit_stmt(then_id));

    if let Some((_, else_expr)) = &mut eif.else_branch {
        if let Expr::If(inner_if) = else_expr.as_mut() {
            instrument_if(inner_if, ctx);
        } else {
            let else_line = else_expr.span().start().line;
            let else_id = ctx.alloc(else_line, "if-else");
            instrument_expr(else_expr, ctx);
            wrap_expr_with_hit(else_expr, else_id);
        }
    } else {
        let else_id = ctx.alloc(if_line, "if-else");
        let block: Expr = syn::parse_quote! { { __plimsoll_cov_hit(#else_id); } };
        eif.else_branch = Some((syn::token::Else::default(), Box::new(block)));
    }
}

fn instrument_match(em: &mut ExprMatch, ctx: &mut CovInstrCtx) {
    instrument_expr(&mut em.expr, ctx);
    for arm in &mut em.arms {
        if let syn::Pat::Guard(pg) = &mut arm.pat {
            instrument_expr(&mut pg.guard, ctx);
        }
        let line = arm.body.span().start().line;
        let id = ctx.alloc(line, "match-arm");
        instrument_expr(&mut arm.body, ctx);
        wrap_expr_with_hit(&mut arm.body, id);
    }
}
