//! Deterministic Rust harness code generator for Stage 9 `#### Simulate` multi-seed sweeps.

use std::fmt::Write as _;

use crate::runner::codegen::emit_given_step;
use crate::runner::literals::emit_str_expr;
use crate::runner::prelude::HARNESS_PRELUDE;
use crate::runner::sim_runtime::{LocalHostTrait, emit_host_trait_bridges};
use crate::runner::simulate_ast::{ParsedSimulate, SimulateItem};
use crate::spec::syntax::is_valid_ident;

/// Generates a standalone Stage 9 `#### Simulate` harness binary with first-seed replay determinism.
pub fn generate_simulate_harness(
    simulates: &[ParsedSimulate],
    host_traits: &[LocalHostTrait],
) -> String {
    let mut out = String::with_capacity(4096);
    out.push_str(HARNESS_PRELUDE);
    emit_host_trait_bridges(&mut out, host_traits);

    for (idx, sim) in simulates.iter().enumerate() {
        emit_simulate_fn(&mut out, idx, sim);
    }

    out.push_str("fn main() {\n");
    for idx in 0..simulates.len() {
        let _ = writeln!(out, "    __run_simulate_{idx}();");
    }
    out.push_str("}\n");
    out
}

fn emit_simulate_fn(out: &mut String, idx: usize, sim: &ParsedSimulate) {
    let target_lit = emit_str_expr(&sim.owner_fn);
    let label_lit = emit_str_expr(&format!("simulate#{}", sim.block_index + 1));
    let _ = writeln!(out, "fn __run_simulate_{idx}() {{");
    let _ = writeln!(
        out,
        "    let __eval_seed = |__seed: u64| -> (Result<Vec<String>, String>, Option<plimsoll::sim::SimHost>) {{"
    );
    out.push_str("        let mut __host = plimsoll::sim::SimHost::new(__seed);\n");
    out.push_str("        let mut __trace: Vec<String> = Vec::new();\n");
    out.push_str("        let __res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<(), String> {\n");
    for (g_idx, step) in sim.given.iter().enumerate() {
        emit_given_step(out, g_idx + 1, step);
    }
    for item in &sim.items {
        match item {
            SimulateItem::Binding(b) => {
                let name = &b.name;
                let expr = &b.rust_expr;
                let _ = writeln!(out, "            let {name} = ({expr});");
                let _ = writeln!(
                    out,
                    "            __trace.push(format!(\"{{:?}}\", &{name}));"
                );
            }
            SimulateItem::Property(prop) => {
                let raw_lit = emit_str_expr(&prop.raw);
                if let Some((lhs, op, rhs)) = &prop.comparison {
                    let lhs_ref = emit_borrow_expr(lhs);
                    let rhs_ref = emit_borrow_expr(rhs);
                    let _ = writeln!(out, "            let __lhs = {lhs_ref};");
                    let _ = writeln!(out, "            let __rhs = {rhs_ref};");
                    out.push_str("            __trace.push(format!(\"{:?}\", __lhs));\n");
                    let _ = writeln!(
                        out,
                        "            if !(*__lhs {op} *__rhs) {{ return Err(format!(\"simulate property failed on seed {{}}: {{}} (lhs={{:?}}, rhs={{:?}})\", __seed, {raw_lit}, __lhs, __rhs)); }}"
                    );
                } else {
                    let expr = &prop.rust_expr;
                    let _ = writeln!(out, "            let __ok: bool = ({expr});");
                    out.push_str("            __trace.push(__ok.to_string());\n");
                    let _ = writeln!(
                        out,
                        "            if !__ok {{ return Err(format!(\"simulate property failed on seed {{}}: {{}}\", __seed, {raw_lit})); }}"
                    );
                }
            }
        }
    }
    out.push_str("            Ok(())\n");
    out.push_str("        }));\n");
    out.push_str("        match __res {\n");
    out.push_str("            Ok(Ok(())) => (Ok(__trace), Some(__host)),\n");
    out.push_str("            Ok(Err(msg)) => (Err(msg), Some(__host)),\n");
    out.push_str("            Err(payload) => (Err(format!(\"panic on seed {__seed}: {}\", __panic_msg(payload))), None),\n");
    out.push_str("        }\n");
    out.push_str("    };\n");

    let _ = writeln!(out, "    let __seed_start: u64 = {}u64;", sim.seed_start);
    let _ = writeln!(out, "    let __total_seeds: u32 = {};", sim.seeds);

    // Replay determinism gate (SPEC.md §8.5): execute the first seed twice and verify identical
    // return values and virtual host state (stdout, db, fs, http, clock, rng).
    out.push_str("    let (__r1, __h1) = __eval_seed(__seed_start);\n");
    out.push_str("    let (__r2, __h2) = __eval_seed(__seed_start);\n");
    out.push_str("    if __r1 != __r2 || __h1 != __h2 {\n");
    out.push_str("        let __w = vec![(\"seed\".to_string(), __seed_start.to_string())];\n");
    let _ = writeln!(
        out,
        "        __emit_result(\"simulate\", {target_lit}, {label_lit}, {}, false, 1, Some(&format!(\"replay determinism violation on seed {{__seed_start}}: repeated execution diverged\")), &__w);",
        sim.line
    );
    out.push_str("        return;\n");
    out.push_str("    }\n");
    out.push_str("    if let Err(__err) = __r1 {\n");
    out.push_str("        let __w = vec![(\"seed\".to_string(), __seed_start.to_string())];\n");
    let _ = writeln!(
        out,
        "        __emit_result(\"simulate\", {target_lit}, {label_lit}, {}, false, 1, Some(&__err), &__w);",
        sim.line
    );
    out.push_str("        return;\n");
    out.push_str("    }\n");

    // Sweep remaining seeds `seed_start + 1 ..= seed_start + seeds - 1`.
    out.push_str("    for __offset in 1..__total_seeds {\n");
    out.push_str("        let __seed = __seed_start + u64::from(__offset);\n");
    out.push_str("        let (__res, _) = __eval_seed(__seed);\n");
    out.push_str("        if let Err(__err) = __res {\n");
    out.push_str("            let __w = vec![(\"seed\".to_string(), __seed.to_string())];\n");
    let _ = writeln!(
        out,
        "            __emit_result(\"simulate\", {target_lit}, {label_lit}, {}, false, (__offset + 1) as usize, Some(&__err), &__w);",
        sim.line
    );
    out.push_str("            return;\n");
    out.push_str("        }\n");
    out.push_str("    }\n");

    let _ = writeln!(
        out,
        "    __emit_result(\"simulate\", {target_lit}, {label_lit}, {}, true, __total_seeds as usize, None, &[]);",
        sim.line
    );
    out.push_str("}\n");
}

fn emit_borrow_expr(expr: &str) -> String {
    let t = expr.trim();
    if !t.is_empty() && t.split('.').all(is_valid_ident) {
        format!("&{t}")
    } else {
        format!("&({t})")
    }
}
