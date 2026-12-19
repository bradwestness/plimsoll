//! Deterministic Rust harness code generator for Stage 8 `#### Fuzz` blocks.

use std::fmt::Write as _;

use crate::runner::fuzz_ast::{FuzzGenerator, ParsedFuzz};
use crate::runner::literals::emit_str_expr;

pub(crate) fn emit_fuzz_fn(
    out: &mut String,
    idx: usize,
    fz: &ParsedFuzz,
    seed_override: Option<u64>,
) {
    let target_lit = emit_str_expr(&fz.owner_fn);
    let label_lit = emit_str_expr(&format!("fuzz#{}", fz.block_index + 1));
    let seed_base = seed_override.unwrap_or(1);
    let _ = writeln!(out, "fn __run_fuzz_{idx}() {{");
    let _ = writeln!(out, "    let __plimsoll_total_runs: u32 = {};", fz.runs);
    out.push_str("    for __run_idx in 0..__plimsoll_total_runs {\n");
    let _ = writeln!(
        out,
        "        let __seed: u64 = {seed_base}u64.wrapping_add(u64::from(__run_idx));"
    );

    let mut witness_pairs = Vec::new();
    for (var_idx, (var_name, generator)) in fz.generators.iter().enumerate() {
        emit_fuzz_var(out, var_idx, var_name, generator);
        witness_pairs.push((var_name.clone(), generator));
    }

    out.push_str("        let __check = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<(), String> {\n");
    if let Some(call_args) = &fz.result_call_args {
        let _ = writeln!(
            out,
            "            let result = plimsoll_target::{}({});",
            fz.owner_fn,
            call_args.join(", ")
        );
    }
    for (orig_prop, rust_expr) in &fz.properties {
        let prop_lit = emit_str_expr(orig_prop);
        let _ = writeln!(
            out,
            "            if !({rust_expr}) {{ return Err(format!(\"fuzz property failed on seed {{}}: {{}}\", __seed, {prop_lit})); }}"
        );
    }
    out.push_str("            Ok(())\n");
    out.push_str("        }));\n");

    out.push_str("        let __err_opt = match __check {\n");
    out.push_str("            Ok(Ok(())) => None,\n");
    out.push_str("            Ok(Err(msg)) => Some(msg),\n");
    out.push_str("            Err(payload) => Some(format!(\"panic on seed {__seed}: {}\", __panic_msg(payload))),\n");
    out.push_str("        };\n");
    out.push_str("        if let Some(__err) = __err_opt {\n");
    out.push_str("            let mut __witness: Vec<(String, String)> = vec![(\"seed\".to_string(), __seed.to_string())];\n");
    for (var_name, generator) in &witness_pairs {
        let name_lit = emit_str_expr(var_name);
        let fmt_expr = match generator {
            FuzzGenerator::Bytes { .. } => format!("__fmt_bytes(&{var_name})"),
            _ => format!("format!(\"{{:?}}\", {var_name})"),
        };
        let _ = writeln!(
            out,
            "            __witness.push(({name_lit}.to_string(), {fmt_expr}));"
        );
    }
    let _ = writeln!(
        out,
        "            __emit_result(\"fuzz\", {target_lit}, {label_lit}, {}, false, (__run_idx + 1) as usize, Some(&__err), &__witness);",
        fz.line
    );
    out.push_str("            return;\n");
    out.push_str("        }\n");
    out.push_str("    }\n");
    let _ = writeln!(
        out,
        "    __emit_result(\"fuzz\", {target_lit}, {label_lit}, {}, true, __plimsoll_total_runs as usize, None, &[]);",
        fz.line
    );
    out.push_str("}\n");
}

fn emit_fuzz_var(out: &mut String, var_idx: usize, var_name: &str, generator: &FuzzGenerator) {
    let _ = writeln!(
        out,
        "        let mut __rng_{var_idx} = __PlimsollRng::new(__seed ^ 0xA076_1D64_78BD_642Fu64 ^ ({var_idx}u64.wrapping_mul(0x9E37_79B9_7F4A_7C15u64)));"
    );
    match generator {
        FuzzGenerator::Int { lo, hi, rust_ty } => {
            let _ = writeln!(
                out,
                "        let {var_name}: {rust_ty} = __gen_i64(&mut __rng_{var_idx}, {lo}i64, {hi}i64, __run_idx) as {rust_ty};"
            );
        }
        FuzzGenerator::Bytes { lo, hi, owned } => {
            let _ = writeln!(
                out,
                "        let __owned_{var_name}: Vec<u8> = __gen_bytes(&mut __rng_{var_idx}, {lo}usize, {hi}usize, __run_idx);"
            );
            if *owned {
                let _ = writeln!(out, "        let {var_name}: Vec<u8> = __owned_{var_name};");
            } else {
                let _ = writeln!(
                    out,
                    "        let {var_name}: &[u8] = __owned_{var_name}.as_slice();"
                );
            }
        }
        FuzzGenerator::Ascii { lo, hi, owned } => {
            let _ = writeln!(
                out,
                "        let __owned_{var_name}: String = __gen_ascii(&mut __rng_{var_idx}, {lo}usize, {hi}usize, __run_idx);"
            );
            if *owned {
                let _ = writeln!(out, "        let {var_name}: String = __owned_{var_name};");
            } else {
                let _ = writeln!(
                    out,
                    "        let {var_name}: &str = __owned_{var_name}.as_str();"
                );
            }
        }
        FuzzGenerator::Buf {
            len_lo,
            len_hi,
            val_lo,
            val_hi,
            elem_ty,
            owned,
        } => {
            let _ = writeln!(
                out,
                "        let __owned_{var_name}: Vec<{elem_ty}> = __gen_buf(&mut __rng_{var_idx}, {len_lo}usize, {len_hi}usize, {val_lo}i64, {val_hi}i64, __run_idx).into_iter().map(|v| v as {elem_ty}).collect();"
            );
            if *owned {
                let _ = writeln!(
                    out,
                    "        let {var_name}: Vec<{elem_ty}> = __owned_{var_name};"
                );
            } else {
                let _ = writeln!(
                    out,
                    "        let {var_name}: &[{elem_ty}] = __owned_{var_name}.as_slice();"
                );
            }
        }
        FuzzGenerator::Bool => {
            let _ = writeln!(
                out,
                "        let {var_name}: bool = __gen_bool(&mut __rng_{var_idx}, __run_idx);"
            );
        }
    }
}
