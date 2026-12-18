//! Deterministic Rust harness code generator for `#### Scenario:` and `#### Fuzz` blocks.

use std::fmt::Write as _;

use crate::runner::examples::ParsedExample;
use crate::runner::fuzz_ast::{FuzzGenerator, ParsedFuzz};
use crate::runner::literals::{emit_byte_slice_expr, emit_str_expr};
use crate::runner::prelude::HARNESS_PRELUDE;
use crate::runner::scenario_ast::{
    GivenStep, HostInjection, HostParamKind, ParsedScenario, ParsedScenarioStep, ThenStep, WhenStep,
};
use crate::runner::sim_runtime::{LocalHostTrait, emit_host_trait_bridges};

/// Generates a complete standalone Rust test-driver binary linking `plimsoll` and `plimsoll_target`.
pub fn generate_harness(
    scenarios: &[ParsedScenario],
    fuzz_blocks: &[ParsedFuzz],
    host_traits: &[LocalHostTrait],
    seed_override: Option<u64>,
) -> String {
    generate_execution_harness(&[], scenarios, fuzz_blocks, host_traits, seed_override)
}

pub(super) fn generate_execution_harness(
    examples: &[ParsedExample],
    scenarios: &[ParsedScenario],
    fuzz_blocks: &[ParsedFuzz],
    host_traits: &[LocalHostTrait],
    seed_override: Option<u64>,
) -> String {
    let mut out = String::with_capacity(8192);
    out.push_str(HARNESS_PRELUDE);
    emit_host_trait_bridges(&mut out, host_traits);

    for (idx, example) in examples.iter().enumerate() {
        emit_scenario_fn(
            &mut out,
            idx,
            &example.invocation,
            seed_override,
            Some(example),
        );
    }
    for (idx, sc) in scenarios.iter().enumerate() {
        emit_scenario_fn(&mut out, idx + examples.len(), sc, seed_override, None);
    }
    for (idx, fz) in fuzz_blocks.iter().enumerate() {
        emit_fuzz_fn(&mut out, idx, fz, seed_override);
    }

    out.push_str("fn main() {\n");
    for idx in 0..examples.len() + scenarios.len() {
        let _ = writeln!(out, "    __run_scenario_{idx}();");
    }
    for idx in 0..fuzz_blocks.len() {
        let _ = writeln!(out, "    __run_fuzz_{idx}();");
    }
    out.push_str("}\n");
    out
}

fn emit_scenario_fn(
    out: &mut String,
    idx: usize,
    sc: &ParsedScenario,
    seed_override: Option<u64>,
    example: Option<&ParsedExample>,
) {
    let kind = if example.is_some() {
        "example"
    } else {
        "scenario"
    };
    let target_lit = emit_str_expr(&sc.owner_fn);
    let label_lit = emit_str_expr(&sc.label);
    let init_seed = seed_override.unwrap_or(1);
    let _ = writeln!(out, "fn __run_scenario_{idx}() {{");
    let _ = writeln!(out, "    let mut __scenario_seed: u64 = {init_seed}u64;");
    out.push_str("    let outcome: Result<(), String> = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<(), String> {\n");
    out.push_str("        let mut __host = plimsoll::sim::SimHost::new(__scenario_seed);\n");
    out.push_str("        let mut __stdout_mark: usize = 0;\n");

    let mut call_counter = 0usize;
    for (step_idx, step) in sc.steps.iter().enumerate() {
        let step_no = step_idx + 1;
        match step {
            ParsedScenarioStep::Given(g) => {
                if let GivenStep::Seed { seed } = g {
                    let _ = writeln!(out, "        __scenario_seed = {seed}u64;");
                }
                emit_given_step(out, step_no, g);
            }
            ParsedScenarioStep::When(w) => {
                emit_when_step(out, step_no, w, &mut call_counter);
            }
            ParsedScenarioStep::Then(t) => emit_then_step(out, step_no, t, call_counter),
        }
    }

    out.push_str("        Ok(())\n");
    out.push_str("    })) {\n");
    out.push_str("        Ok(res) => res,\n");
    out.push_str("        Err(payload) => Err(format!(\"panic during scenario: {}\", __panic_msg(payload))),\n");
    out.push_str("    };\n");
    out.push_str("    match outcome {\n");
    let _ = writeln!(
        out,
        "        Ok(()) => __emit_result(\"{kind}\", {target_lit}, {label_lit}, {}, true, 1, None, &[]),",
        sc.line
    );
    let _ = write!(
        out,
        "        Err(err) => {{ let __w = vec![(\"seed\".to_string(), __scenario_seed.to_string())",
    );
    if let Some(example) = example {
        for (name, value) in &example.inputs {
            let _ = write!(
                out,
                ", ({:?}.to_string(), {value:?}.to_string())",
                format!("input:{name}")
            );
        }
    }
    let _ = writeln!(
        out,
        "]; __emit_result(\"{kind}\", {target_lit}, {label_lit}, {}, false, 1, Some(&err), &__w); }}",
        sc.line
    );
    out.push_str("    }\n}\n");
}

pub(crate) fn emit_given_step(out: &mut String, step_no: usize, g: &GivenStep) {
    match g {
        GivenStep::DbPut { key, value } => {
            let _ = writeln!(
                out,
                "        __host.db_put({}, {});",
                emit_str_expr(key),
                emit_byte_slice_expr(value)
            );
        }
        GivenStep::DbAbsent { key } => {
            let k = emit_str_expr(key);
            let _ = writeln!(
                out,
                "        if __host.db_exists({k}) {{ return Err(format!(\"step #{step_no} (Given db[{{:?}}] is absent): key already exists\", {k})); }}"
            );
        }
        GivenStep::FsWrite { path, value } => {
            let _ = writeln!(
                out,
                "        __host.fs_write({}, {});",
                emit_str_expr(path),
                emit_byte_slice_expr(value)
            );
        }
        GivenStep::FsAbsent { path } => {
            let p = emit_str_expr(path);
            let _ = writeln!(
                out,
                "        if __host.fs_exists({p}) {{ return Err(format!(\"step #{step_no} (Given fs[{{:?}}] is absent): path already exists\", {p})); }}"
            );
        }
        GivenStep::HttpStub {
            method,
            url,
            status,
            body,
        } => {
            let _ = writeln!(
                out,
                "        __host.stub_http({}, {}, {status}, {});",
                emit_str_expr(method),
                emit_str_expr(url),
                emit_byte_slice_expr(body)
            );
        }
        GivenStep::HttpTimeout { method, url } => {
            let _ = writeln!(
                out,
                "        __host.stub_http_timeout({}, {});",
                emit_str_expr(method),
                emit_str_expr(url)
            );
        }
        GivenStep::ClockRfc3339 { timestamp } => {
            let ts = emit_str_expr(timestamp);
            let _ = writeln!(
                out,
                "        __host.set_clock_rfc3339({ts}).map_err(|e| format!(\"step #{step_no}: {{e}}\"))?;",
            );
        }
        GivenStep::Seed { seed } => {
            let _ = writeln!(out, "        __host.set_seed({seed}u64);");
        }
    }
}

fn emit_when_step(out: &mut String, step_no: usize, w: &WhenStep, call_counter: &mut usize) {
    match w {
        WhenStep::AdvanceClock { duration } => {
            let d = emit_str_expr(duration);
            let _ = writeln!(
                out,
                "        __host.advance_duration({d}).map_err(|e| format!(\"step #{step_no}: {{e}}\"))?;",
            );
        }
        WhenStep::Call {
            callee,
            inject_host,
            args,
            ..
        } => {
            *call_counter += 1;
            let res_var = format!("__call_res_{call_counter}");
            out.push_str("        __stdout_mark = __host.stdout().len();\n");
            let mut full_args = Vec::with_capacity(args.len() + 1);
            match inject_host {
                HostInjection::None => {}
                HostInjection::PrependMutRef(HostParamKind::SimHost)
                | HostInjection::ReplaceFirstMutRef(HostParamKind::SimHost) => {
                    full_args.push("&mut __host".to_string());
                }
                HostInjection::PrependSharedRef(HostParamKind::SimHost)
                | HostInjection::ReplaceFirstSharedRef(HostParamKind::SimHost) => {
                    full_args.push("&__host".to_string());
                }
                HostInjection::PrependMutRef(HostParamKind::LocalTrait)
                | HostInjection::ReplaceFirstMutRef(HostParamKind::LocalTrait) => {
                    full_args.push("&mut __PlimsollHostRef(&mut __host)".to_string());
                }
                HostInjection::PrependSharedRef(HostParamKind::LocalTrait)
                | HostInjection::ReplaceFirstSharedRef(HostParamKind::LocalTrait) => {
                    full_args.push("&__PlimsollHostRef(&mut __host)".to_string());
                }
            }
            full_args.extend(args.iter().cloned());
            let _ = writeln!(
                out,
                "        let {res_var} = plimsoll_target::{callee}({});",
                full_args.join(", ")
            );
        }
    }
}

fn emit_then_step(out: &mut String, step_no: usize, t: &ThenStep, call_counter: usize) {
    let res_var = format!("__call_res_{call_counter}");
    match t {
        ThenStep::ReturnsEq {
            expected_rust,
            is_bytes_return,
        } => {
            if *is_bytes_return {
                let _ = writeln!(
                    out,
                    "        if __plimsoll_as_bytes(&{res_var}) != {expected_rust} {{ return Err(format!(\"step #{step_no} (Then returns == ...): got {{:?}}, expected {{:?}}\", __plimsoll_as_bytes(&{res_var}), {expected_rust})); }}"
                );
            } else {
                let _ = writeln!(
                    out,
                    "        let __expected_{step_no} = {expected_rust};\n        if {res_var} != __expected_{step_no} {{ return Err(format!(\"step #{step_no} (Then returns == ...): got {{:?}}, expected {{:?}}\", {res_var}, __expected_{step_no})); }}"
                );
            }
        }
        ThenStep::ReturnsContains { needle } => {
            let n = emit_byte_slice_expr(needle);
            let _ = writeln!(
                out,
                "        if !__plimsoll_contains_bytes(&{res_var}, {n}) {{ return Err(format!(\"step #{step_no} (Then returns contains ...): return value {{:?}} did not contain {{:?}}\", {res_var}, String::from_utf8_lossy({n}))); }}"
            );
        }
        ThenStep::StdoutEq { expected } => {
            let e = emit_byte_slice_expr(expected);
            let _ = writeln!(
                out,
                "        let __actual_stdout = &__host.stdout().as_bytes()[__stdout_mark..];\n        if __actual_stdout != {e} {{ return Err(format!(\"step #{step_no} (Then stdout == ...): got {{:?}}, expected {{:?}}\", String::from_utf8_lossy(__actual_stdout), String::from_utf8_lossy({e}))); }}"
            );
        }
        ThenStep::StdoutContains { needle } => {
            let n = emit_byte_slice_expr(needle);
            let _ = writeln!(
                out,
                "        let __actual_stdout = &__host.stdout().as_bytes()[__stdout_mark..];\n        if !__bytes_contains(__actual_stdout, {n}) {{ return Err(format!(\"step #{step_no} (Then stdout contains ...): stdout {{:?}} did not contain {{:?}}\", String::from_utf8_lossy(__actual_stdout), String::from_utf8_lossy({n}))); }}"
            );
        }
        ThenStep::DbEq { key, expected } => {
            let k = emit_str_expr(key);
            let e = emit_byte_slice_expr(expected);
            let _ = writeln!(
                out,
                "        if __host.db_get({k}) != Some({e}) {{ return Err(format!(\"step #{step_no} (Then db[{{:?}}] == ...): got {{:?}}, expected Some({{:?}})\", {k}, __host.db_get({k}).map(|b| String::from_utf8_lossy(b).into_owned()), String::from_utf8_lossy({e}))); }}"
            );
        }
        ThenStep::DbAbsent { key } => {
            let k = emit_str_expr(key);
            let _ = writeln!(
                out,
                "        if __host.db_exists({k}) {{ return Err(format!(\"step #{step_no} (Then db[{{:?}}] is absent): key was present\", {k})); }}"
            );
        }
        ThenStep::FsEq { path, expected } => {
            let p = emit_str_expr(path);
            let e = emit_byte_slice_expr(expected);
            let _ = writeln!(
                out,
                "        if __host.fs_read({p}) != Some({e}) {{ return Err(format!(\"step #{step_no} (Then fs[{{:?}}] == ...): got {{:?}}, expected Some({{:?}})\", {p}, __host.fs_read({p}).map(|b| String::from_utf8_lossy(b).into_owned()), String::from_utf8_lossy({e}))); }}"
            );
        }
        ThenStep::FsAbsent { path } => {
            let p = emit_str_expr(path);
            let _ = writeln!(
                out,
                "        if __host.fs_exists({p}) {{ return Err(format!(\"step #{step_no} (Then fs[{{:?}}] is absent): path was present\", {p})); }}"
            );
        }
        ThenStep::HttpCalled { method, url } => {
            let m = emit_str_expr(method);
            let u = emit_str_expr(url);
            let _ = writeln!(
                out,
                "        if !__host.http_calls().iter().any(|c| c.method == {m} && c.url == {u}) {{ return Err(format!(\"step #{step_no}: expected HTTP {{}} {{}} to be called\", {m}, {u})); }}"
            );
        }
        ThenStep::HttpCalledWith { method, url, body } => {
            let m = emit_str_expr(method);
            let u = emit_str_expr(url);
            let b = emit_byte_slice_expr(body);
            let _ = writeln!(
                out,
                "        if !__host.http_calls().iter().any(|c| c.method == {m} && c.url == {u} && c.body.as_slice() == {b}) {{ return Err(format!(\"step #{step_no}: expected HTTP {{}} {{}} to be called with {{:?}}\", {m}, {u}, String::from_utf8_lossy({b}))); }}"
            );
        }
        ThenStep::HttpNotCalled { method, url } => {
            let m = emit_str_expr(method);
            let u = emit_str_expr(url);
            let _ = writeln!(
                out,
                "        if __host.http_calls().iter().any(|c| c.method == {m} && c.url == {u}) {{ return Err(format!(\"step #{step_no}: expected HTTP {{}} {{}} not to be called\", {m}, {u})); }}"
            );
        }
    }
}

fn emit_fuzz_fn(out: &mut String, idx: usize, fz: &ParsedFuzz, seed_override: Option<u64>) {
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
