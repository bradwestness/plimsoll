//! Deterministic Rust harness code generator for `#### Scenario:` and `#### Fuzz` blocks.

use std::fmt::Write as _;

use crate::runner::examples::ParsedExample;
use crate::runner::fuzz_ast::ParsedFuzz;
use crate::runner::fuzz_codegen::emit_fuzz_fn;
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
    out.push_str("        let mut __stderr_mark: usize = 0;\n");
    out.push_str("        let mut __http_mark: usize = 0;\n");
    out.push_str("        let mut __unmocked_mark: usize = 0;\n");
    out.push_str("        let mut __last_fault: Option<String> = None;\n");
    out.push_str("        let mut __last_fault_disallowed: Option<String> = None;\n");
    out.push_str("        let mut __fault_unsettled: bool = false;\n");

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

    out.push_str("        if __fault_unsettled { return Err(format!(\"panic during scenario: {}\", __last_fault.as_deref().unwrap_or(\"unknown\"))); }\n");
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
        GivenStep::Stdin { input } => {
            let _ = writeln!(
                out,
                "        __host.set_stdin({});",
                emit_byte_slice_expr(input)
            );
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
            param_names,
            given_checks,
            ..
        } => {
            *call_counter += 1;
            let res_var = format!("__call_res_{call_counter}");
            out.push_str("        if __fault_unsettled { return Err(format!(\"panic during scenario: {}\", __last_fault.as_deref().unwrap_or(\"unknown\"))); }\n");
            out.push_str("        __stdout_mark = __host.stdout().len();\n");
            out.push_str("        __stderr_mark = __host.stderr().len();\n");
            out.push_str("        __http_mark = __host.http_calls().len();\n");
            out.push_str("        __unmocked_mark = __host.unmocked_http_count();\n");
            if given_checks.is_empty() {
                out.push_str("        let __precond_ok: bool = true;\n");
            } else {
                out.push_str("        let __precond_ok: bool = {\n");
                for (pname, arg_expr) in param_names.iter().zip(args.iter()) {
                    let _ = writeln!(out, "            let {pname} = ({arg_expr});");
                }
                let joined = given_checks
                    .iter()
                    .map(|c| format!("({c})"))
                    .collect::<Vec<_>>()
                    .join(" && ");
                let _ = writeln!(out, "            {joined}");
                out.push_str("        };\n");
            }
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
                "        let {res_var} = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| plimsoll_target::{callee}({}))) {{",
                full_args.join(", ")
            );
            out.push_str("            Ok(__v) => { __last_fault = None; __last_fault_disallowed = None; __fault_unsettled = false; Some(__v) }\n");
            out.push_str("            Err(__payload) => {\n");
            out.push_str("                __fault_unsettled = true;\n");
            out.push_str("                let __msg_opt = __panic_msg_opt(__payload);\n");
            out.push_str("                if !__precond_ok {\n");
            out.push_str("                    __last_fault_disallowed = Some(\"violated precondition\".to_string());\n");
            out.push_str("                    __last_fault = Some(__msg_opt.unwrap_or_else(|| \"non-string panic\".to_string()));\n");
            out.push_str(
                "                } else if __host.unmocked_http_count() > __unmocked_mark {\n",
            );
            out.push_str("                    __last_fault_disallowed = Some(\"unresolved effect (unmocked virtual HTTP route)\".to_string());\n");
            out.push_str("                    __last_fault = Some(__msg_opt.unwrap_or_else(|| \"non-string panic\".to_string()));\n");
            out.push_str("                } else if let Some(__msg) = __msg_opt {\n");
            out.push_str(
                "                    if __msg.contains(\"unmocked virtual HTTP route:\") {\n",
            );
            out.push_str("                        __last_fault_disallowed = Some(\"unresolved effect\".to_string());\n");
            out.push_str("                    } else {\n");
            out.push_str("                        __last_fault_disallowed = None;\n");
            out.push_str("                    }\n");
            out.push_str("                    __last_fault = Some(__msg);\n");
            out.push_str("                } else {\n");
            out.push_str("                    __last_fault_disallowed = Some(\"non-string panic\".to_string());\n");
            out.push_str(
                "                    __last_fault = Some(\"non-string panic\".to_string());\n",
            );
            out.push_str("                }\n");
            out.push_str("                None\n");
            out.push_str("            }\n");
            out.push_str("        };\n");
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
            let _ = writeln!(
                out,
                "        let Some(ref __val_{step_no}) = {res_var} else {{ return Err(format!(\"step #{step_no} (Then returns == ...): invocation failed ({{}})\", __last_fault.as_deref().unwrap_or(\"unknown\"))); }};"
            );
            if *is_bytes_return {
                let _ = writeln!(
                    out,
                    "        if __plimsoll_as_bytes(__val_{step_no}) != {expected_rust} {{ return Err(format!(\"step #{step_no} (Then returns == ...): got {{:?}}, expected {{:?}}\", __plimsoll_as_bytes(__val_{step_no}), {expected_rust})); }}"
                );
            } else {
                let _ = writeln!(
                    out,
                    "        let __expected_{step_no} = {expected_rust};\n        if *__val_{step_no} != __expected_{step_no} {{ return Err(format!(\"step #{step_no} (Then returns == ...): got {{:?}}, expected {{:?}}\", __val_{step_no}, __expected_{step_no})); }}"
                );
            }
        }
        ThenStep::ReturnsContains { needle } => {
            let n = emit_byte_slice_expr(needle);
            let _ = writeln!(
                out,
                "        let Some(ref __val_{step_no}) = {res_var} else {{ return Err(format!(\"step #{step_no} (Then returns contains ...): invocation failed ({{}})\", __last_fault.as_deref().unwrap_or(\"unknown\"))); }};"
            );
            let _ = writeln!(
                out,
                "        if !__plimsoll_contains_bytes(__val_{step_no}, {n}) {{ return Err(format!(\"step #{step_no} (Then returns contains ...): return value {{:?}} did not contain {{:?}}\", __val_{step_no}, String::from_utf8_lossy({n}))); }}"
            );
        }
        ThenStep::StdoutEq { .. }
        | ThenStep::StdoutContains { .. }
        | ThenStep::StderrEq { .. }
        | ThenStep::StderrContains { .. } => emit_stream_then_step(out, step_no, t),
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
        ThenStep::HttpCalled { .. }
        | ThenStep::HttpCalledWith { .. }
        | ThenStep::HttpCalledTimes { .. }
        | ThenStep::HttpCalledTimesInLastCall { .. }
        | ThenStep::HttpNotCalled { .. } => emit_http_then_step(out, step_no, t),
        ThenStep::FailsWith { fault } => {
            let f = emit_str_expr(fault);
            let _ = writeln!(
                out,
                "        if let Some(ref __reason) = __last_fault_disallowed {{ return Err(format!(\"step #{step_no} (Then fails with {{:?}}): {{__reason}} cannot satisfy 'fails with'\", {f})); }}"
            );
            let _ = writeln!(
                out,
                "        match __last_fault.as_deref() {{\n            Some(__actual) if __actual == {f} => {{ __fault_unsettled = false; }}\n            Some(__actual) => return Err(format!(\"step #{step_no} (Then fails with {{:?}}): got fault {{:?}}\", {f}, __actual)),\n            None => return Err(format!(\"step #{step_no} (Then fails with {{:?}}): invocation returned normally instead of failing\", {f})),\n        }}"
            );
        }
    }
}

fn emit_stream_then_step(out: &mut String, step_no: usize, t: &ThenStep) {
    let (stream, mark, op, target, contains) = match t {
        ThenStep::StdoutEq { expected } => ("stdout", "__stdout_mark", "==", expected, false),
        ThenStep::StdoutContains { needle } => {
            ("stdout", "__stdout_mark", "contains", needle, true)
        }
        ThenStep::StderrEq { expected } => ("stderr", "__stderr_mark", "==", expected, false),
        ThenStep::StderrContains { needle } => {
            ("stderr", "__stderr_mark", "contains", needle, true)
        }
        _ => return,
    };
    let lit = emit_byte_slice_expr(target);
    if contains {
        let _ = writeln!(
            out,
            "        let __actual_{stream} = &__host.{stream}().as_bytes()[{mark}..];\n        if !__bytes_contains(__actual_{stream}, {lit}) {{ return Err(format!(\"step #{step_no} (Then {stream} {op} ...): {stream} {{:?}} did not contain {{:?}}\", String::from_utf8_lossy(__actual_{stream}), String::from_utf8_lossy({lit}))); }}"
        );
    } else {
        let _ = writeln!(
            out,
            "        let __actual_{stream} = &__host.{stream}().as_bytes()[{mark}..];\n        if __actual_{stream} != {lit} {{ return Err(format!(\"step #{step_no} (Then {stream} {op} ...): got {{:?}}, expected {{:?}}\", String::from_utf8_lossy(__actual_{stream}), String::from_utf8_lossy({lit}))); }}"
        );
    }
}

fn emit_http_then_step(out: &mut String, step_no: usize, t: &ThenStep) {
    match t {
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
        ThenStep::HttpCalledTimes {
            method,
            url,
            expected_count,
        } => {
            let m = emit_str_expr(method);
            let u = emit_str_expr(url);
            let _ = writeln!(
                out,
                "        let __actual_{step_no} = __host.http_calls().iter().filter(|c| c.method == {m} && c.url == {u}).count();\n        if __actual_{step_no} != {expected_count} {{ return Err(format!(\"step #{step_no}: expected HTTP {{}} {{}} to be called {expected_count} times, got {{}}\", {m}, {u}, __actual_{step_no})); }}"
            );
        }
        ThenStep::HttpCalledTimesInLastCall {
            method,
            url,
            expected_count,
        } => {
            let m = emit_str_expr(method);
            let u = emit_str_expr(url);
            let _ = writeln!(
                out,
                "        let __actual_{step_no} = __host.http_calls()[__http_mark..].iter().filter(|c| c.method == {m} && c.url == {u}).count();\n        if __actual_{step_no} != {expected_count} {{ return Err(format!(\"step #{step_no}: expected HTTP {{}} {{}} to be called {expected_count} times in last call, got {{}}\", {m}, {u}, __actual_{step_no})); }}"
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
        _ => {}
    }
}
