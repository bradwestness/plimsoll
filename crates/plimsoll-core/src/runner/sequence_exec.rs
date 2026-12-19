//! Stage 8 (`scenario`) compilation and execution driver for `## Sequence` / `#### Sequence` (`SPEC.md` §9.2).

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::analyzer::{ParsedModule, collect_module};
use crate::pipeline::companion_impl_path;
use crate::runner::compile::{CompiledTargetExtra, ExtraRustModule, run_harness_with_extra};
use crate::runner::literals::{emit_byte_slice_expr, emit_str_expr};
use crate::runner::prelude::HARNESS_PRELUDE;
use crate::runner::scenario_ast::{HostInjection, HostParamKind};
use crate::runner::sequence_ast::{
    ParsedSequence, SequenceModuleProvider, SequenceReturnExpect, SequenceStep, normalize_ident,
    parse_sequence,
};
use crate::runner::sim_runtime::{LocalHostTrait, discover_host_traits, emit_host_trait_bridges};
use crate::runner::{
    ScenarioOutcome, collect_harness_results, file_has_no_std_attr, harness_error_diag,
};
use crate::spec::{Diagnostic, SpecDocument, parse_document};

/// Executes all `## Sequence` / `#### Sequence` blocks in `spec` at `stage = "scenario"`.
#[allow(clippy::too_many_arguments)]
pub fn run_sequences(
    spec: &SpecDocument,
    module: &ParsedModule,
    syn_file: &syn::File,
    rs_src: &str,
    impl_path: Option<&Path>,
    spec_path: &Path,
    cache_dir: Option<&Path>,
    timeout_secs: u32,
    seed_override: Option<u64>,
) -> ScenarioOutcome {
    run_sequences_with_extra(
        spec,
        module,
        syn_file,
        rs_src,
        impl_path,
        spec_path,
        cache_dir,
        timeout_secs,
        seed_override,
        None,
        None,
    )
    .0
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_sequences_with_extra(
    spec: &SpecDocument,
    module: &ParsedModule,
    syn_file: &syn::File,
    rs_src: &str,
    impl_path: Option<&Path>,
    spec_path: &Path,
    cache_dir: Option<&Path>,
    timeout_secs: u32,
    seed_override: Option<u64>,
    override_target_source: Option<String>,
    harness_epilogue: Option<String>,
) -> (ScenarioOutcome, Option<String>) {
    let display = spec_path.to_string_lossy();
    let spec_display = display.as_ref();
    let mut outcome = ScenarioOutcome::default();

    if spec.sequences.is_empty() {
        return (outcome, None);
    }

    let local_host_traits = discover_host_traits(syn_file);
    let local_trait_names: BTreeSet<String> =
        local_host_traits.iter().map(|t| t.name.clone()).collect();
    let (providers, extra_modules) = build_providers(spec, module, spec_path, &local_trait_names);

    let mut parsed_seqs = Vec::new();
    for (idx, seq) in spec.sequences.iter().enumerate() {
        match parse_sequence(seq, idx, &providers) {
            Ok(p) => parsed_seqs.push(p),
            Err(msg) => outcome
                .diagnostics
                .push(Diagnostic::error("scenario", msg).with_spec(spec_display)),
        }
    }

    if !outcome.diagnostics.is_empty() || parsed_seqs.is_empty() {
        return (outcome, None);
    }

    let used_aliases: BTreeSet<&str> = parsed_seqs
        .iter()
        .flat_map(|s| s.steps.iter())
        .filter_map(|st| match st {
            SequenceStep::Call { crate_alias, .. } if crate_alias != "plimsoll_target" => {
                Some(crate_alias.as_str())
            }
            _ => None,
        })
        .collect();
    let active_extras: Vec<ExtraRustModule> = extra_modules
        .into_iter()
        .filter(|m| used_aliases.contains(m.alias.as_str()))
        .collect();

    let expected: Vec<(&str, &str, String)> = parsed_seqs
        .iter()
        .map(|s| ("scenario", s.label.as_str(), s.label.clone()))
        .collect();
    let harness_src = generate_sequence_harness(&parsed_seqs, &local_host_traits, seed_override);
    let has_no_std = file_has_no_std_attr(syn_file);
    let extra = CompiledTargetExtra {
        force_standalone: false,
        include_enclosing_lib: false,
        extra_deps: active_extras,
        override_target_source,
        harness_epilogue,
    };

    let run = match run_harness_with_extra(
        rs_src,
        impl_path,
        has_no_std,
        &harness_src,
        cache_dir,
        timeout_secs,
        Some(spec),
        &extra,
    ) {
        Ok(r) => r,
        Err(msg) => {
            outcome
                .diagnostics
                .push(harness_error_diag("scenario", msg, spec_display));
            return (outcome, None);
        }
    };

    collect_harness_results(&run, &expected, spec_display, "scenario", &mut outcome);
    (outcome, Some(run.stdout))
}

fn build_providers(
    spec: &SpecDocument,
    local_module: &ParsedModule,
    spec_path: &Path,
    local_trait_names: &BTreeSet<String>,
) -> (Vec<SequenceModuleProvider>, Vec<ExtraRustModule>) {
    let mut providers = Vec::new();
    let mut extra_modules = Vec::new();

    let mut local_aliases = aliases_for_spec(spec_path, &spec.name, None);
    local_aliases.insert(normalize_ident("self"));
    providers.push(SequenceModuleProvider {
        crate_alias: "plimsoll_target".to_string(),
        display_name: spec.name.clone(),
        aliases: local_aliases,
        module: local_module.clone(),
        host_traits: local_trait_names.clone(),
    });

    let owner_dir = spec_path.parent().unwrap_or_else(|| Path::new("."));
    let mut seen_paths: BTreeSet<PathBuf> = BTreeSet::new();
    if let Ok(c) = std::fs::canonicalize(spec_path) {
        seen_paths.insert(c);
    }

    for (idx, imp) in spec.imports.iter().enumerate() {
        if !imp.path.ends_with(".rs.v.md") {
            continue;
        }
        let target_spec = owner_dir.join(&imp.path);
        let Ok(target_canon) = std::fs::canonicalize(&target_spec) else {
            continue;
        };
        if !seen_paths.insert(target_canon.clone()) {
            continue;
        }
        let Some(target_rs) = companion_impl_path(&target_canon).filter(|p| p.is_file()) else {
            continue;
        };
        let Ok(spec_text) = std::fs::read_to_string(&target_canon) else {
            continue;
        };
        let Some(imp_spec) = parse_document(&spec_text, None).spec else {
            continue;
        };
        let Ok(rs_src) = std::fs::read_to_string(&target_rs) else {
            continue;
        };
        let Ok(imp_syn) = syn::parse_file(&rs_src) else {
            continue;
        };
        let imp_mod = collect_module(&imp_syn);
        let imp_traits: BTreeSet<String> = discover_host_traits(&imp_syn)
            .into_iter()
            .map(|t| t.name)
            .collect();
        let crate_alias = format!("plimsoll_seq_dep_{idx}");
        let aliases = aliases_for_spec(&target_canon, &imp_spec.name, imp.alias.as_deref());
        providers.push(SequenceModuleProvider {
            crate_alias: crate_alias.clone(),
            display_name: imp.alias.clone().unwrap_or_else(|| imp_spec.name.clone()),
            aliases,
            module: imp_mod,
            host_traits: imp_traits,
        });
        extra_modules.push(ExtraRustModule {
            alias: crate_alias,
            rs_src,
            has_no_std_attr: file_has_no_std_attr(&imp_syn),
        });
    }

    (providers, extra_modules)
}

fn aliases_for_spec(
    path: &Path,
    spec_name: &str,
    explicit_alias: Option<&str>,
) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Some(a) = explicit_alias {
        set.insert(normalize_ident(a));
    }
    set.insert(normalize_ident(spec_name));
    for seg in spec_name.split('/') {
        let norm = normalize_ident(seg);
        if !norm.is_empty() {
            set.insert(norm);
        }
    }
    if let Some(name) = path.file_name().and_then(|n| n.to_str())
        && let Some(stem) = name.strip_suffix(".rs.v.md")
    {
        set.insert(normalize_ident(stem));
    }
    set
}

fn generate_sequence_harness(
    sequences: &[ParsedSequence],
    host_traits: &[LocalHostTrait],
    seed_override: Option<u64>,
) -> String {
    let mut out = String::with_capacity(4096);
    out.push_str(HARNESS_PRELUDE);
    emit_host_trait_bridges(&mut out, host_traits);

    for (idx, seq) in sequences.iter().enumerate() {
        emit_sequence_fn(&mut out, idx, seq, seed_override);
    }

    out.push_str("fn main() {\n");
    for idx in 0..sequences.len() {
        let _ = writeln!(out, "    __run_sequence_{idx}();");
    }
    out.push_str("}\n");
    out
}

fn emit_sequence_fn(
    out: &mut String,
    idx: usize,
    seq: &ParsedSequence,
    seed_override: Option<u64>,
) {
    let label_lit = emit_str_expr(&seq.label);
    let init_seed = seed_override.or(seq.seed).unwrap_or(1);
    let _ = writeln!(out, "fn __run_sequence_{idx}() {{");
    let _ = writeln!(out, "    let __seq_seed: u64 = {init_seed}u64;");
    out.push_str("    let outcome: Result<(), String> = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<(), String> {\n");
    out.push_str("        let mut __host = plimsoll::sim::SimHost::new(__seq_seed);\n");
    out.push_str("        let mut __stdout_mark: usize = 0;\n");

    let mut call_counter = 0usize;
    for (step_idx, step) in seq.steps.iter().enumerate() {
        let step_no = step_idx + 1;
        match step {
            SequenceStep::Call {
                crate_alias,
                fn_name,
                inject_host,
                args,
                ..
            } => {
                call_counter += 1;
                let res_var = format!("__seq_res_{call_counter}");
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
                    "        let {res_var} = {crate_alias}::{fn_name}({});",
                    full_args.join(", ")
                );
            }
            SequenceStep::ReturnCheck { expect } => {
                let res_var = format!("__seq_res_{call_counter}");
                match expect {
                    SequenceReturnExpect::Any => {
                        let _ = writeln!(out, "        let _ = &{res_var};");
                    }
                    SequenceReturnExpect::Exact {
                        expected_rust,
                        is_bytes_return,
                    } => {
                        if *is_bytes_return {
                            let _ = writeln!(
                                out,
                                "        if __plimsoll_as_bytes(&{res_var}) != {expected_rust} {{ return Err(format!(\"sequence step #{step_no} return mismatch: got {{:?}}, expected {{:?}}\", __plimsoll_as_bytes(&{res_var}), {expected_rust})); }}"
                            );
                        } else {
                            let _ = writeln!(
                                out,
                                "        let __expected_{step_no} = {expected_rust};\n        if {res_var} != __expected_{step_no} {{ return Err(format!(\"sequence step #{step_no} return mismatch: got {{:?}}, expected {{:?}}\", {res_var}, __expected_{step_no})); }}"
                            );
                        }
                    }
                }
            }
            SequenceStep::StdoutNote { expected } => {
                let e = emit_byte_slice_expr(expected);
                let _ = writeln!(
                    out,
                    "        let __actual_stdout = &__host.stdout().as_bytes()[__stdout_mark..];\n        if __actual_stdout != {e} {{ return Err(format!(\"sequence step #{step_no} stdout mismatch: got {{:?}}, expected {{:?}}\", String::from_utf8_lossy(__actual_stdout), String::from_utf8_lossy({e}))); }}"
                );
            }
        }
    }

    out.push_str("        Ok(())\n");
    out.push_str("    })) {\n");
    out.push_str("        Ok(res) => res,\n");
    out.push_str("        Err(payload) => Err(format!(\"panic during sequence: {}\", __panic_msg(payload))),\n");
    out.push_str("    };\n");
    out.push_str("    match outcome {\n");
    let _ = writeln!(
        out,
        "        Ok(()) => __emit_result(\"scenario\", {label_lit}, {label_lit}, 1, true, 1, None, &[]),"
    );
    let _ = writeln!(
        out,
        "        Err(err) => {{ let __w = vec![(\"seed\".to_string(), __seq_seed.to_string())]; __emit_result(\"scenario\", {label_lit}, {label_lit}, 1, false, 1, Some(&err), &__w); }}"
    );
    out.push_str("    }\n}\n");
}
