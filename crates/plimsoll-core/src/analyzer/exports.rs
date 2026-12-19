//! Export signature parity and spec-driven public visibility verification (`export` stage).

use std::collections::BTreeSet;

use syn::{FnArg, ReturnType, Signature};

pub use crate::analyzer::collect::{
    CollectedFn, EnumVariantFields, EnumVariantInfo, FromImpl, ParsedModule, TraitImpl,
    collect_module, type_to_compact_string,
};
use crate::spec::{Diagnostic, DocumentKind, SpecDocument, SpecFunction};

/// Checks `## Behavior` signature parity and spec-driven public visibility (`export` stage).
pub fn check_exports(
    module: &ParsedModule,
    spec: &SpecDocument,
    spec_path: &str,
) -> Vec<Diagnostic> {
    if spec.document_kind != DocumentKind::Behavior {
        return Vec::new();
    }

    let mut diags = Vec::new();
    let declared: BTreeSet<&str> = spec.functions.iter().map(|f| f.name.as_str()).collect();

    for spec_fn in &spec.functions {
        let Some(impl_fn) = module.find_fn_or_trait_method(&spec_fn.name) else {
            diags.push(
                Diagnostic::error(
                    "export",
                    format!(
                        "declared function '{}' not found in implementation",
                        spec_fn.name
                    ),
                )
                .with_spec(spec_path)
                .with_target(&spec_fn.name)
                .with_line(spec_fn.line),
            );
            continue;
        };

        if !impl_fn.is_pub {
            diags.push(
                Diagnostic::error(
                    "export",
                    format!("declared function '{}' must be `pub`", spec_fn.name),
                )
                .with_spec(spec_path)
                .with_target(&spec_fn.name)
                .with_line(spec_fn.line),
            );
        }

        check_signature_parity(spec_fn, impl_fn, spec_path, &mut diags);
    }

    // Spec-driven visibility: undeclared `pub fn` items are forbidden!
    for (name, func) in &module.functions {
        if func.is_pub && !declared.contains(name.as_str()) {
            diags.push(
                Diagnostic::error(
                    "export",
                    format!(
                        "undeclared public export '{name}' is not listed under '## Behavior' (make it private or declare it in the spec)"
                    ),
                )
                .with_spec(spec_path)
                .with_target(name),
            );
        }
    }

    diags
}

/// Checks `## Tests` signature rules (zero parameters, `bool` or `()` / `unit` return),
/// Rust implementation parity, and forbids undeclared `pub fn` exports (`export` stage).
pub fn check_test_exports(
    module: &ParsedModule,
    spec: &SpecDocument,
    spec_path: &str,
) -> Vec<Diagnostic> {
    if spec.document_kind != DocumentKind::Tests {
        return Vec::new();
    }

    let mut diags = Vec::new();
    let declared: BTreeSet<&str> = spec.functions.iter().map(|f| f.name.as_str()).collect();

    for spec_fn in &spec.functions {
        if !spec_fn.parameters.is_empty() {
            diags.push(
                Diagnostic::error(
                    "export",
                    format!(
                        "test function '{}' under '## Tests' must take zero parameters, found {}",
                        spec_fn.name,
                        spec_fn.parameters.len()
                    ),
                )
                .with_spec(spec_path)
                .with_target(&spec_fn.name)
                .with_line(spec_fn.line),
            );
        }
        let norm_ret = normalize_type(&spec_fn.return_type);
        if !matches!(norm_ret.as_str(), "bool" | "()") {
            diags.push(
                Diagnostic::error(
                    "export",
                    format!(
                        "test function '{}' under '## Tests' must return 'bool' or '()' / 'unit', found '{}'",
                        spec_fn.name, spec_fn.return_type
                    ),
                )
                .with_spec(spec_path)
                .with_target(&spec_fn.name)
                .with_line(spec_fn.line),
            );
        }

        let Some(impl_fn) = module.functions.get(&spec_fn.name) else {
            diags.push(
                Diagnostic::error(
                    "export",
                    format!(
                        "declared test function '{}' not found in implementation",
                        spec_fn.name
                    ),
                )
                .with_spec(spec_path)
                .with_target(&spec_fn.name)
                .with_line(spec_fn.line),
            );
            continue;
        };

        check_signature_parity(spec_fn, impl_fn, spec_path, &mut diags);
    }

    for (name, func) in &module.functions {
        if func.is_pub && !declared.contains(name.as_str()) {
            diags.push(
                Diagnostic::error(
                    "export",
                    format!(
                        "undeclared public export '{name}' in '## Tests' module (make it private or declare it in '## Tests')"
                    ),
                )
                .with_spec(spec_path)
                .with_target(name),
            );
        }
    }

    diags
}

pub(crate) fn check_signature_parity(
    spec_fn: &SpecFunction,
    impl_fn: &CollectedFn,
    spec_path: &str,
    diags: &mut Vec<Diagnostic>,
) {
    let impl_params = extract_params(&impl_fn.sig);
    if impl_params.len() != spec_fn.parameters.len() {
        diags.push(
            Diagnostic::error(
                "export",
                format!(
                    "function '{}' has {} parameter(s) in Rust, but spec declares {}",
                    spec_fn.name,
                    impl_params.len(),
                    spec_fn.parameters.len()
                ),
            )
            .with_spec(spec_path)
            .with_target(&spec_fn.name)
            .with_line(spec_fn.line),
        );
        return;
    }

    for (idx, (spec_p, (impl_name, impl_ty))) in spec_fn
        .parameters
        .iter()
        .zip(impl_params.iter())
        .enumerate()
    {
        if impl_name != "_"
            && impl_name != &spec_p.name
            && impl_name.strip_prefix('_') != Some(spec_p.name.as_str())
        {
            diags.push(
                Diagnostic::error(
                    "export",
                    format!(
                        "parameter #{} of '{}' is named '{impl_name}' in Rust, expected '{}'",
                        idx + 1,
                        spec_fn.name,
                        spec_p.name
                    ),
                )
                .with_spec(spec_path)
                .with_target(&spec_fn.name)
                .with_line(spec_fn.line),
            );
        }
        if !types_compatible(&spec_p.ty, impl_ty) {
            diags.push(
                Diagnostic::error(
                    "export",
                    format!(
                        "parameter '{impl_name}' of '{}' has type '{impl_ty}', expected '{}'",
                        spec_fn.name, spec_p.ty
                    ),
                )
                .with_spec(spec_path)
                .with_target(&spec_fn.name)
                .with_line(spec_fn.line),
            );
        }
    }

    let impl_ret = match &impl_fn.sig.output {
        ReturnType::Default => "()".to_string(),
        ReturnType::Type(_, ty) => type_to_compact_string(ty),
    };
    if !types_compatible(&spec_fn.return_type, &impl_ret) {
        diags.push(
            Diagnostic::error(
                "export",
                format!(
                    "function '{}' returns '{impl_ret}', expected '{}'",
                    spec_fn.name, spec_fn.return_type
                ),
            )
            .with_spec(spec_path)
            .with_target(&spec_fn.name)
            .with_line(spec_fn.line),
        );
    }
}

fn extract_params(sig: &Signature) -> Vec<(String, String)> {
    sig.inputs
        .iter()
        .map(|arg| match arg {
            FnArg::Receiver(r) => {
                let ty = match &r.kind {
                    syn::ReceiverKind::Reference(_, _, Some(_)) => "&mut self",
                    syn::ReceiverKind::Reference(_, _, None) => "&self",
                    _ => "self",
                };
                ("self".to_string(), ty.to_string())
            }
            FnArg::Typed(pt) => {
                let name = match &*pt.pat {
                    syn::Pat::Ident(pi) if pi.subpat.is_none() => pi.ident.to_string(),
                    syn::Pat::Wild(_) => "_".to_string(),
                    _ => "<pattern>".to_string(),
                };
                (name, type_to_compact_string(&pt.ty))
            }
        })
        .collect()
}

pub(crate) fn normalize_type(raw: &str) -> String {
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    let compact = compact.replace("plimsoll::sim::SimHost", "SimHost");
    match compact.as_str() {
        "int" => "i64".to_string(),
        "unit" => "()".to_string(),
        "string" => "String".to_string(),
        "bytes" => "&[u8]".to_string(),
        _ => compact,
    }
}

fn types_compatible(spec_ty: &str, impl_ty: &str) -> bool {
    normalize_type(spec_ty) == normalize_type(impl_ty)
}
