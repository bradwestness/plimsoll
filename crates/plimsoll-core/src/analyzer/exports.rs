//! Export signature parity, spec-driven visibility, and type/function collection from `syn::File`.

use std::collections::{BTreeMap, BTreeSet};

use syn::{Attribute, Fields, FnArg, ImplItem, Item, ReturnType, Signature, Type, Visibility};

use crate::spec::{Diagnostic, DocumentKind, SpecDocument, SpecFunction};

/// Collected Rust declarations from an implementation file (`<module>.rs`).
#[derive(Debug, Clone)]
pub struct ParsedModule {
    /// Free functions keyed by name, and inherent methods keyed by `"Type::method"`.
    pub functions: BTreeMap<String, CollectedFn>,
    /// Declared unit enums mapped to their ordered variant names.
    pub enums: BTreeMap<String, Vec<String>>,
    /// Declared structs mapped to ordered `(field_name, type_string)` pairs.
    pub structs: BTreeMap<String, Vec<(String, String)>>,
    /// Declared integer `const` items mapped to their values.
    pub consts: BTreeMap<String, i128>,
}

/// A parsed Rust function or inherent method collected for export and SMT checks.
#[derive(Debug, Clone)]
pub struct CollectedFn {
    /// Canonical name (`fn_name` or `Type::method`).
    pub name: String,
    /// `true` if declared `pub`.
    pub is_pub: bool,
    /// Optional receiver type name for inherent methods (`impl Type`).
    pub self_type: Option<String>,
    /// Function signature.
    pub sig: Signature,
    /// Function body block.
    pub block: syn::Block,
}

/// Collects functions, methods, structs, and enums from a `syn::File` (ignoring `#[cfg(test)]`).
pub fn collect_module(file: &syn::File) -> ParsedModule {
    let mut functions = BTreeMap::new();
    let mut enums = BTreeMap::new();
    let mut structs = BTreeMap::new();
    let mut consts = BTreeMap::new();

    for item in &file.items {
        match item {
            Item::Fn(func) if !is_cfg_test(&func.attrs) => {
                let name = func.sig.ident.to_string();
                functions.insert(
                    name.clone(),
                    CollectedFn {
                        name,
                        is_pub: matches!(func.vis, Visibility::Public(_)),
                        self_type: None,
                        sig: func.sig.clone(),
                        block: (*func.block).clone(),
                    },
                );
            }
            Item::Impl(imp) if !is_cfg_test(&imp.attrs) && imp.trait_.is_none() => {
                let ty_name = type_to_compact_string(&imp.self_ty);
                for impl_item in &imp.items {
                    if let ImplItem::Fn(m) = impl_item
                        && !is_cfg_test(&m.attrs)
                    {
                        let full = format!("{ty_name}::{}", m.sig.ident);
                        functions.insert(
                            full.clone(),
                            CollectedFn {
                                name: full,
                                is_pub: matches!(m.vis, Visibility::Public(_)),
                                self_type: Some(ty_name.clone()),
                                sig: m.sig.clone(),
                                block: m.block.clone(),
                            },
                        );
                    }
                }
            }
            Item::Enum(en) if !is_cfg_test(&en.attrs) => {
                let variants = en.variants.iter().map(|v| v.ident.to_string()).collect();
                enums.insert(en.ident.to_string(), variants);
            }
            Item::Struct(st) if !is_cfg_test(&st.attrs) => {
                let fields = match &st.fields {
                    Fields::Named(named) => named
                        .named
                        .iter()
                        .filter_map(|f| {
                            Some((f.ident.as_ref()?.to_string(), type_to_compact_string(&f.ty)))
                        })
                        .collect(),
                    Fields::Unnamed(unnamed) => unnamed
                        .unnamed
                        .iter()
                        .enumerate()
                        .map(|(i, f)| (i.to_string(), type_to_compact_string(&f.ty)))
                        .collect(),
                    Fields::Unit => Vec::new(),
                };
                structs.insert(st.ident.to_string(), fields);
            }
            Item::Const(c) if !is_cfg_test(&c.attrs) => {
                if let syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Int(li),
                    ..
                }) = &*c.expr
                    && let Ok(val) = li.base10_parse::<i128>()
                {
                    consts.insert(c.ident.to_string(), val);
                }
            }
            _ => {}
        }
    }

    ParsedModule {
        functions,
        enums,
        structs,
        consts,
    }
}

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
        let Some(impl_fn) = module.functions.get(&spec_fn.name) else {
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

fn check_signature_parity(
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

    for (spec_p, (impl_name, impl_ty)) in spec_fn.parameters.iter().zip(impl_params.iter()) {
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
                let ty = match (&r.reference, &r.mutability) {
                    (Some(_), Some(_)) => "&mut self",
                    (Some(_), None) => "&self",
                    (None, _) => "self",
                };
                ("self".to_string(), ty.to_string())
            }
            FnArg::Typed(pt) => {
                let name = match &*pt.pat {
                    syn::Pat::Ident(pi) => pi.ident.to_string(),
                    _ => "_".to_string(),
                };
                (name, type_to_compact_string(&pt.ty))
            }
        })
        .collect()
}

/// Normalizes a `syn::Type` to a compact deterministic string without extra spaces.
pub fn type_to_compact_string(ty: &Type) -> String {
    match ty {
        Type::Path(tp) => {
            let mut out = String::new();
            for (idx, seg) in tp.path.segments.iter().enumerate() {
                if idx > 0 {
                    out.push_str("::");
                }
                out.push_str(&seg.ident.to_string());
                if let syn::PathArguments::AngleBracketed(ab) = &seg.arguments {
                    out.push('<');
                    let args: Vec<String> = ab
                        .args
                        .iter()
                        .filter_map(|a| match a {
                            syn::GenericArgument::Type(t) => Some(type_to_compact_string(t)),
                            _ => None,
                        })
                        .collect();
                    out.push_str(&args.join(","));
                    out.push('>');
                }
            }
            out
        }
        Type::Reference(r) => {
            if r.mutability.is_some() {
                format!("&mut {}", type_to_compact_string(&r.elem))
            } else {
                format!("&{}", type_to_compact_string(&r.elem))
            }
        }
        Type::Slice(s) => format!("[{}]", type_to_compact_string(&s.elem)),
        Type::Tuple(t) => {
            let elems: Vec<String> = t.elems.iter().map(type_to_compact_string).collect();
            format!("({})", elems.join(","))
        }
        Type::Group(g) => type_to_compact_string(&g.elem),
        Type::Paren(p) => type_to_compact_string(&p.elem),
        _ => "unsupported".to_string(),
    }
}

fn normalize_type(raw: &str) -> String {
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    match compact.as_str() {
        "int" => "i64".to_string(),
        "float" => "f64".to_string(),
        "unit" => "()".to_string(),
        "string" | "text" => "String".to_string(),
        _ => compact,
    }
}

fn types_compatible(spec_ty: &str, impl_ty: &str) -> bool {
    normalize_type(spec_ty) == normalize_type(impl_ty)
}

fn is_cfg_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if let syn::Meta::List(ml) = &attr.meta
            && ml.path.is_ident("cfg")
        {
            return ml.tokens.to_string().trim() == "test";
        }
        false
    })
}
