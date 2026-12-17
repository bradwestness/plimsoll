//! AST declaration collection from `syn::File` (functions, methods, enums, structs, constants, and `From` impls).

use std::collections::{BTreeMap, BTreeSet};

use syn::{Attribute, Fields, FnArg, ImplItem, Item, Signature, Type, Visibility};

/// Variant field layout for a collected Rust `enum`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnumVariantFields {
    /// Unit variant (`Foo::Bar`).
    Unit,
    /// Tuple variant (`Foo::Bar(u64, bool)`) with ordered compact type strings.
    Tuple(Vec<String>),
    /// Struct variant (`Foo::Bar { x: u64, y: bool }`) with ordered `(field_name, type_string)` pairs.
    Struct(Vec<(String, String)>),
}

/// Metadata for a single variant of a collected Rust `enum`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnumVariantInfo {
    /// Variant identifier.
    pub name: String,
    /// Variant payload layout.
    pub fields: EnumVariantFields,
}

/// Collected `impl From<Source> for Target` conversion method for `?` and `From::from` lowering.
#[derive(Debug, Clone)]
pub struct FromImpl {
    /// Source type string (normalized compact form).
    pub source_ty: String,
    /// Target type string (normalized compact form).
    pub target_ty: String,
    /// Parameter binding identifier in `fn from(<param>: Source) -> Self`.
    pub param_name: String,
    /// Function body block.
    pub block: syn::Block,
}

/// Collected `impl Trait for SelfTy` block for `## Interface` & `## Bindings` subtyping proofs.
#[derive(Debug, Clone)]
pub struct TraitImpl {
    /// Short trait name (trailing path segment, e.g. `DiscountPolicy`).
    pub trait_name: String,
    /// Concrete implementing type name (e.g. `CappedFlatDiscount`).
    pub self_ty: String,
    /// Methods defined inside this trait `impl` block, keyed by short method identifier.
    pub methods: BTreeMap<String, CollectedFn>,
}

/// Collected Rust declarations from an implementation file (`<module>.rs`).
#[derive(Debug, Clone)]
pub struct ParsedModule {
    /// Free functions keyed by name, and inherent methods keyed by `"Type::method"`.
    pub functions: BTreeMap<String, CollectedFn>,
    /// Collected `impl Trait for Type` blocks (excluding `#[cfg(test)]`).
    pub trait_impls: Vec<TraitImpl>,
    /// Declared enums mapped to their ordered variant names.
    pub enums: BTreeMap<String, Vec<String>>,
    /// Declared enums mapped to their full variant payload layouts.
    pub enum_defs: BTreeMap<String, Vec<EnumVariantInfo>>,
    /// Declared structs mapped to ordered `(field_name, type_string)` pairs.
    pub structs: BTreeMap<String, Vec<(String, String)>>,
    /// Declared integer `const` items mapped to their values.
    pub consts: BTreeMap<String, i128>,
    /// All declared `const` item identifiers (including non-integer or computed constants).
    pub const_names: BTreeSet<String>,
    /// Collected `impl From<Source> for Target` conversions keyed by `(source_ty, target_ty)`.
    pub from_impls: BTreeMap<(String, String), FromImpl>,
    /// Extracted `// @invariant: <expr>` loop annotations keyed by 1-based line number of `for`.
    pub loop_invariants: BTreeMap<usize, Vec<String>>,
}

impl ParsedModule {
    /// Resolves `name` as a free function / inherent method in `self.functions`, or as a
    /// `SelfTy::method` implemented inside a unique `impl Trait for SelfTy` block.
    pub fn find_fn_or_trait_method(&self, name: &str) -> Option<&CollectedFn> {
        if let Some(f) = self.functions.get(name) {
            return Some(f);
        }
        let (ty_name, method_name) = name.split_once("::")?;
        let mut found: Option<&CollectedFn> = None;
        for ti in &self.trait_impls {
            if ti.self_ty == ty_name
                && let Some(m) = ti.methods.get(method_name)
            {
                if found.is_some() {
                    return None;
                }
                found = Some(m);
            }
        }
        found
    }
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

/// Collects functions, methods, structs, enums, constants, and `From` impls from a `syn::File` (ignoring `#[cfg(test)]`).
pub fn collect_module(file: &syn::File) -> ParsedModule {
    let mut functions = BTreeMap::new();
    let mut trait_impls = Vec::new();
    let mut enums = BTreeMap::new();
    let mut enum_defs = BTreeMap::new();
    let mut structs = BTreeMap::new();
    let mut consts = BTreeMap::new();
    let mut const_names = BTreeSet::new();
    let mut from_impls = BTreeMap::new();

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
            Item::Impl(imp) if !is_cfg_test(&imp.attrs) && imp.trait_.is_some() => {
                if let Some(fi) = collect_from_impl(imp) {
                    from_impls.insert((fi.source_ty.clone(), fi.target_ty.clone()), fi);
                }
                if let Some(ti) = collect_trait_impl(imp) {
                    trait_impls.push(ti);
                }
            }
            Item::Enum(en) if !is_cfg_test(&en.attrs) => {
                let variants = en.variants.iter().map(|v| v.ident.to_string()).collect();
                enums.insert(en.ident.to_string(), variants);
                enum_defs.insert(en.ident.to_string(), collect_enum_variants(en));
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
                let cname = c.ident.to_string();
                if let Some(val) = extract_const_int(&c.expr) {
                    consts.insert(cname.clone(), val);
                }
                const_names.insert(cname);
            }
            _ => {}
        }
    }

    ParsedModule {
        functions,
        trait_impls,
        enums,
        enum_defs,
        structs,
        consts,
        const_names,
        from_impls,
        loop_invariants: BTreeMap::new(),
    }
}

/// Scans `rs_src` for `// @invariant: <expr>` comment lines immediately preceding (or inside the
/// opening brace of) a `for` loop, returning a map from the 1-based `for` line to its invariants.
pub fn extract_loop_invariants(rs_src: &str) -> BTreeMap<usize, Vec<String>> {
    let lines: Vec<&str> = rs_src.lines().collect();
    let mut map: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    let mut pending: Vec<String> = Vec::new();
    let mut consumed_until = 0usize;

    for (idx, raw) in lines.iter().enumerate() {
        if idx < consumed_until {
            continue;
        }
        let line_no = idx + 1;
        let trimmed = raw.trim();
        if let Some(inv) = parse_invariant_comment(trimmed) {
            pending.push(inv);
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }
        let is_for_line =
            trimmed.starts_with("for ") || trimmed.starts_with("for(") || trimmed.contains(" for ");
        if is_for_line {
            let mut invs = std::mem::take(&mut pending);
            // Also accept `// @invariant:` lines immediately after the opening `{`.
            let mut j = idx + 1;
            while j < lines.len() {
                let inner = lines[j].trim();
                if let Some(inv) = parse_invariant_comment(inner) {
                    invs.push(inv);
                    j += 1;
                } else if inner.is_empty() {
                    j += 1;
                } else {
                    break;
                }
            }
            consumed_until = j;
            if !invs.is_empty() {
                map.insert(line_no, invs);
            }
        } else {
            pending.clear();
        }
    }
    map
}

fn parse_invariant_comment(trimmed: &str) -> Option<String> {
    let rest = trimmed.strip_prefix("//")?.trim();
    let expr = rest
        .strip_prefix("@invariant:")
        .or_else(|| rest.strip_prefix("@invariant "))?
        .trim();
    (!expr.is_empty()).then(|| expr.to_string())
}

fn collect_trait_impl(imp: &syn::ItemImpl) -> Option<TraitImpl> {
    let (_, trait_path, _) = imp.trait_.as_ref()?;
    let trait_name = trait_path.segments.last()?.ident.to_string();
    let self_ty = type_to_compact_string(&imp.self_ty);
    let mut methods = BTreeMap::new();
    for item in &imp.items {
        if let ImplItem::Fn(m) = item
            && !is_cfg_test(&m.attrs)
        {
            let short = m.sig.ident.to_string();
            let full = format!("{self_ty}::{short}");
            methods.insert(
                short,
                CollectedFn {
                    name: full,
                    is_pub: true,
                    self_type: Some(self_ty.clone()),
                    sig: m.sig.clone(),
                    block: m.block.clone(),
                },
            );
        }
    }
    Some(TraitImpl {
        trait_name,
        self_ty,
        methods,
    })
}

fn extract_const_int(expr: &syn::Expr) -> Option<i128> {
    match expr {
        syn::Expr::Paren(p) => extract_const_int(&p.expr),
        syn::Expr::Group(g) => extract_const_int(&g.expr),
        syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Int(li),
            ..
        }) => li.base10_parse::<i128>().ok(),
        syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Byte(lb),
            ..
        }) => Some(i128::from(lb.value())),
        syn::Expr::Unary(u) if matches!(u.op, syn::UnOp::Neg(_)) => {
            if let syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Int(li),
                ..
            }) = &*u.expr
            {
                format!("-{}", li.base10_digits()).parse::<i128>().ok()
            } else {
                None
            }
        }
        _ => None,
    }
}

fn collect_enum_variants(en: &syn::ItemEnum) -> Vec<EnumVariantInfo> {
    en.variants
        .iter()
        .map(|v| {
            let fields = match &v.fields {
                Fields::Unit => EnumVariantFields::Unit,
                Fields::Unnamed(u) => EnumVariantFields::Tuple(
                    u.unnamed
                        .iter()
                        .map(|f| type_to_compact_string(&f.ty))
                        .collect(),
                ),
                Fields::Named(n) => EnumVariantFields::Struct(
                    n.named
                        .iter()
                        .filter_map(|f| {
                            Some((f.ident.as_ref()?.to_string(), type_to_compact_string(&f.ty)))
                        })
                        .collect(),
                ),
            };
            EnumVariantInfo {
                name: v.ident.to_string(),
                fields,
            }
        })
        .collect()
}

fn collect_from_impl(imp: &syn::ItemImpl) -> Option<FromImpl> {
    let (_, trait_path, _) = imp.trait_.as_ref()?;
    let last_seg = trait_path.segments.last()?;
    if last_seg.ident != "From" {
        return None;
    }
    let syn::PathArguments::AngleBracketed(ab) = &last_seg.arguments else {
        return None;
    };
    let mut type_args = ab.args.iter().filter_map(|a| match a {
        syn::GenericArgument::Type(t) => Some(t),
        _ => None,
    });
    let src_ty = type_args.next()?;
    if type_args.next().is_some() {
        return None;
    }
    let source_ty = type_to_compact_string(src_ty);
    let target_ty = type_to_compact_string(&imp.self_ty);

    for item in &imp.items {
        if let ImplItem::Fn(m) = item
            && !is_cfg_test(&m.attrs)
            && m.sig.ident == "from"
            && m.sig.inputs.len() == 1
            && let Some(FnArg::Typed(pt)) = m.sig.inputs.first()
        {
            let param_name = match &*pt.pat {
                syn::Pat::Ident(pi) => pi.ident.to_string(),
                _ => "_".to_string(),
            };
            return Some(FromImpl {
                source_ty,
                target_ty,
                param_name,
                block: m.block.clone(),
            });
        }
    }
    None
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
        Type::Array(a) => {
            let len_str = match &a.len {
                syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Int(i),
                    ..
                }) => i.to_string(),
                syn::Expr::Path(p) => p
                    .path
                    .get_ident()
                    .map_or_else(|| "unsupported".to_string(), ToString::to_string),
                _ => "unsupported".to_string(),
            };
            format!("[{};{len_str}]", type_to_compact_string(&a.elem))
        }
        Type::Tuple(t) => {
            let elems: Vec<String> = t.elems.iter().map(type_to_compact_string).collect();
            format!("({})", elems.join(","))
        }
        Type::ImplTrait(it) => format!("impl {}", format_bounds(&it.bounds)),
        Type::TraitObject(to) => format!("dyn {}", format_bounds(&to.bounds)),
        Type::Group(g) => type_to_compact_string(&g.elem),
        Type::Paren(p) => type_to_compact_string(&p.elem),
        _ => "unsupported".to_string(),
    }
}

fn format_bounds(
    bounds: &syn::punctuated::Punctuated<syn::TypeParamBound, syn::Token![+]>,
) -> String {
    bounds
        .iter()
        .filter_map(|b| match b {
            syn::TypeParamBound::Trait(tb) => Some(
                tb.path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect::<Vec<_>>()
                    .join("::"),
            ),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("+")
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
