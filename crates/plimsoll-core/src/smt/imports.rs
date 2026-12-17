//! AST `use`-tree and qualified-path discovery for cross-module verified spec resolution.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

use syn::visit::Visit;
use syn::{Expr, Item, UseTree};

use crate::analyzer::ParsedModule;

/// All candidate module/item references extracted from a Rust file.
#[derive(Debug, Default)]
pub(crate) struct CollectedRefs {
    /// Item-level `use` imports (including globs and renames).
    pub items: Vec<ImportedItemRef>,
    /// Module-level `use` imports and qualified call/type path prefixes.
    pub modules: Vec<ImportedModRef>,
}

/// A single imported item or glob from a `use` tree.
#[derive(Debug)]
pub(crate) struct ImportedItemRef {
    pub mod_segments: Vec<String>,
    pub item_name: Option<String>,
    pub alias: Option<String>,
    pub is_glob: bool,
}

/// A single imported or path-referenced module prefix.
#[derive(Debug)]
pub(crate) struct ImportedModRef {
    pub mod_segments: Vec<String>,
    pub alias: Option<String>,
}

/// Collects top-level local type identifiers declared in `syn_file` so glob imports cannot
/// shadow them during provenance resolution.
pub(crate) fn collect_local_type_names(syn_file: &syn::File) -> BTreeSet<String> {
    syn_file
        .items
        .iter()
        .filter_map(|item| match item {
            Item::Struct(s) => Some(s.ident.to_string()),
            Item::Enum(e) => Some(e.ident.to_string()),
            Item::Type(t) => Some(t.ident.to_string()),
            Item::Union(u) => Some(u.ident.to_string()),
            _ => None,
        })
        .collect()
}

/// Collects candidate module and item references from top-level `use` items and qualified paths.
pub(crate) fn collect_module_refs(syn_file: &syn::File) -> CollectedRefs {
    let mut refs = CollectedRefs::default();
    for item in &syn_file.items {
        if let Item::Use(u) = item {
            let mut prefix = Vec::new();
            flatten_use_tree(&u.tree, &mut prefix, &mut refs);
        }
    }
    let mut visitor = PathRefVisitor { refs: &mut refs };
    visitor.visit_file(syn_file);
    refs
}

fn flatten_use_tree(tree: &UseTree, prefix: &mut Vec<String>, out: &mut CollectedRefs) {
    match tree {
        UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            flatten_use_tree(&p.tree, prefix, out);
            prefix.pop();
        }
        UseTree::Group(g) => {
            for sub in &g.items {
                flatten_use_tree(sub, prefix, out);
            }
        }
        UseTree::Glob(_) => {
            if !prefix.is_empty() {
                out.items.push(ImportedItemRef {
                    mod_segments: prefix.clone(),
                    item_name: None,
                    alias: None,
                    is_glob: true,
                });
            }
        }
        UseTree::Name(n) => {
            let ident = n.ident.to_string();
            if !prefix.is_empty() {
                out.items.push(ImportedItemRef {
                    mod_segments: prefix.clone(),
                    item_name: Some(ident.clone()),
                    alias: None,
                    is_glob: false,
                });
                let mut as_mod = prefix.clone();
                as_mod.push(ident.clone());
                out.modules.push(ImportedModRef {
                    mod_segments: as_mod,
                    alias: Some(ident),
                });
            }
        }
        UseTree::Rename(r) => {
            let ident = r.ident.to_string();
            let alias = r.rename.to_string();
            if !prefix.is_empty() {
                out.items.push(ImportedItemRef {
                    mod_segments: prefix.clone(),
                    item_name: Some(ident.clone()),
                    alias: Some(alias.clone()),
                    is_glob: false,
                });
                let mut as_mod = prefix.clone();
                as_mod.push(ident);
                out.modules.push(ImportedModRef {
                    mod_segments: as_mod,
                    alias: Some(alias),
                });
            }
        }
    }
}

struct PathRefVisitor<'a> {
    refs: &'a mut CollectedRefs,
}

impl<'ast> Visit<'ast> for PathRefVisitor<'_> {
    fn visit_path(&mut self, path: &'ast syn::Path) {
        if path.segments.len() >= 2 {
            let segs: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
            if !is_builtin_root(&segs[0]) {
                for len in 1..segs.len() {
                    self.refs.modules.push(ImportedModRef {
                        mod_segments: segs[..len].to_vec(),
                        alias: None,
                    });
                }
            }
        }
        syn::visit::visit_path(self, path);
    }
}

fn is_builtin_root(seg: &str) -> bool {
    matches!(
        seg,
        "std" | "core" | "alloc" | "plimsoll" | "Self" | "Option" | "Result" | "From" | "Into"
    )
}

/// Resolves a module segment path (`crate::foo`, `super::bar`, `dep_crate::baz`) to its
/// canonical module key and on-disk `.rs.v.md` specification path, if present.
pub(crate) fn resolve_module_spec_path(
    segments: &[String],
    caller_spec_path: &Path,
    crate_root: Option<&Path>,
    path_deps: &BTreeMap<String, PathBuf>,
) -> Option<(String, PathBuf)> {
    let first = segments.first()?.as_str();
    if is_builtin_root(first) {
        return None;
    }
    let (base_dir, rel_segs): (PathBuf, &[String]) = match first {
        "crate" => (crate_root?.join("src"), &segments[1..]),
        "super" => {
            let caller_dir = caller_spec_path.parent()?;
            let parent = if caller_spec_path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "mod.rs.v.md")
            {
                caller_dir.parent()?
            } else {
                caller_dir
            };
            (parent.to_path_buf(), &segments[1..])
        }
        "self" => (caller_spec_path.parent()?.to_path_buf(), &segments[1..]),
        other => {
            let dep_root = path_deps.get(other)?;
            (dep_root.join("src"), &segments[1..])
        }
    };

    let spec_path = locate_spec_under(&base_dir, rel_segs)?;
    Some((segments.join("::"), spec_path))
}

fn locate_spec_under(base_dir: &Path, rel_segs: &[String]) -> Option<PathBuf> {
    if rel_segs.is_empty() {
        let lib_spec = base_dir.join("lib.rs.v.md");
        return lib_spec.is_file().then_some(lib_spec);
    }
    let mut cur = base_dir.to_path_buf();
    for seg in &rel_segs[..rel_segs.len() - 1] {
        cur.push(seg);
    }
    let leaf = &rel_segs[rel_segs.len() - 1];
    let file_cand = cur.join(format!("{leaf}.rs.v.md"));
    if file_cand.is_file() {
        return Some(file_cand);
    }
    let mod_cand = cur.join(leaf).join("mod.rs.v.md");
    if mod_cand.is_file() {
        return Some(mod_cand);
    }
    None
}

/// Copies a single named struct/enum/payload-enum definition under `alias` into `dst`.
pub(crate) fn copy_named_type(src: &ParsedModule, orig: &str, alias: &str, dst: &mut ParsedModule) {
    if let Some(variants) = src.enums.get(orig) {
        dst.enums
            .entry(alias.to_string())
            .or_insert_with(|| variants.clone());
    }
    if let Some(variants) = src.enum_defs.get(orig) {
        dst.enum_defs
            .entry(alias.to_string())
            .or_insert_with(|| variants.clone());
    }
    if let Some(fields) = src.structs.get(orig) {
        dst.structs
            .entry(alias.to_string())
            .or_insert_with(|| fields.clone());
    }
}

/// Registers module-qualified type names (`prefix::Type`) from `src` into `dst`.
pub(crate) fn register_qualified_types(prefix: &str, src: &ParsedModule, dst: &mut ParsedModule) {
    for (name, variants) in &src.enums {
        dst.enums
            .entry(format!("{prefix}::{name}"))
            .or_insert_with(|| variants.clone());
    }
    for (name, variants) in &src.enum_defs {
        dst.enum_defs
            .entry(format!("{prefix}::{name}"))
            .or_insert_with(|| variants.clone());
    }
    for (name, fields) in &src.structs {
        dst.structs
            .entry(format!("{prefix}::{name}"))
            .or_insert_with(|| fields.clone());
    }
}

/// Registers non-colliding short struct/enum names from `src` into `dst`.
pub(crate) fn register_short_types(src: &ParsedModule, dst: &mut ParsedModule) {
    for (name, variants) in &src.enums {
        dst.enums
            .entry(name.clone())
            .or_insert_with(|| variants.clone());
    }
    for (name, variants) in &src.enum_defs {
        dst.enum_defs
            .entry(name.clone())
            .or_insert_with(|| variants.clone());
    }
    for (name, fields) in &src.structs {
        dst.structs
            .entry(name.clone())
            .or_insert_with(|| fields.clone());
    }
}

/// Returns `true` if `target` is reachable from `start` via intra-module call expressions.
pub(crate) fn intra_module_reaches(module: &ParsedModule, start: &str, target: &str) -> bool {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(start.to_string());
    queue.push_back(start.to_string());

    while let Some(cur) = queue.pop_front() {
        let Some(cf) = module.functions.get(&cur) else {
            continue;
        };
        let mut collector = LocalCallCollector {
            callees: BTreeSet::new(),
        };
        collector.visit_block(&cf.block);
        for next in collector.callees {
            if next == target {
                return true;
            }
            if module.functions.contains_key(&next) && visited.insert(next.clone()) {
                queue.push_back(next);
            }
        }
    }
    false
}

struct LocalCallCollector {
    callees: BTreeSet<String>,
}

impl<'ast> Visit<'ast> for LocalCallCollector {
    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let Expr::Path(ep) = &*node.func {
            let joined = ep
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect::<Vec<_>>()
                .join("::");
            if !joined.contains("::") {
                self.callees.insert(joined);
            } else if let Some(rest) = joined.strip_prefix("self::")
                && !rest.contains("::")
            {
                self.callees.insert(rest.to_string());
            }
        }
        syn::visit::visit_expr_call(self, node);
    }
}

/// Builds a [`crate::smt::registry::VerifiedModuleEntry`] representing a spec-only `## Interface`
/// contract boundary for modular consumer verification.
pub(crate) fn build_interface_entry(
    dep_spec_path: &Path,
    spec: crate::spec::SpecDocument,
) -> crate::smt::registry::VerifiedModuleEntry {
    let mut constants = BTreeMap::new();
    for c in &spec.constants {
        if let Ok(v) = crate::smt::verify::parse_int_constant(&c.raw_value) {
            constants.insert(c.name.clone(), v);
        }
    }
    let proved_fns = spec.functions.iter().map(|f| f.name.clone()).collect();
    let is_pure = spec.permissions.is_pure();
    let empty_mod = ParsedModule {
        functions: BTreeMap::new(),
        trait_impls: Vec::new(),
        enums: BTreeMap::new(),
        enum_defs: BTreeMap::new(),
        structs: BTreeMap::new(),
        consts: constants.clone(),
        const_names: constants.keys().cloned().collect(),
        from_impls: BTreeMap::new(),
        loop_invariants: BTreeMap::new(),
    };
    crate::smt::registry::VerifiedModuleEntry {
        spec_path: dep_spec_path.to_path_buf(),
        spec,
        module: empty_mod,
        constants,
        is_pure,
        is_interface: true,
        proved_fns,
    }
}
