//! Cross-module verified-core discovery, cycle-safe registry, and imported type/contract scope.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::PlimsollError;
use crate::analyzer::exports::FromImpl;
use crate::analyzer::{ParsedModule, check_capabilities, check_exports, collect_module};
use crate::manifest::bindings::is_interface_bound_by_ancestors;
use crate::manifest::{compose_with_ancestors, find_crate_root, resolve_local_path_deps};
use crate::pipeline::{VerifyOptions, companion_impl_path};
use crate::smt::imports::{
    build_interface_entry, collect_local_type_names, collect_module_refs, copy_named_type,
    register_qualified_types, register_short_types, resolve_module_spec_path,
};
use crate::smt::verify::{parse_int_constant, verify_function_with_scope};
use crate::smt::verify_state_machine;
use crate::spec::{DocumentKind, SpecDocument, SpecFunction, parse_document};

/// Summary of a verified pure (or checked) Plimsoll module cached in [`VerifiedRegistry`].
#[derive(Debug, Clone)]
pub struct VerifiedModuleEntry {
    /// Canonical filesystem path of the `.rs.v.md` specification.
    pub spec_path: PathBuf,
    /// Composed specification (after ancestor manifest inheritance).
    pub spec: SpecDocument,
    /// Parsed Rust module metadata (functions, structs, enums, `From` impls, consts).
    pub module: ParsedModule,
    /// Merged integer constants (`module.consts` overridden by `spec.constants`).
    pub constants: BTreeMap<String, i128>,
    /// `true` iff this module is strictly pure (`- Only: pure`, no ambient/effect capabilities).
    pub is_pure: bool,
    /// `true` iff this entry represents a spec-only `## Interface` contract boundary.
    pub is_interface: bool,
    /// Names of functions in `spec.functions` that were discharged in Z3 (contracts or FSM).
    pub proved_fns: BTreeSet<String>,
}

/// Imported verified-module bindings available while lowering and proving a caller module.
#[derive(Debug, Clone, Default)]
pub struct ImportedScope {
    /// Verified imported modules keyed by canonical module path (e.g. `"crate::money"`,
    /// `"harbor_core::wire"`).
    pub modules: BTreeMap<String, VerifiedModuleEntry>,
    /// Failed imported verified modules keyed by canonical module path -> failure reason.
    pub failed_modules: BTreeMap<String, String>,
    /// Referenced `## Interface` modules lacking a binding in any ancestor manifest (`SPEC.md` §10.2).
    pub unbound_interfaces: Vec<String>,
    /// Imported item aliases (`local_name -> (mod_key, original_name)`).
    pub item_aliases: BTreeMap<String, (String, String)>,
    /// Imported module aliases (`local_mod_alias -> mod_key`).
    pub mod_aliases: BTreeMap<String, String>,
    /// Cross-module `impl From<Src> for Dst` map (`(src_key, dst_key) -> (mod_key, impl)`).
    pub from_impls: BTreeMap<(String, String), (String, FromImpl)>,
    /// `(src_key, dst_key)` pairs with ambiguous duplicate cross-module `From` impls.
    pub ambiguous_from_impls: BTreeSet<(String, String)>,
    /// Struct invariants imported from verified modules (`(mod_key, type_name, expr)`).
    pub imported_invariants: Vec<(String, String, String)>,
}

impl ImportedScope {
    /// Resolves a function path against imported verified modules.
    ///
    /// Returns `Err` if the target module failed verification, `Ok(Some(...))` if found,
    /// or `Ok(None)` if no imported verified module defines the path.
    pub fn resolve_fn(
        &self,
        resolved_path: &str,
    ) -> Result<Option<(&VerifiedModuleEntry, &SpecFunction)>, String> {
        if let Some((mod_key, orig_name)) = self.item_aliases.get(resolved_path) {
            return self.lookup_fn_in_module(mod_key, orig_name);
        }
        if let Some((prefix, fn_name)) = resolved_path.rsplit_once("::") {
            let mod_key = self.mod_aliases.get(prefix).map_or(prefix, String::as_str);
            return self.lookup_fn_in_module(mod_key, fn_name);
        }
        Ok(None)
    }

    fn lookup_fn_in_module(
        &self,
        mod_key: &str,
        fn_name: &str,
    ) -> Result<Option<(&VerifiedModuleEntry, &SpecFunction)>, String> {
        if let Some(reason) = self.failed_modules.get(mod_key) {
            return Err(format!(
                "callee module '{mod_key}' failed verification: {reason}"
            ));
        }
        let Some(entry) = self.modules.get(mod_key) else {
            return Ok(None);
        };
        let Some(spec_fn) = entry.spec.functions.iter().find(|f| f.name == fn_name) else {
            return Ok(None);
        };
        Ok(Some((entry, spec_fn)))
    }

    /// Resolves a cross-module `impl From<src_key> for dst_key` from imported verified pure modules.
    pub fn resolve_from(
        &self,
        src_key: &str,
        dst_key: &str,
    ) -> Result<Option<(&VerifiedModuleEntry, &FromImpl)>, String> {
        let key = (src_key.to_string(), dst_key.to_string());
        if self.ambiguous_from_impls.contains(&key) {
            return Err(format!(
                "ambiguous cross-module `impl From<{src_key}> for {dst_key}>` (fail-closed)"
            ));
        }
        let Some((mod_key, fi)) = self.from_impls.get(&key) else {
            return Ok(None);
        };
        let Some(entry) = self.modules.get(mod_key) else {
            return Ok(None);
        };
        if !entry.is_pure {
            return Err(format!(
                "cannot use `impl From<{src_key}> for {dst_key}>` from non-pure module '{mod_key}' (fail-closed)"
            ));
        }
        Ok(Some((entry, fi)))
    }

    /// Returns a merged [`ParsedModule`] view combining `base` with imported verified struct/enum
    /// definitions so type parsing, pattern matching, and struct literals work seamlessly.
    pub fn merge_types_into(&self, base: &ParsedModule) -> ParsedModule {
        let mut merged = base.clone();
        // 1. Register explicitly imported type aliases (short names).
        for (alias, (mod_key, orig)) in &self.item_aliases {
            let Some(entry) = self.modules.get(mod_key) else {
                continue;
            };
            copy_named_type(&entry.module, orig, alias, &mut merged);
        }
        // 2. Register module-qualified type paths (`money::Discount`, `harbor_core::money::Discount`)
        //    and non-colliding short names from imported verified modules.
        for (mod_key, entry) in &self.modules {
            register_qualified_types(mod_key, &entry.module, &mut merged);
            register_short_types(&entry.module, &mut merged);
        }
        for (alias, mod_key) in &self.mod_aliases {
            if let Some(entry) = self.modules.get(mod_key) {
                register_qualified_types(alias, &entry.module, &mut merged);
            }
        }
        merged
    }
}

/// Deterministic cache and cycle detector for cross-module verified spec resolution.
#[derive(Debug, Default)]
pub struct VerifiedRegistry {
    /// Successfully verified modules keyed by canonical `.rs.v.md` path.
    pub entries: BTreeMap<PathBuf, VerifiedModuleEntry>,
    /// Modules that failed verification keyed by canonical `.rs.v.md` path.
    pub failed: BTreeMap<PathBuf, String>,
    /// Modules currently being verified on the active call stack (cycle detection).
    pub in_progress: BTreeSet<PathBuf>,
}

impl VerifiedRegistry {
    /// Builds an [`ImportedScope`] for `caller_spec_path` by inspecting `syn_file`'s `use`
    /// statements and qualified paths, verifying any referenced specs on demand.
    pub fn build_imported_scope(
        &mut self,
        caller_spec_path: &Path,
        syn_file: &syn::File,
        opts: &VerifyOptions,
    ) -> Result<ImportedScope, String> {
        let mut scope = ImportedScope::default();
        let caller_canon = std::fs::canonicalize(caller_spec_path)
            .unwrap_or_else(|_| caller_spec_path.to_path_buf());
        let crate_root = find_crate_root(caller_spec_path);
        let path_deps = crate_root
            .as_deref()
            .map(resolve_local_path_deps)
            .unwrap_or_default();

        let local_types = collect_local_type_names(syn_file);
        let refs = collect_module_refs(syn_file);
        for item_ref in refs.items {
            let Some((mod_key, spec_path)) = resolve_module_spec_path(
                &item_ref.mod_segments,
                caller_spec_path,
                crate_root.as_deref(),
                &path_deps,
            ) else {
                continue;
            };
            let dep_canon = std::fs::canonicalize(&spec_path).unwrap_or_else(|_| spec_path.clone());
            if dep_canon == caller_canon {
                continue;
            }
            self.load_module_into_scope(caller_spec_path, &mod_key, &dep_canon, opts, &mut scope)?;
            if let Some(entry) = scope.modules.get(&mod_key).cloned() {
                if item_ref.is_glob {
                    import_glob_items(&mod_key, &entry, &local_types, &mut scope);
                } else if let Some(item_name) = &item_ref.item_name {
                    let alias = item_ref.alias.as_deref().unwrap_or(item_name);
                    if item_name == "self" {
                        scope.mod_aliases.insert(alias.to_string(), mod_key.clone());
                    } else {
                        scope
                            .item_aliases
                            .insert(alias.to_string(), (mod_key.clone(), item_name.clone()));
                    }
                } else if let Some(alias) = &item_ref.alias {
                    scope.mod_aliases.insert(alias.clone(), mod_key.clone());
                }
            }
        }
        for mod_ref in refs.modules {
            let Some((mod_key, spec_path)) = resolve_module_spec_path(
                &mod_ref.mod_segments,
                caller_spec_path,
                crate_root.as_deref(),
                &path_deps,
            ) else {
                continue;
            };
            let dep_canon = std::fs::canonicalize(&spec_path).unwrap_or_else(|_| spec_path.clone());
            if dep_canon == caller_canon {
                continue;
            }
            self.load_module_into_scope(caller_spec_path, &mod_key, &dep_canon, opts, &mut scope)?;
            if let Some(alias) = mod_ref.alias {
                scope.mod_aliases.insert(alias, mod_key);
            }
        }
        Ok(scope)
    }

    fn load_module_into_scope(
        &mut self,
        caller_spec_path: &Path,
        mod_key: &str,
        dep_canon: &Path,
        opts: &VerifyOptions,
        scope: &mut ImportedScope,
    ) -> Result<(), String> {
        if self.in_progress.contains(dep_canon) {
            return Err(format!(
                "cyclic verified module dependency involving '{mod_key}' (fail-closed)"
            ));
        }
        if !self.entries.contains_key(dep_canon) && !self.failed.contains_key(dep_canon) {
            self.verify_dependency_spec(dep_canon, opts)?;
        }
        if let Some(reason) = self.failed.get(dep_canon) {
            scope
                .failed_modules
                .insert(mod_key.to_string(), reason.clone());
            return Ok(());
        }
        if let Some(entry) = self.entries.get(dep_canon).cloned() {
            if entry.is_interface
                && !is_interface_bound_by_ancestors(caller_spec_path, dep_canon)
                    .map_err(|e| e.to_string())?
                && !scope.unbound_interfaces.contains(&mod_key.to_string())
            {
                scope.unbound_interfaces.push(mod_key.to_string());
            }
            register_entry_metadata(mod_key, &entry, scope);
            scope.modules.insert(mod_key.to_string(), entry);
        }
        Ok(())
    }

    pub(crate) fn verify_dependency_spec(
        &mut self,
        dep_spec_path: &Path,
        opts: &VerifyOptions,
    ) -> Result<(), String> {
        self.in_progress.insert(dep_spec_path.to_path_buf());
        let res = self.verify_dependency_spec_inner(dep_spec_path, opts);
        self.in_progress.remove(dep_spec_path);
        match res {
            Ok(Ok(entry)) => {
                self.entries.insert(dep_spec_path.to_path_buf(), entry);
                Ok(())
            }
            Ok(Err(reason)) => {
                self.failed.insert(dep_spec_path.to_path_buf(), reason);
                Ok(())
            }
            Err(cycle_err) => Err(cycle_err),
        }
    }

    fn verify_dependency_spec_inner(
        &mut self,
        dep_spec_path: &Path,
        opts: &VerifyOptions,
    ) -> Result<Result<VerifiedModuleEntry, String>, String> {
        let display = dep_spec_path.display().to_string();
        let text = match std::fs::read_to_string(dep_spec_path) {
            Ok(t) => t,
            Err(e) => return Ok(Err(format!("failed to read spec '{display}': {e}"))),
        };
        let parsed = parse_document(&text, Some(&display));
        let Some(raw_spec) = parsed.spec else {
            let msg = parsed
                .diagnostics
                .first()
                .map_or_else(|| "spec parse failed".to_string(), |d| d.message.clone());
            return Ok(Err(msg));
        };
        let (spec, comp_diags) = match compose_with_ancestors(dep_spec_path, &raw_spec, &display) {
            Ok(pair) => pair,
            Err(e) => return Ok(Err(e.to_string())),
        };
        if let Some(first) = comp_diags.first() {
            return Ok(Err(first.message.clone()));
        }
        if spec.document_kind == DocumentKind::Interface {
            return Ok(Ok(build_interface_entry(dep_spec_path, spec)));
        }
        if spec.document_kind != DocumentKind::Behavior {
            return Ok(Err("not a behavior spec".to_string()));
        }
        let Some(impl_path) = companion_impl_path(dep_spec_path) else {
            return Ok(Err("missing companion .rs path".to_string()));
        };
        let rs_src = match std::fs::read_to_string(&impl_path) {
            Ok(s) => s,
            Err(e) => return Ok(Err(format!("missing companion impl: {e}"))),
        };
        let syn_file = match syn::parse_file(&rs_src) {
            Ok(f) => f,
            Err(e) => return Ok(Err(format!("Rust syntax error: {e}"))),
        };
        let cap_diags = check_capabilities(&syn_file, &spec, &display);
        if let Some(first) = cap_diags.first() {
            return Ok(Err(first.message.clone()));
        }
        let mut module = collect_module(&syn_file);
        module.loop_invariants = crate::analyzer::collect::extract_loop_invariants(&rs_src);
        let exp_diags = check_exports(&module, &spec, &display);
        if let Some(first) = exp_diags.first() {
            return Ok(Err(first.message.clone()));
        }

        let dep_scope = self.build_imported_scope(dep_spec_path, &syn_file, opts)?;
        let merged_module = dep_scope.merge_types_into(&module);
        let proved_fns =
            match prove_dependency_functions(&spec, &merged_module, &dep_scope, &display, opts) {
                Ok(Ok(fns)) => fns,
                Ok(Err(reason)) => return Ok(Err(reason)),
                Err(e) => return Ok(Err(e.to_string())),
            };

        let mut constants = module.consts.clone();
        for c in &spec.constants {
            if let Ok(v) = parse_int_constant(&c.raw_value) {
                constants.insert(c.name.clone(), v);
            }
        }
        let is_pure = spec.permissions.is_pure();
        Ok(Ok(VerifiedModuleEntry {
            spec_path: dep_spec_path.to_path_buf(),
            spec,
            module,
            constants,
            is_pure,
            is_interface: false,
            proved_fns,
        }))
    }
}

fn prove_dependency_functions(
    spec: &SpecDocument,
    merged_module: &ParsedModule,
    dep_scope: &ImportedScope,
    display: &str,
    opts: &VerifyOptions,
) -> Result<Result<BTreeSet<String>, String>, PlimsollError> {
    let mut proved = BTreeSet::new();
    let fsm_targets: BTreeSet<&str> = spec
        .state_machines
        .iter()
        .filter_map(|sm| sm.target_method.as_deref())
        .collect();

    for spec_fn in &spec.functions {
        let has_exec_only = spec_fn.contracts.is_empty()
            && (!spec_fn.scenarios.is_empty()
                || !spec_fn.fuzz.is_empty()
                || !spec_fn.simulate.is_empty());
        if has_exec_only {
            continue;
        }
        if fsm_targets.contains(spec_fn.name.as_str()) && spec_fn.contracts.is_empty() {
            continue;
        }
        if let Some(impl_fn) = merged_module.find_fn_or_trait_method(&spec_fn.name) {
            if !opts.check_only {
                let outcome = verify_function_with_scope(
                    spec_fn,
                    impl_fn,
                    spec,
                    merged_module,
                    dep_scope,
                    display,
                    &opts.z3,
                )?;
                if !outcome.proved {
                    let msg = outcome
                        .diagnostics
                        .first()
                        .map_or_else(|| "proof failed".to_string(), |d| d.message.clone());
                    return Ok(Err(msg));
                }
            }
            proved.insert(spec_fn.name.clone());
        }
    }

    for fsm in &spec.state_machines {
        if !opts.check_only {
            let (diags, _) = verify_state_machine(fsm, spec, merged_module, display, &opts.z3)?;
            if let Some(first) = diags.first() {
                return Ok(Err(first.message.clone()));
            }
        }
        if let Some(target) = &fsm.target_method {
            proved.insert(target.clone());
        }
    }
    Ok(Ok(proved))
}

fn register_entry_metadata(mod_key: &str, entry: &VerifiedModuleEntry, scope: &mut ImportedScope) {
    if entry.is_pure {
        for (key, fi) in &entry.module.from_impls {
            if scope.from_impls.contains_key(key) {
                let existing_mod = &scope.from_impls[key].0;
                if existing_mod != mod_key {
                    scope.ambiguous_from_impls.insert(key.clone());
                }
            } else {
                scope
                    .from_impls
                    .insert(key.clone(), (mod_key.to_string(), fi.clone()));
            }
        }
    }
    for inv in &entry.spec.invariants {
        let item = (
            mod_key.to_string(),
            inv.type_name.clone(),
            inv.expression.clone(),
        );
        if !scope.imported_invariants.contains(&item) {
            scope.imported_invariants.push(item);
        }
    }
}

fn import_glob_items(
    mod_key: &str,
    entry: &VerifiedModuleEntry,
    local_types: &BTreeSet<String>,
    scope: &mut ImportedScope,
) {
    for f in &entry.spec.functions {
        scope
            .item_aliases
            .entry(f.name.clone())
            .or_insert_with(|| (mod_key.to_string(), f.name.clone()));
    }
    for name in entry
        .module
        .structs
        .keys()
        .chain(entry.module.enums.keys())
        .chain(entry.module.enum_defs.keys())
    {
        if local_types.contains(name) {
            continue;
        }
        scope
            .item_aliases
            .entry(name.clone())
            .or_insert_with(|| (mod_key.to_string(), name.clone()));
    }
}
