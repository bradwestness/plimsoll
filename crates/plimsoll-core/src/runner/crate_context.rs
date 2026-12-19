//! Locates a paired implementation in its Cargo target's Rust module tree.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use syn::punctuated::Punctuated;
use syn::{Expr, Item, ItemMod, Lit, Meta, Token, Visibility};

use super::cargo_context::{self, CargoTarget, Package};
use super::crate_overlay::{self, SourceInsertion};
use super::deps::CompiledDep;
use super::scope_audit;
use crate::manifest::find_crate_root;

const EXPORTS: &str = "__plimsoll_executable_spec_exports";

pub(super) struct CrateContext {
    pub package: Package,
    pub target: CargoTarget,
    pub route: Vec<String>,
    insertions: Vec<SourceInsertion>,
    pub sources: BTreeSet<PathBuf>,
}

/// Resolves the file through declarations, so a disk path alone cannot select the wrong module.
pub(super) fn resolve(
    implementation: &Path,
    checked: &str,
) -> Result<Option<CrateContext>, String> {
    let implementation = implementation
        .canonicalize()
        .map_err(|err| err.to_string())?;
    let Some(package) = find_crate_root(&implementation) else {
        return Ok(None);
    };
    let package_dir = package.canonicalize().map_err(|err| err.to_string())?;
    let Some(package) = cargo_context::read(&package_dir)? else {
        return Ok(None);
    };
    package.validate_local_dependencies()?;

    let mut locations = Vec::new();
    for target in &package.targets {
        if !(target.is_library() || target.is_binary()) || !target.src_path.is_file() {
            continue;
        }
        let mut search = ModuleSearch {
            target: &implementation,
            active: BTreeSet::new(),
            matches: Vec::new(),
            sources: BTreeSet::new(),
        };
        search.visit_file(&target.src_path, Route::default(), true)?;
        for route in search.matches {
            if route.configurable_path {
                return Err(format!(
                    "cannot identify executable spec module '{}' through conditional or alternate Rust module declarations",
                    implementation.display()
                ));
            }
            locations.push((target.clone(), route, search.sources.clone()));
        }
    }
    if locations.len() > 1 {
        return Err(format!(
            "executable spec module '{}' is declared at more than one Cargo target or module path",
            implementation.display()
        ));
    }
    let Some((target, route, mut sources)) = locations.pop() else {
        return Ok(None);
    };
    let parsed = syn::parse_file(checked).map_err(|err| err.to_string())?;
    scope_audit::check_paired_configuration(&parsed, &implementation)?;
    let binary_library = if target.is_binary() {
        package.targets.iter().find(|target| target.is_library())
    } else {
        None
    };
    let uses_crate = scope_audit::uses_crate_context(&parsed)
        || binary_library.is_some()
        || route.segments.is_empty()
        || target.edition != "2024";
    if !uses_crate {
        return Ok(None);
    }
    if package.has_registry_dependencies() {
        return Err(format!(
            "crate-relative executable spec '{}' requires registry dependencies; the runner can link self-contained local path dependencies",
            implementation.display()
        ));
    }
    if let Some(lib) = binary_library {
        let mut search = ModuleSearch {
            target: &implementation,
            active: BTreeSet::new(),
            matches: Vec::new(),
            sources: BTreeSet::new(),
        };
        search.visit_file(&lib.src_path, Route::default(), true)?;
        sources.extend(search.sources);
    }
    let (route, insertions) = route.executable_exports()?;
    Ok(Some(CrateContext {
        package,
        target,
        route,
        insertions,
        sources,
    }))
}

pub(super) fn read_source(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path)
        .map_err(|err| format!("failed to read '{}': {err}", path.display()))
}

/// Returns `true` if `implementation` is publicly reachable (`pub mod ...`) from a Cargo library
/// target in its enclosing crate.
pub(super) fn is_publicly_exported_from_library(implementation: &Path) -> bool {
    let Ok(implementation) = implementation.canonicalize() else {
        return false;
    };
    let Some(package_dir) = find_crate_root(&implementation) else {
        return false;
    };
    let Ok(package_dir) = package_dir.canonicalize() else {
        return false;
    };
    let Ok(Some(package)) = cargo_context::read(&package_dir) else {
        return false;
    };
    for target in &package.targets {
        if !target.is_library() || !target.src_path.is_file() {
            continue;
        }
        let mut search = ModuleSearch {
            target: &implementation,
            active: BTreeSet::new(),
            matches: Vec::new(),
            sources: BTreeSet::new(),
        };
        if search
            .visit_file(&target.src_path, Route::default(), true)
            .is_ok()
            && search.matches.iter().any(|route| !route.private)
        {
            return true;
        }
    }
    false
}

#[derive(Clone, Default)]
struct Route {
    segments: Vec<String>,
    scope: Vec<Scope>,
    private: bool,
    configurable_path: bool,
}

#[derive(Clone)]
struct Scope {
    file: PathBuf,
    offset: usize,
    inline: bool,
}

impl Route {
    fn executable_exports(self) -> Result<(Vec<String>, Vec<SourceInsertion>), String> {
        if !self.private {
            return Ok((self.segments, Vec::new()));
        }
        let mut edits = Vec::new();
        for (index, (name, scope)) in self.segments.iter().zip(self.scope).enumerate() {
            let clause = if index + 1 == self.segments.len() {
                format!("#[doc(hidden)] pub mod {EXPORTS} {{ pub use super::{name}::*; }}")
            } else {
                format!("#[doc(hidden)] pub use self::{name}::{EXPORTS};")
            };
            let text = if scope.inline {
                let original = read_source(&scope.file)?;
                let rest = original
                    .get(scope.offset..)
                    .and_then(|rest| rest.lines().next())
                    .unwrap_or_default();
                if !rest
                    .chars()
                    .all(|ch| ch.is_whitespace() || matches!(ch, '}' | ';'))
                {
                    return Err(format!(
                        "cannot expose inline private module in '{}' without shifting other Rust source on the same line",
                        scope.file.display()
                    ));
                }
                format!(" {clause} ")
            } else {
                format!("\n{clause}\n")
            };
            edits.push(SourceInsertion {
                file: scope.file,
                offset: scope.offset,
                text,
            });
        }
        Ok((vec![EXPORTS.into()], edits))
    }
}

#[derive(Clone, Copy)]
struct ModuleSource<'a> {
    file: &'a Path,
    byte_shift: usize,
    offset: usize,
    inline: bool,
}

struct ModuleSearch<'a> {
    target: &'a Path,
    active: BTreeSet<PathBuf>,
    matches: Vec<Route>,
    sources: BTreeSet<PathBuf>,
}

impl ModuleSearch<'_> {
    fn visit_file(
        &mut self,
        file: &Path,
        route: Route,
        root_directory: bool,
    ) -> Result<(), String> {
        let canonical = file.canonicalize().map_err(|err| err.to_string())?;
        if !self.active.insert(canonical.clone()) {
            return Ok(());
        }
        let directory = file.parent().unwrap_or_else(|| Path::new("."));
        let module_dir = if root_directory || file.ends_with("mod.rs") {
            directory.to_path_buf()
        } else {
            directory.join(file.file_stem().unwrap_or_default())
        };
        let result = self.visit_source(
            file,
            directory,
            &module_dir,
            route,
            canonical == self.target,
        );
        self.active.remove(&canonical);
        result
    }

    fn visit_source(
        &mut self,
        file: &Path,
        directory: &Path,
        module_dir: &Path,
        mut route: Route,
        is_target: bool,
    ) -> Result<(), String> {
        // Inactive declarations can point to arbitrary files. The real Rust build reports any
        // unreadable or malformed file in the active module tree.
        let Ok(text) = read_source(file) else {
            return Ok(());
        };
        let Ok(parsed) = syn::parse_file(&text) else {
            return Ok(());
        };
        route.configurable_path |= parsed
            .attrs
            .iter()
            .any(|attr| !scope_audit::is_stable_crate_attribute(&attr.meta));
        if is_target {
            self.matches.push(route.clone());
        }
        self.sources.insert(file.to_path_buf());
        let bom_len = if text.starts_with('\u{feff}') {
            '\u{feff}'.len_utf8()
        } else {
            0
        };
        let byte_shift = bom_len + parsed.shebang.as_ref().map_or(0, String::len);
        let source = ModuleSource {
            file,
            byte_shift,
            offset: text.len(),
            inline: false,
        };
        self.visit_items(&parsed.items, directory, module_dir, &route, &source)
    }

    fn visit_items(
        &mut self,
        items: &[Item],
        directory: &Path,
        module_dir: &Path,
        parent: &Route,
        source: &ModuleSource<'_>,
    ) -> Result<(), String> {
        let mut declarations = BTreeMap::<String, Vec<&ItemMod>>::new();
        for item in items {
            if let Item::Mod(module) = item {
                declarations
                    .entry(module.ident.to_string())
                    .or_default()
                    .push(module);
            }
        }
        for (ident, modules) in declarations {
            for module in &modules {
                let mut route = parent.clone();
                route.private |= !matches!(module.vis, Visibility::Public(_));
                route.scope.push(Scope {
                    file: source.file.to_path_buf(),
                    offset: source.offset,
                    inline: source.inline,
                });
                route.configurable_path |= modules.len() > 1
                    || module
                        .attrs
                        .iter()
                        .any(|attr| !is_stable_module_attribute(&attr.meta));
                route.segments.push(ident.clone());
                self.visit_module(module, directory, module_dir, route, source)?;
            }
        }
        Ok(())
    }

    fn visit_module(
        &mut self,
        module: &ItemMod,
        directory: &Path,
        module_dir: &Path,
        mut route: Route,
        source: &ModuleSource<'_>,
    ) -> Result<(), String> {
        let mut explicit = Vec::new();
        let mut conditional = Vec::new();
        for attr in &module.attrs {
            if let Some(path) = explicit_path(&attr.meta) {
                explicit.push(path);
            } else {
                conditional_paths(&attr.meta, &mut conditional);
            }
        }
        route.configurable_path |= !conditional.is_empty() || explicit.len() > 1;
        let ident = module.ident.to_string();
        let name = ident.strip_prefix("r#").unwrap_or(&ident);
        if let Some((brace, items)) = &module.content {
            let inner = ModuleSource {
                offset: brace.span.close().byte_range().start + source.byte_shift,
                inline: true,
                ..*source
            };
            let default = module_dir.join(name);
            let paths = explicit
                .iter()
                .chain(&conditional)
                .map(|path| module_dir.join(path));
            for dir in paths.chain(explicit.is_empty().then_some(default)) {
                self.visit_items(items, &dir, &dir, &route, &inner)?;
            }
        } else {
            if explicit.is_empty() {
                for path in [
                    module_dir.join(format!("{name}.rs")),
                    module_dir.join(name).join("mod.rs"),
                ] {
                    if path.is_file() {
                        self.visit_file(&path, route.clone(), false)?;
                    }
                }
            }
            for path in explicit
                .iter()
                .chain(&conditional)
                .map(|rel| directory.join(rel))
            {
                if path.is_file() {
                    self.visit_file(&path, route.clone(), true)?;
                }
            }
        }
        Ok(())
    }
}

fn is_stable_module_attribute(meta: &Meta) -> bool {
    meta.path().get_ident().is_some_and(|ident| {
        matches!(
            ident.to_string().as_str(),
            "path"
                | "allow"
                | "expect"
                | "warn"
                | "deny"
                | "forbid"
                | "doc"
                | "deprecated"
                | "macro_use"
                | "must_use"
        )
    })
}

fn explicit_path(meta: &Meta) -> Option<String> {
    if let Meta::NameValue(pair) = meta
        && pair.path.is_ident("path")
        && let Expr::Lit(expr) = &pair.value
        && let Lit::Str(path) = &expr.lit
    {
        return Some(path.value());
    }
    None
}

fn conditional_paths(meta: &Meta, out: &mut Vec<String>) {
    if let Meta::List(list) = meta
        && list.path.is_ident("cfg_attr")
        && let Ok(attrs) = list.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
    {
        for attr in attrs.iter().skip(1) {
            if let Some(path) = explicit_path(attr) {
                out.push(path);
            } else {
                conditional_paths(attr, out);
            }
        }
    }
}

pub(super) fn compile_target(
    rustc: &OsString,
    context: &CrateContext,
    plimsoll_rlib: &Path,
    local_deps: &mut Vec<CompiledDep>,
    work_dir: &Path,
    override_file: Option<(&Path, &str)>,
) -> Result<PathBuf, String> {
    let source = if context.insertions.is_empty() && override_file.is_none() {
        context.target.src_path.clone()
    } else {
        let overlay = work_dir.join("crate");
        let replacements: Vec<(&Path, &str)> = override_file.into_iter().collect();
        crate_overlay::create(
            &context.package.workspace,
            &overlay,
            &context.insertions,
            &replacements,
        )?;
        let root = context
            .target
            .src_path
            .strip_prefix(&context.package.workspace)
            .map_err(|_| {
                format!(
                    "Cargo target root '{}' is outside its workspace",
                    context.target.src_path.display()
                )
            })?;
        overlay.join(root)
    };

    if context.target.is_binary()
        && let Some(lib) = context
            .package
            .targets
            .iter()
            .find(|target| target.is_library())
    {
        let rlib_path = work_dir.join(format!("lib{}-plimsoll_package.rlib", lib.crate_name()));
        cargo_context::compile_source(
            rustc,
            &context.package,
            lib,
            &lib.src_path,
            plimsoll_rlib,
            local_deps,
            &rlib_path,
        )?;
        local_deps.push(CompiledDep {
            alias: lib.crate_name(),
            rlib_path,
        });
    }
    let target_rlib = work_dir.join("libplimsoll_target.rlib");
    cargo_context::compile_source(
        rustc,
        &context.package,
        &context.target,
        &source,
        plimsoll_rlib,
        local_deps,
        &target_rlib,
    )?;
    Ok(target_rlib)
}
