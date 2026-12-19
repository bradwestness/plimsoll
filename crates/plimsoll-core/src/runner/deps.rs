//! Local Cargo `path = "..."` dependency compilation and content-hash caching for Stage 8/9 harnesses.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};
use walkdir::WalkDir;

use super::cargo_context;
use super::compile::attach_local_deps;
use crate::manifest::toml_mini::parse_cargo_toml;
use crate::manifest::{find_crate_root, resolve_local_path_deps};

static DEP_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// A compiled local path dependency `.rlib` ready to pass to `rustc --extern`.
#[derive(Debug, Clone)]
pub struct CompiledDep {
    /// Rust extern crate identifier (as imported by the dependent crate).
    pub alias: String,
    /// Path to the compiled `.rlib` artifact.
    pub rlib_path: PathBuf,
}

/// Compiles any self-contained local Cargo `path = "..."` runtime dependencies of the crate
/// containing `impl_path` into content-hashed `.rlib` artifacts.
pub fn compile_local_path_deps(
    rustc: &OsString,
    rustc_ver: &str,
    impl_path: Option<&Path>,
    cache_dir: Option<&Path>,
    work_dir: &Path,
) -> Result<Vec<CompiledDep>, String> {
    let Some(path) = impl_path else {
        return Ok(Vec::new());
    };
    let Some(crate_root) = find_crate_root(path) else {
        return Ok(Vec::new());
    };
    let direct = resolve_local_path_deps(&crate_root);
    if direct.is_empty() {
        return Ok(Vec::new());
    }

    let mut state = DepBuildState {
        rustc,
        rustc_ver,
        cache_dir,
        work_dir,
        visiting: BTreeSet::new(),
        built: BTreeMap::new(),
    };
    let mut out = Vec::new();
    for (alias, dep_dir) in direct {
        if alias == "plimsoll" {
            continue;
        }
        if let Some(rlib_path) = state.build_dep_crate(&dep_dir)? {
            out.push(CompiledDep { alias, rlib_path });
        }
    }
    Ok(out)
}

/// Compiles the enclosing crate's own library target (if any) so standalone `## Tests` specs
/// inside a Cargo crate can import the crate by its crate name.
pub(super) fn compile_enclosing_lib(
    rustc: &OsString,
    rustc_ver: &str,
    impl_path: Option<&Path>,
    cache_dir: Option<&Path>,
    work_dir: &Path,
) -> Result<Option<CompiledDep>, String> {
    let Some(path) = impl_path else {
        return Ok(None);
    };
    let Some(crate_root) = find_crate_root(path) else {
        return Ok(None);
    };
    let Some(package) = cargo_context::read(&crate_root)? else {
        return Ok(None);
    };
    let Some(lib) = package.targets.iter().find(|target| target.is_library()) else {
        return Ok(None);
    };
    if let (Ok(impl_canon), Ok(lib_canon)) = (
        std::fs::canonicalize(path),
        std::fs::canonicalize(&lib.src_path),
    ) && impl_canon == lib_canon
    {
        return Ok(None);
    }
    let mut state = DepBuildState {
        rustc,
        rustc_ver,
        cache_dir,
        work_dir,
        visiting: BTreeSet::new(),
        built: BTreeMap::new(),
    };
    let Some(rlib_path) = state.build_dep_crate(&crate_root)? else {
        return Ok(None);
    };
    Ok(Some(CompiledDep {
        alias: lib.crate_name(),
        rlib_path,
    }))
}

struct DepBuildState<'a> {
    rustc: &'a OsString,
    rustc_ver: &'a str,
    cache_dir: Option<&'a Path>,
    work_dir: &'a Path,
    visiting: BTreeSet<PathBuf>,
    built: BTreeMap<PathBuf, Option<(String, PathBuf)>>,
}

impl DepBuildState<'_> {
    fn build_dep_crate(&mut self, dep_dir: &Path) -> Result<Option<PathBuf>, String> {
        let canon = std::fs::canonicalize(dep_dir).unwrap_or_else(|_| dep_dir.to_path_buf());
        if let Some(cached) = self.built.get(&canon) {
            return Ok(cached.as_ref().map(|(_, p)| p.clone()));
        }
        if !self.visiting.insert(canon.clone()) {
            return Err(format!(
                "cyclic local path dependency detected at '{}'",
                canon.display()
            ));
        }
        let result = self.build_dep_crate_inner(&canon);
        self.visiting.remove(&canon);
        let entry = result?;
        let rlib = entry.as_ref().map(|(_, p)| p.clone());
        self.built.insert(canon, entry);
        Ok(rlib)
    }

    fn build_dep_crate_inner(
        &mut self,
        dep_dir: &Path,
    ) -> Result<Option<(String, PathBuf)>, String> {
        let cargo_toml = dep_dir.join("Cargo.toml");
        let Ok(text) = std::fs::read_to_string(&cargo_toml) else {
            return Ok(None);
        };
        let info = parse_cargo_toml(&text);
        let sub_path_deps = resolve_local_path_deps(dep_dir);

        // Only compile local path crates whose own runtime dependencies are all local path crates
        // (skip crates that require external crates.io packages like `syn` or `serde`).
        let mut sub_path_names: BTreeSet<String> =
            sub_path_deps.keys().map(|k| k.replace('-', "_")).collect();
        for sub_dir in sub_path_deps.values() {
            if let Ok(sub_toml) = std::fs::read_to_string(sub_dir.join("Cargo.toml"))
                && let Some(pkg) = parse_cargo_toml(&sub_toml).package_name
            {
                sub_path_names.insert(pkg.replace('-', "_"));
            }
        }
        for rt_dep in &info.runtime_deps {
            let norm = rt_dep.replace('-', "_");
            if norm != "plimsoll" && !sub_path_names.contains(&norm) {
                return Ok(None);
            }
        }

        let Some(package) = cargo_context::read(dep_dir)? else {
            return Ok(None);
        };
        let Some(lib) = package.targets.iter().find(|target| target.is_library()) else {
            return Ok(None);
        };
        let features = package.default_features(lib)?;

        let mut compiled_subs = Vec::new();
        for (sub_alias, sub_dir) in sub_path_deps {
            if sub_alias == "plimsoll" {
                continue;
            }
            let Some(sub_rlib) = self.build_dep_crate(&sub_dir)? else {
                return Ok(None);
            };
            compiled_subs.push(CompiledDep {
                alias: sub_alias,
                rlib_path: sub_rlib,
            });
        }

        let crate_name = lib.crate_name();
        let mut compiler = Command::new(self.rustc);
        compiler
            .arg(format!("--edition={}", lib.edition))
            .arg("--crate-type=rlib")
            .arg(format!("--crate-name={crate_name}"));
        package.set_env(&mut compiler, lib);
        for feature in features {
            compiler.arg("--cfg").arg(format!("feature={feature:?}"));
        }
        attach_local_deps(&mut compiler, &compiled_subs);
        let source_arg = lib
            .src_path
            .strip_prefix(&package.workspace)
            .unwrap_or(&lib.src_path);
        compiler.current_dir(&package.workspace).arg(source_arg);

        let (digest, cacheable) = hash_dep_crate(self.rustc_ver, &compiler, &lib.src_path)?;
        let cacheable = cacheable
            && !compiled_subs
                .iter()
                .any(|dep| dep.rlib_path.starts_with(self.work_dir));
        let short = &digest[..16];

        let dest_dir = match self.cache_dir.filter(|_| cacheable) {
            Some(dir) => {
                let out_dir = dir.join("deps");
                std::fs::create_dir_all(&out_dir)
                    .map_err(|e| format!("failed to create deps cache dir: {e}"))?;
                out_dir
            }
            None => self.work_dir.to_path_buf(),
        };

        let final_rlib = dest_dir.join(format!("lib{crate_name}-{short}.rlib"));
        if final_rlib.is_file() {
            return Ok(Some((digest, final_rlib)));
        }

        invoke_rustc_for_dep(compiler, &crate_name, &dest_dir, short, &final_rlib)?;
        Ok(Some((digest, final_rlib)))
    }
}

fn invoke_rustc_for_dep(
    mut compiler: Command,
    crate_name: &str,
    dest_dir: &Path,
    short: &str,
    final_rlib: &Path,
) -> Result<(), String> {
    let seq = DEP_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_rlib = dest_dir.join(format!("lib{crate_name}_{short}.{pid}.{seq}.tmp"));

    let out = compiler
        .arg("-o")
        .arg(&tmp_rlib)
        .output()
        .map_err(|e| format!("failed to compile local dependency '{crate_name}': {e}"))?;
    if !out.status.success() {
        let _ = std::fs::remove_file(&tmp_rlib);
        return Err(format!(
            "failed to compile local dependency '{crate_name}':\n{}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }

    if let Err(err) = std::fs::rename(&tmp_rlib, final_rlib) {
        let _ = std::fs::remove_file(&tmp_rlib);
        if !final_rlib.is_file() {
            return Err(format!(
                "failed to install cached dependency rlib '{crate_name}': {err}"
            ));
        }
    }
    Ok(())
}

fn hash_dep_crate(
    rustc_ver: &str,
    compiler: &Command,
    source: &Path,
) -> Result<(String, bool), String> {
    let mut hasher = Sha256::new();
    hasher.update(rustc_ver.as_bytes());
    hasher.update(b"\n");
    if let Some(dir) = compiler.get_current_dir() {
        hasher.update(dir.as_os_str().as_encoded_bytes());
        hasher.update(b"\0");
    }
    hasher.update(std::env::consts::OS.as_bytes());
    hasher.update(b"/");
    hasher.update(std::env::consts::ARCH.as_bytes());
    hasher.update(b"\n");
    // These arguments and overrides contain the dependency artifacts, package-local default
    // features, and effective Cargo metadata, including values inherited from a workspace.
    for arg in compiler.get_args() {
        hasher.update(arg.as_encoded_bytes());
        hasher.update(b"\0");
    }
    let env: BTreeMap<_, _> = compiler.get_envs().collect();
    for (key, value) in env {
        hasher.update(key.as_encoded_bytes());
        hasher.update(b"\0");
        if let Some(value) = value {
            hasher.update(value.as_encoded_bytes());
        }
        hasher.update(b"\0");
    }

    let src_dir = source
        .parent()
        .ok_or("dependency source has no parent directory")?;
    let sources = WalkDir::new(src_dir)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|entry| {
            entry.depth() != 1
                || !matches!(
                    entry.file_name().to_str(),
                    Some("target" | ".git" | ".plimsoll-cache")
                )
        });
    let mut cacheable = true;
    for entry in sources {
        let entry = entry.map_err(|e| format!("failed to scan dependency source: {e}"))?;
        let file = entry.path();
        if file == source || (file.extension().is_some_and(|ext| ext == "rs") && file.is_file()) {
            hasher.update(file.as_os_str().as_encoded_bytes());
            hasher.update(b"\0");
            let bytes = std::fs::read(file)
                .map_err(|e| format!("failed to read '{}' for hashing: {e}", file.display()))?;
            if cacheable {
                cacheable = std::str::from_utf8(&bytes)
                    .ok()
                    .and_then(|text| text.parse::<proc_macro2::TokenStream>().ok())
                    .is_some_and(|tokens| !uses_extra_compiler_inputs(tokens));
            }
            hasher.update(&bytes);
            hasher.update(b"\0");
        }
    }
    Ok((
        crate::runner::compile::encode_lower_hex(&hasher.finalize()),
        cacheable,
    ))
}

fn uses_extra_compiler_inputs(tokens: proc_macro2::TokenStream) -> bool {
    use proc_macro2::TokenTree;
    // These tokens can read files or environment outside the Rust source fingerprint. Recompile
    // such dependencies instead of assuming that only their .rs files can affect their output.
    tokens.into_iter().any(|token| match token {
        TokenTree::Group(group) => uses_extra_compiler_inputs(group.stream()),
        TokenTree::Ident(ident) => matches!(
            ident.to_string().as_str(),
            "include" | "include_str" | "include_bytes" | "env" | "option_env" | "path"
        ),
        TokenTree::Punct(_) | TokenTree::Literal(_) => false,
    })
}
