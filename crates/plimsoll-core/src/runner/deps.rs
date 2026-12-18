//! Local Cargo `path = "..."` dependency compilation and content-hash caching for Stage 8/9 harnesses.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};
use walkdir::WalkDir;

use crate::manifest::toml_mini::parse_cargo_toml;
use crate::manifest::{find_crate_root, resolve_crate_edition, resolve_local_path_deps};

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

        let lib_rs = info
            .lib_path
            .as_deref()
            .map_or_else(|| dep_dir.join("src/lib.rs"), |p| dep_dir.join(p));
        if !lib_rs.is_file() {
            return Ok(None);
        }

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

        let crate_name = info
            .lib_name
            .or_else(|| info.package_name.map(|n| n.replace('-', "_")))
            .unwrap_or_else(|| "plimsoll_dep".to_string());
        let edition = resolve_crate_edition(dep_dir);

        let digest = hash_dep_crate(
            self.rustc_ver,
            &crate_name,
            &edition,
            dep_dir,
            &compiled_subs,
        )?;
        let short = &digest[..16];

        let dest_dir = match self.cache_dir {
            Some(dir) => {
                let out_dir = dir.join("deps");
                std::fs::create_dir_all(&out_dir)
                    .map_err(|e| format!("failed to create deps cache dir: {e}"))?;
                out_dir
            }
            None => self.work_dir.to_path_buf(),
        };

        let final_rlib = dest_dir.join(format!("lib{crate_name}_{short}.rlib"));
        if final_rlib.is_file() {
            return Ok(Some((digest, final_rlib)));
        }

        self.invoke_rustc_for_dep(
            &crate_name,
            &edition,
            &lib_rs,
            &compiled_subs,
            &dest_dir,
            short,
            &final_rlib,
        )?;
        Ok(Some((digest, final_rlib)))
    }

    #[allow(clippy::too_many_arguments)]
    fn invoke_rustc_for_dep(
        &self,
        crate_name: &str,
        edition: &str,
        lib_rs: &Path,
        compiled_subs: &[CompiledDep],
        dest_dir: &Path,
        short: &str,
        final_rlib: &Path,
    ) -> Result<(), String> {
        let seq = DEP_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let tmp_rlib = dest_dir.join(format!("lib{crate_name}_{short}.{pid}.{seq}.tmp"));

        let mut cmd = Command::new(self.rustc);
        cmd.arg(format!("--edition={edition}"))
            .arg("--crate-type=rlib")
            .arg(format!("--crate-name={crate_name}"))
            .arg("-O");
        let mut dep_dirs = BTreeSet::new();
        for sub in compiled_subs {
            let mut ext = OsString::from(&sub.alias);
            ext.push("=");
            ext.push(&sub.rlib_path);
            cmd.arg("--extern").arg(ext);
            if let Some(parent) = sub.rlib_path.parent() {
                dep_dirs.insert(parent.to_path_buf());
            }
        }
        for dir in dep_dirs {
            let mut l_arg = OsString::from("dependency=");
            l_arg.push(&dir);
            cmd.arg("-L").arg(l_arg);
        }

        let out = cmd
            .arg(lib_rs)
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
}

fn hash_dep_crate(
    rustc_ver: &str,
    crate_name: &str,
    edition: &str,
    dep_dir: &Path,
    subs: &[CompiledDep],
) -> Result<String, String> {
    let mut hasher = Sha256::new();
    hasher.update(rustc_ver.as_bytes());
    hasher.update(b"\n");
    hasher.update(std::env::consts::OS.as_bytes());
    hasher.update(b"/");
    hasher.update(std::env::consts::ARCH.as_bytes());
    hasher.update(b"\n");
    hasher.update(crate_name.as_bytes());
    hasher.update(b"\n");
    hasher.update(edition.as_bytes());
    hasher.update(b"\n");
    for sub in subs {
        hasher.update(sub.alias.as_bytes());
        hasher.update(b"=");
        hasher.update(sub.rlib_path.to_string_lossy().as_bytes());
        hasher.update(b"\n");
    }

    let src_dir = dep_dir.join("src");
    let mut rs_files = Vec::new();
    if src_dir.is_dir() {
        for entry in WalkDir::new(&src_dir).into_iter().flatten() {
            if entry.file_type().is_file()
                && entry.path().extension().is_some_and(|ext| ext == "rs")
            {
                rs_files.push(entry.into_path());
            }
        }
    }
    rs_files.sort();
    for file in rs_files {
        let rel = file.strip_prefix(dep_dir).unwrap_or(&file);
        hasher.update(rel.to_string_lossy().as_bytes());
        hasher.update(b"\0");
        let bytes = std::fs::read(&file)
            .map_err(|e| format!("failed to read '{}' for hashing: {e}", file.display()))?;
        hasher.update(&bytes);
        hasher.update(b"\0");
    }
    Ok(crate::runner::compile::encode_lower_hex(&hasher.finalize()))
}
