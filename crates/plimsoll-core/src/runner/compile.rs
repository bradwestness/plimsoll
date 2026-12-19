//! `rustc` compilation and timeout-bounded execution for Stage 8 scenario/fuzz harnesses.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use tempfile::TempDir;

use crate::limits::clamp_timeout_secs;
use crate::runner::crate_context;
use crate::runner::deps::{CompiledDep, compile_enclosing_lib, compile_local_path_deps};
use crate::runner::scope_audit;
use crate::runner::sim_runtime::EMBEDDED_PLIMSOLL_SIM_LIB;
use crate::spec::SpecDocument;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Captured execution output of a compiled Stage 8 harness binary.
#[derive(Debug, Clone)]
pub struct RunOutput {
    /// Whether the harness process exited with code `0`.
    pub success: bool,
    /// Captured UTF-8 stdout.
    pub stdout: String,
    /// Captured UTF-8 stderr.
    pub stderr: String,
}

/// Compiles a standalone executable spec with `rustc` and executes its binary.
pub fn compile_and_run_harness(
    rs_src: &str,
    impl_path: Option<&Path>,
    has_no_std_attr: bool,
    harness_src: &str,
    cache_dir: Option<&Path>,
    timeout_secs: u32,
) -> Result<RunOutput, String> {
    run_harness(
        rs_src,
        impl_path,
        has_no_std_attr,
        harness_src,
        cache_dir,
        timeout_secs,
        None,
    )
}

/// An additional standalone Rust module compiled as an extern crate for multi-module sequences.
#[derive(Debug, Clone)]
pub(super) struct ExtraRustModule {
    pub(super) alias: String,
    pub(super) rs_src: String,
    pub(super) has_no_std_attr: bool,
}

/// Optional compilation overrides for specialized runners (`## Tests` and `## Sequence`).
#[derive(Debug, Clone, Default)]
pub(super) struct CompiledTargetExtra {
    pub(super) force_standalone: bool,
    pub(super) include_enclosing_lib: bool,
    pub(super) extra_deps: Vec<ExtraRustModule>,
}

pub(super) fn run_harness(
    rs_src: &str,
    impl_path: Option<&Path>,
    has_no_std_attr: bool,
    harness_src: &str,
    cache_dir: Option<&Path>,
    timeout_secs: u32,
    spec: Option<&SpecDocument>,
) -> Result<RunOutput, String> {
    run_harness_with_extra(
        rs_src,
        impl_path,
        has_no_std_attr,
        harness_src,
        cache_dir,
        timeout_secs,
        spec,
        &CompiledTargetExtra::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_harness_with_extra(
    rs_src: &str,
    impl_path: Option<&Path>,
    has_no_std_attr: bool,
    harness_src: &str,
    cache_dir: Option<&Path>,
    timeout_secs: u32,
    spec: Option<&SpecDocument>,
    extra: &CompiledTargetExtra,
) -> Result<RunOutput, String> {
    let rustc = rustc_binary();
    let rustc_ver = query_rustc_version(&rustc)?;
    let work = TempDir::new().map_err(|e| format!("failed to create runner temp dir: {e}"))?;
    let cache_dir = cache_dir
        .map(std::path::absolute)
        .transpose()
        .map_err(|e| e.to_string())?;
    let cache_dir = cache_dir.as_deref();
    let context = if !extra.force_standalone
        && let (Some(path), Some(spec)) = (impl_path, spec)
    {
        let context = crate_context::resolve(path, rs_src)?;
        if let Some(context) = &context {
            scope_audit::audit(&context.sources, spec)?;
        }
        context
    } else {
        None
    };

    let plimsoll_rlib = ensure_sim_rlib(&rustc, &rustc_ver, cache_dir, work.path())?;
    let mut local_deps =
        compile_local_path_deps(&rustc, &rustc_ver, impl_path, cache_dir, work.path())?;
    if extra.include_enclosing_lib
        && context.is_none()
        && let Some(enc) =
            compile_enclosing_lib(&rustc, &rustc_ver, impl_path, cache_dir, work.path())?
        && !local_deps.iter().any(|d| d.alias == enc.alias)
    {
        local_deps.push(enc);
    }
    for extra_mod in &extra.extra_deps {
        let rlib_path = compile_named_rlib(
            &rustc,
            &extra_mod.alias,
            &extra_mod.rs_src,
            extra_mod.has_no_std_attr,
            &plimsoll_rlib,
            &local_deps,
            work.path(),
        )?;
        local_deps.push(CompiledDep {
            alias: extra_mod.alias.clone(),
            rlib_path,
        });
    }
    let mut harness_src = harness_src.to_owned();
    let target_rlib = if let (Some(context), Some(path)) = (context, impl_path) {
        check_target_source(path, rs_src)?;
        let rlib = crate_context::compile_target(
            &rustc,
            &context,
            &plimsoll_rlib,
            &mut local_deps,
            work.path(),
        )?;
        check_target_source(path, rs_src)?;
        if !context.route.is_empty() {
            let module = context.route.join("::");
            let _ = writeln!(
                harness_src,
                "\nuse ::plimsoll_target::{module} as plimsoll_target;"
            );
        }
        rlib
    } else {
        compile_named_rlib(
            &rustc,
            "plimsoll_target",
            rs_src,
            has_no_std_attr,
            &plimsoll_rlib,
            &local_deps,
            work.path(),
        )?
    };
    let bin_path = compile_harness_bin(
        &rustc,
        &harness_src,
        &plimsoll_rlib,
        &target_rlib,
        &local_deps,
        work.path(),
    )?;

    let limit = Duration::from_secs(u64::from(clamp_timeout_secs(timeout_secs)));
    run_with_timeout(&bin_path, limit)
}

fn check_target_source(path: &Path, checked: &str) -> Result<(), String> {
    if crate_context::read_source(path)? == checked {
        Ok(())
    } else {
        Err(format!(
            "implementation '{}' changed during verification",
            path.display()
        ))
    }
}

fn rustc_binary() -> OsString {
    std::env::var_os("RUSTC").unwrap_or_else(|| OsString::from("rustc"))
}

fn query_rustc_version(rustc: &OsString) -> Result<String, String> {
    let out = Command::new(rustc)
        .arg("-V")
        .output()
        .map_err(|e| format!("failed to invoke rustc ({}): {e}", rustc.to_string_lossy()))?;
    if !out.status.success() {
        return Err(format!(
            "rustc -V failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn ensure_sim_rlib(
    rustc: &OsString,
    rustc_ver: &str,
    cache_dir: Option<&Path>,
    work_dir: &Path,
) -> Result<PathBuf, String> {
    let mut hasher = Sha256::new();
    hasher.update(rustc_ver.as_bytes());
    hasher.update(b"\n");
    hasher.update(std::env::consts::OS.as_bytes());
    hasher.update(b"/");
    hasher.update(std::env::consts::ARCH.as_bytes());
    hasher.update(b"\n");
    hasher.update(EMBEDDED_PLIMSOLL_SIM_LIB.as_bytes());
    let digest = encode_lower_hex(&hasher.finalize());
    let short = &digest[..16];

    let dest_dir = match cache_dir {
        Some(dir) => {
            let sim_dir = dir.join("sim");
            std::fs::create_dir_all(&sim_dir)
                .map_err(|e| format!("failed to create sim cache dir: {e}"))?;
            sim_dir
        }
        None => work_dir.to_path_buf(),
    };

    let final_rlib = dest_dir.join(format!("libplimsoll_{short}.rlib"));
    if final_rlib.is_file() {
        return Ok(final_rlib);
    }

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let sim_src_path = work_dir.join("plimsoll_sim.rs");
    std::fs::write(&sim_src_path, EMBEDDED_PLIMSOLL_SIM_LIB)
        .map_err(|e| format!("failed to write plimsoll sim runtime: {e}"))?;
    let tmp_rlib = dest_dir.join(format!("libplimsoll_{short}.{pid}.{seq}.tmp"));

    let out = Command::new(rustc)
        .arg("--edition=2024")
        .arg("--crate-type=rlib")
        .arg("--crate-name=plimsoll")
        .arg("-O")
        .arg(&sim_src_path)
        .arg("-o")
        .arg(&tmp_rlib)
        .output()
        .map_err(|e| format!("failed to compile plimsoll sim rlib: {e}"))?;
    if !out.status.success() {
        let _ = std::fs::remove_file(&tmp_rlib);
        return Err(format!(
            "failed to compile embedded plimsoll::sim runtime:\n{}",
            truncate_stderr(&out.stderr)
        ));
    }

    if let Err(err) = std::fs::rename(&tmp_rlib, &final_rlib) {
        let _ = std::fs::remove_file(&tmp_rlib);
        if !final_rlib.is_file() {
            return Err(format!("failed to install cached plimsoll sim rlib: {err}"));
        }
    }
    Ok(final_rlib)
}

fn compile_named_rlib(
    rustc: &OsString,
    crate_name: &str,
    rs_src: &str,
    has_no_std_attr: bool,
    plimsoll_rlib: &Path,
    local_deps: &[CompiledDep],
    work_dir: &Path,
) -> Result<PathBuf, String> {
    let impl_file = work_dir.join(format!("{crate_name}_impl.rs"));
    std::fs::write(&impl_file, rs_src)
        .map_err(|e| format!("failed to write target impl file: {e}"))?;

    let root_file = if has_no_std_attr {
        impl_file
    } else {
        let wrapper = work_dir.join(format!("{crate_name}_root.rs"));
        let wrapper_src = format!(
            "#![allow(warnings)]\nextern crate alloc;\n#[path = \"{crate_name}_impl.rs\"]\nmod __inner;\npub use __inner::*;\n"
        );
        std::fs::write(&wrapper, wrapper_src)
            .map_err(|e| format!("failed to write target wrapper file: {e}"))?;
        wrapper
    };

    let target_rlib = work_dir.join(format!("lib{crate_name}.rlib"));
    let mut cmd = Command::new(rustc);
    cmd.arg("--edition=2024")
        .arg("--crate-type=rlib")
        .arg(format!("--crate-name={crate_name}"));
    attach_extern(&mut cmd, "plimsoll", plimsoll_rlib);
    attach_local_deps(&mut cmd, local_deps);

    let out = cmd
        .arg(&root_file)
        .arg("-o")
        .arg(&target_rlib)
        .output()
        .map_err(|e| format!("failed to invoke rustc for target module '{crate_name}': {e}"))?;

    if !out.status.success() {
        return Err(format!(
            "failed to compile target module '{crate_name}' for execution:\n{}",
            truncate_stderr(&out.stderr)
        ));
    }
    Ok(target_rlib)
}

fn compile_harness_bin(
    rustc: &OsString,
    harness_src: &str,
    plimsoll_rlib: &Path,
    target_rlib: &Path,
    local_deps: &[CompiledDep],
    work_dir: &Path,
) -> Result<PathBuf, String> {
    let harness_file = work_dir.join("harness.rs");
    std::fs::write(&harness_file, harness_src)
        .map_err(|e| format!("failed to write harness source: {e}"))?;

    let bin_name = if cfg!(windows) {
        "plimsoll_harness.exe"
    } else {
        "plimsoll_harness"
    };
    let bin_path = work_dir.join(bin_name);

    let mut cmd = Command::new(rustc);
    cmd.arg("--edition=2024");
    attach_extern(&mut cmd, "plimsoll", plimsoll_rlib);
    attach_extern(&mut cmd, "plimsoll_target", target_rlib);
    if let Some(parent) = plimsoll_rlib.parent() {
        let mut dep_arg = OsString::from("dependency=");
        dep_arg.push(parent);
        cmd.arg("-L").arg(dep_arg);
    }
    attach_local_deps(&mut cmd, local_deps);
    let out = cmd
        .arg(&harness_file)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .map_err(|e| format!("failed to invoke rustc for scenario/fuzz harness: {e}"))?;

    if !out.status.success() {
        return Err(format!(
            "failed to compile scenario/fuzz harness:\n{}",
            truncate_stderr(&out.stderr)
        ));
    }
    Ok(bin_path)
}

pub(super) fn attach_extern(cmd: &mut Command, name: &str, path: &Path) {
    let mut ext = OsString::from(name);
    ext.push("=");
    ext.push(path);
    cmd.arg("--extern").arg(ext);
}

pub(super) fn attach_local_deps(cmd: &mut Command, local_deps: &[CompiledDep]) {
    let mut dep_dirs = BTreeSet::new();
    for dep in local_deps {
        attach_extern(cmd, &dep.alias, &dep.rlib_path);
        if let Some(parent) = dep.rlib_path.parent() {
            dep_dirs.insert(parent.to_path_buf());
        }
    }
    for dir in dep_dirs {
        let mut dep_arg = OsString::from("dependency=");
        dep_arg.push(&dir);
        cmd.arg("-L").arg(dep_arg);
    }
}

fn run_with_timeout(bin_path: &Path, timeout: Duration) -> Result<RunOutput, String> {
    let mut child = Command::new(bin_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn scenario/fuzz harness: {e}"))?;

    let mut stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "missing harness stdout pipe".to_string())?;
    let mut stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "missing harness stderr pipe".to_string())?;

    let stdout_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout_pipe.read_to_end(&mut buf);
        buf
    });
    let stderr_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr_pipe.read_to_end(&mut buf);
        buf
    });

    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(format!(
                        "scenario/fuzz execution timed out after {}s",
                        timeout.as_secs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("error waiting for scenario/fuzz harness: {e}"));
            }
        }
    };

    let stdout_bytes = stdout_handle.join().unwrap_or_default();
    let stderr_bytes = stderr_handle.join().unwrap_or_default();
    Ok(RunOutput {
        success: status.success(),
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
    })
}

pub(super) fn truncate_stderr(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim();
    if trimmed.len() <= 2000 {
        trimmed.to_string()
    } else {
        let mut end = 2000;
        while !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...(truncated)", &trimmed[..end])
    }
}

pub(crate) fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}
