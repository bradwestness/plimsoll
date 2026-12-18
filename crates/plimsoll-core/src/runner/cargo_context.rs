//! Cargo's target, edition, and default feature metadata for executable specs.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Deserialize;

use super::compile::{attach_extern, attach_local_deps, truncate_stderr};
use super::deps::CompiledDep;

#[derive(Deserialize)]
struct Metadata {
    packages: Vec<Package>,
    workspace_root: PathBuf,
}

#[derive(Deserialize)]
pub(super) struct Package {
    manifest_path: PathBuf,
    name: String,
    version: String,
    authors: Vec<String>,
    description: Option<String>,
    homepage: Option<String>,
    repository: Option<String>,
    license: Option<String>,
    license_file: Option<String>,
    rust_version: Option<String>,
    readme: Option<String>,
    features: BTreeMap<String, Vec<String>>,
    dependencies: Vec<CargoDependency>,
    pub targets: Vec<CargoTarget>,
    #[serde(skip)]
    pub workspace: PathBuf,
}

#[derive(Deserialize)]
struct CargoDependency {
    name: String,
    path: Option<PathBuf>,
    kind: Option<String>,
    target: Option<String>,
    optional: bool,
    uses_default_features: bool,
    features: Vec<String>,
}

#[derive(Clone, Deserialize)]
pub(super) struct CargoTarget {
    pub name: String,
    pub src_path: PathBuf,
    pub edition: String,
    kind: Vec<String>,
    #[serde(default, rename = "required-features")]
    required_features: Vec<String>,
}

impl CargoTarget {
    pub fn crate_name(&self) -> String {
        self.name.replace('-', "_")
    }

    pub fn is_binary(&self) -> bool {
        self.kind.iter().any(|kind| kind == "bin")
    }

    pub fn is_library(&self) -> bool {
        self.kind.iter().any(|kind| {
            matches!(
                kind.as_str(),
                "lib" | "rlib" | "cdylib" | "staticlib" | "dylib"
            )
        })
    }
}

/// Cargo metadata discovers explicit/implicit targets and workspace inheritance without running a
/// build script, downloading dependencies, or creating a lockfile.
pub(super) fn read(package_dir: &Path) -> Result<Option<Package>, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let manifest = package_dir.join("Cargo.toml");
    let output = Command::new(cargo)
        .args([
            "metadata",
            "--format-version",
            "1",
            "--no-deps",
            "--offline",
            "--manifest-path",
        ])
        .arg(&manifest)
        .output()
        .map_err(|err| {
            format!(
                "failed to invoke cargo metadata for '{}': {err}",
                manifest.display()
            )
        })?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        if detail.contains("no targets specified in the manifest") {
            return Ok(None);
        }
        return Err(format!(
            "cargo metadata failed for '{}': {}",
            manifest.display(),
            detail.trim()
        ));
    }
    let metadata: Metadata = serde_json::from_slice(&output.stdout)
        .map_err(|err| format!("invalid cargo metadata for '{}': {err}", manifest.display()))?;
    let manifest = manifest.canonicalize().map_err(|err| err.to_string())?;
    metadata
        .packages
        .into_iter()
        .find(|package| {
            package
                .manifest_path
                .canonicalize()
                .is_ok_and(|path| path == manifest)
        })
        .map(|mut package| {
            package.workspace = metadata.workspace_root;
            Some(package)
        })
        .ok_or_else(|| {
            format!(
                "cargo metadata did not report package '{}'",
                manifest.display()
            )
        })
}

impl Package {
    pub fn has_registry_dependencies(&self) -> bool {
        self.dependencies.iter().any(|dep| {
            dep.kind.is_none() && dep.path.is_none() && dep.name != "plimsoll" && !dep.optional
        })
    }

    pub fn directory(&self) -> &Path {
        self.manifest_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
    }

    pub fn validate_local_dependencies(&self) -> Result<(), String> {
        if let Some(dependency) = self.dependencies.iter().find(|dep| {
            dep.kind.is_none()
                && dep.path.is_some()
                && dep.name != "plimsoll"
                && (dep.optional
                    || dep.target.is_some()
                    || !dep.uses_default_features
                    || !dep.features.is_empty())
        }) {
            return Err(format!(
                "executable specs cannot configure local dependency '{}' of '{}'; direct local dependencies use their ordinary default features",
                dependency.name, self.name
            ));
        }
        Ok(())
    }

    pub fn default_features(&self, target: &CargoTarget) -> Result<BTreeSet<&str>, String> {
        self.validate_local_dependencies()?;
        if self
            .targets
            .iter()
            .any(|target| target.kind.iter().any(|kind| kind == "custom-build"))
        {
            return Err(format!(
                "executable specs cannot compile Cargo package '{}' with a build script",
                self.name
            ));
        }
        let mut enabled = BTreeSet::new();
        let mut pending = Vec::new();
        if self.features.contains_key("default") {
            pending.push("default");
        }
        while let Some(feature) = pending.pop() {
            if !enabled.insert(feature) {
                continue;
            }
            let refs = self.features.get(feature).ok_or_else(|| {
                format!("executable specs cannot activate dependency feature '{feature}' of '{}'; only package-local default features are supported", self.name)
            })?;
            pending.extend(refs.iter().map(String::as_str));
        }
        if let Some(missing) = target
            .required_features
            .iter()
            .find(|feature| !enabled.contains(feature.as_str()))
        {
            return Err(format!(
                "Cargo target '{}' requires non-default feature '{missing}'",
                target.name
            ));
        }
        Ok(enabled)
    }

    pub fn set_env(&self, cmd: &mut Command, target: &CargoTarget) {
        let version = self.version.split('+').next().unwrap_or_default();
        let (core, pre) = version.split_once('-').unwrap_or((version, ""));
        let mut components = core.split('.');
        cmd.env("CARGO_MANIFEST_DIR", self.directory())
            .env("CARGO_MANIFEST_PATH", &self.manifest_path)
            .env("CARGO_CRATE_NAME", target.crate_name())
            .env("CARGO_PKG_NAME", &self.name)
            .env("CARGO_PKG_VERSION", &self.version)
            .env(
                "CARGO_PKG_VERSION_MAJOR",
                components.next().unwrap_or_default(),
            )
            .env(
                "CARGO_PKG_VERSION_MINOR",
                components.next().unwrap_or_default(),
            )
            .env(
                "CARGO_PKG_VERSION_PATCH",
                components.next().unwrap_or_default(),
            )
            .env("CARGO_PKG_VERSION_PRE", pre)
            .env("CARGO_PKG_AUTHORS", self.authors.join(":"))
            .env(
                "CARGO_PKG_DESCRIPTION",
                self.description.as_deref().unwrap_or_default(),
            )
            .env(
                "CARGO_PKG_HOMEPAGE",
                self.homepage.as_deref().unwrap_or_default(),
            )
            .env(
                "CARGO_PKG_REPOSITORY",
                self.repository.as_deref().unwrap_or_default(),
            )
            .env(
                "CARGO_PKG_LICENSE",
                self.license.as_deref().unwrap_or_default(),
            )
            .env(
                "CARGO_PKG_LICENSE_FILE",
                self.license_file.as_deref().unwrap_or_default(),
            )
            .env(
                "CARGO_PKG_RUST_VERSION",
                self.rust_version.as_deref().unwrap_or_default(),
            )
            .env(
                "CARGO_PKG_README",
                self.readme.as_deref().unwrap_or_default(),
            )
            .env_remove("OUT_DIR");
        if target.is_binary() {
            cmd.env("CARGO_BIN_NAME", &target.name);
        } else {
            cmd.env_remove("CARGO_BIN_NAME");
        }
    }
}

pub(super) fn compile_source(
    rustc: &OsString,
    package: &Package,
    target: &CargoTarget,
    source: &Path,
    plimsoll_rlib: &Path,
    local_deps: &[CompiledDep],
    output: &Path,
) -> Result<(), String> {
    let mut cmd = Command::new(rustc);
    cmd.arg(format!("--edition={}", target.edition))
        .arg("--crate-type=rlib")
        .arg(format!("--crate-name={}", target.crate_name()));
    if target.is_binary() {
        cmd.arg("-Cmetadata=plimsoll_binary");
    }
    if source != target.src_path {
        // The overlay's test-only re-export makes previously private items reachable by rustdoc.
        cmd.args(["--force-warn", "missing-docs"]);
    }
    package.set_env(&mut cmd, target);
    for feature in package.default_features(target)? {
        cmd.arg("--cfg").arg(format!("feature={feature:?}"));
    }
    attach_extern(&mut cmd, "plimsoll", plimsoll_rlib);
    attach_local_deps(&mut cmd, local_deps);
    if let Ok(relative) = target.src_path.strip_prefix(&package.workspace)
        && let Some(directory) = source.ancestors().nth(relative.components().count())
    {
        cmd.current_dir(directory).arg(relative);
    } else {
        cmd.current_dir(package.directory()).arg(source);
    }
    let out = cmd
        .arg("-o")
        .arg(output)
        .output()
        .map_err(|e| format!("failed to invoke rustc for target crate: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "failed to compile target crate '{}' for executable specs:\n{}",
            target.src_path.display(),
            truncate_stderr(&out.stderr)
        ));
    }
    Ok(())
}
