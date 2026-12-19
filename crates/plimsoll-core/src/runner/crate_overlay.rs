//! Sparse, temporary source view for executable specs.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Component, Path, PathBuf};

use super::crate_context::read_source;

#[derive(Clone)]
pub(super) struct SourceInsertion {
    pub file: PathBuf,
    pub offset: usize,
    pub text: String,
}

pub(super) fn create(
    workspace: &Path,
    dest: &Path,
    insertions: &[SourceInsertion],
    replacements: &[(&Path, &str)],
) -> Result<(), String> {
    let root = workspace
        .canonicalize()
        .map_err(|err| overlay_error(&err))?;
    let scratch = dest
        .parent()
        .unwrap_or(dest)
        .canonicalize()
        .map_err(|err| overlay_error(&err))?;
    let mut overlay = Overlay::default();
    if let Ok(relative) = scratch.strip_prefix(&root) {
        overlay.scratch = Some(relative);
        overlay.expand_ancestors(relative);
    }
    for insertion in insertions {
        let relative = insertion_path(workspace, &root, &insertion.file)?;
        overlay.expand_ancestors(&relative);
        overlay.edits.entry(relative).or_default().push(insertion);
    }
    for &(file, content) in replacements {
        let relative = insertion_path(workspace, &root, file)?;
        overlay.expand_ancestors(&relative);
        overlay.replacements.insert(relative, content);
    }
    overlay.populate(&root, dest, Path::new(""), &scratch)?;
    if overlay.edits.is_empty() && overlay.replacements.is_empty() {
        Ok(())
    } else {
        Err("could not find all files requiring changes in the temporary crate source".into())
    }
}

#[derive(Default)]
struct Overlay<'a> {
    branches: BTreeSet<PathBuf>,
    edits: BTreeMap<PathBuf, Vec<&'a SourceInsertion>>,
    replacements: BTreeMap<PathBuf, &'a str>,
    scratch: Option<&'a Path>,
}

impl Overlay<'_> {
    fn expand_ancestors(&mut self, relative: &Path) {
        self.branches
            .extend(relative.ancestors().skip(1).map(Path::to_path_buf));
    }

    fn populate(
        &mut self,
        workspace: &Path,
        dest: &Path,
        relative: &Path,
        scratch: &Path,
    ) -> Result<(), String> {
        let source = workspace.join(relative);
        let output = dest.join(relative);
        std::fs::create_dir(&output).map_err(|err| overlay_error(&err))?;
        let mut entries = std::fs::read_dir(&source)
            .and_then(Iterator::collect::<io::Result<Vec<_>>>)
            .map_err(|err| overlay_error(&err))?;
        entries.sort_unstable_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            let child = relative.join(entry.file_name());
            if self
                .scratch
                .is_some_and(|scratch| child.starts_with(scratch))
            {
                continue;
            }
            let source = entry.path();
            let output = dest.join(&child);
            if let Some(content) = self.replacements.remove(&child) {
                self.edits.remove(&child);
                std::fs::write(&output, content).map_err(|err| overlay_error(&err))?;
            } else if let Some(edits) = self.edits.remove(&child) {
                write_source(&source, &output, edits)?;
            } else if self.branches.contains(&child) {
                self.populate(workspace, dest, &child, scratch)?;
            } else {
                mirror(&source, &output, scratch).map_err(|err| overlay_error(&err))?;
            }
        }
        Ok(())
    }
}

fn insertion_path(workspace: &Path, canonical_root: &Path, file: &Path) -> Result<PathBuf, String> {
    let out_of_root = || {
        format!(
            "cannot change module declaration outside its Cargo workspace: '{}'",
            file.display()
        )
    };
    let actual = file.canonicalize().map_err(|err| overlay_error(&err))?;
    let relative = file
        .strip_prefix(workspace)
        .or_else(|_| file.strip_prefix(canonical_root))
        .or_else(|_| actual.strip_prefix(canonical_root))
        .map_err(|_| out_of_root())?;
    let mut normalized = PathBuf::new();
    for part in relative.components() {
        match part {
            Component::Normal(part) => normalized.push(part),
            Component::CurDir => {}
            Component::ParentDir if normalized.pop() => {}
            _ => return Err(out_of_root()),
        }
    }
    let expected = workspace
        .join(&normalized)
        .canonicalize()
        .map_err(|err| overlay_error(&err))?;
    if actual != expected || !actual.starts_with(canonical_root) {
        return Err(out_of_root());
    }
    Ok(normalized)
}

fn write_source(
    source: &Path,
    output: &Path,
    mut insertions: Vec<&SourceInsertion>,
) -> Result<(), String> {
    let mut text = read_source(source)?;
    insertions.sort_by_key(|insertion| insertion.offset);
    for insertion in insertions.into_iter().rev() {
        if !text.is_char_boundary(insertion.offset) {
            return Err(format!(
                "module declaration in '{}' changed during verification",
                source.display()
            ));
        }
        text.insert_str(insertion.offset, &insertion.text);
    }
    std::fs::write(output, text).map_err(|err| overlay_error(&err))
}

fn overlay_error(err: &io::Error) -> String {
    format!("failed to create temporary crate source for executable specs: {err}")
}

fn mirror(source: &Path, dest: &Path, scratch: &Path) -> io::Result<()> {
    if link(source, dest).is_ok() {
        return Ok(());
    }
    if source.is_file() {
        return copy_file(source, dest);
    }
    if !source.symlink_metadata()?.is_dir() || is_artifact_dir(source) {
        return Ok(());
    }
    copy_branch(source, dest, scratch)
}

fn copy_branch(source: &Path, dest: &Path, scratch: &Path) -> io::Result<()> {
    // A directory symlink may be unavailable on the host. Keep the fallback within the mirrored
    // branch, and avoid scanning build products or rescanning user symlinks into another tree.
    for entry in walkdir::WalkDir::new(source)
        .sort_by_file_name()
        .follow_root_links(false)
        .into_iter()
        .filter_entry(|entry| entry.path() != scratch && !is_artifact_dir(entry.path()))
    {
        let entry = entry?;
        let relative = entry
            .path()
            .strip_prefix(source)
            .map_err(io::Error::other)?;
        let output = dest.join(relative);
        let ty = entry.file_type();
        if ty.is_dir() {
            std::fs::create_dir(output)?;
        } else if (!ty.is_symlink() || link(entry.path(), &output).is_err())
            && entry.path().is_file()
        {
            copy_file(entry.path(), &output)?;
        }
    }
    Ok(())
}

fn is_artifact_dir(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(std::ffi::OsStr::to_str),
        Some("target" | ".git" | ".plimsoll-cache")
    ) && path.is_dir()
}

fn copy_file(source: &Path, dest: &Path) -> io::Result<()> {
    std::fs::hard_link(source, dest).or_else(|_| std::fs::copy(source, dest).map(|_| ()))
}

#[cfg(unix)]
fn link(source: &Path, dest: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(source, dest)
}

#[cfg(windows)]
fn link(source: &Path, dest: &Path) -> io::Result<()> {
    if source.is_dir() {
        std::os::windows::fs::symlink_dir(source, dest)
    } else {
        std::fs::hard_link(source, dest)
    }
}

#[cfg(not(any(unix, windows)))]
fn link(_source: &Path, _dest: &Path) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}
