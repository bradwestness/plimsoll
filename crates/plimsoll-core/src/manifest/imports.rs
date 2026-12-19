//! `## Imports` federated specification resolution, workspace confinement, cycle detection,
//! and capability attenuation checks (`SPEC.md` §10.4, `stage = "dependencies"`).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::PlimsollError;
use crate::manifest::attestation::verify_foreign_receipt;
pub(crate) use crate::manifest::ceiling::{CeilingContext, check_within_ceiling};
use crate::manifest::{compose_with_ancestors, find_crate_root, find_workspace_root};
use crate::pipeline::VerifyOptions;
use crate::smt::registry::VerifiedRegistry;
use crate::spec::syntax::is_safe_relative_path;
use crate::spec::{
    Diagnostic, DocumentKind, OverflowMode, PermissionMode, SpecDocument, SpecImport,
    SpecPermissions, parse_document,
};

/// Validates all `## Imports` entries declared in `owner_spec` at `stage = "dependencies"`.
pub fn verify_imports(
    owner_spec_path: &Path,
    owner_spec: &SpecDocument,
    display: &str,
    opts: &VerifyOptions,
    registry: &mut VerifiedRegistry,
) -> Result<Vec<Diagnostic>, PlimsollError> {
    verify_imports_with_ceiling(
        owner_spec_path,
        owner_spec,
        &owner_spec.permissions,
        display,
        opts,
        registry,
    )
}

/// Validates all `## Imports` entries in `owner_spec` against an explicit permission `ceiling`.
pub(crate) fn verify_imports_with_ceiling(
    owner_spec_path: &Path,
    owner_spec: &SpecDocument,
    ceiling: &SpecPermissions,
    display: &str,
    opts: &VerifyOptions,
    registry: &mut VerifiedRegistry,
) -> Result<Vec<Diagnostic>, PlimsollError> {
    if owner_spec.imports.is_empty() {
        return Ok(Vec::new());
    }
    let owner_canon =
        std::fs::canonicalize(owner_spec_path).unwrap_or_else(|_| owner_spec_path.to_path_buf());
    let ws_root = resolve_workspace_root(&owner_canon);
    let ws_canon = std::fs::canonicalize(&ws_root).unwrap_or(ws_root);
    let mut active = BTreeSet::new();
    active.insert(owner_canon);
    let mut diags = Vec::new();
    verify_imports_recursive(
        owner_spec_path,
        &owner_spec.imports,
        owner_spec.document_kind,
        ceiling,
        owner_spec.limits.overflow,
        display,
        &ws_canon,
        opts,
        registry,
        &mut active,
        &mut diags,
    )?;
    Ok(diags)
}

#[allow(clippy::too_many_arguments)]
fn verify_imports_recursive(
    owner_spec_path: &Path,
    imports: &[SpecImport],
    owner_kind: DocumentKind,
    ceiling: &SpecPermissions,
    consumer_overflow: OverflowMode,
    display: &str,
    ws_canon: &Path,
    opts: &VerifyOptions,
    registry: &mut VerifiedRegistry,
    active: &mut BTreeSet<PathBuf>,
    diags: &mut Vec<Diagnostic>,
) -> Result<(), PlimsollError> {
    let owner_dir = owner_spec_path.parent().unwrap_or_else(|| Path::new("."));
    for imp in imports {
        check_single_import(
            owner_dir,
            owner_kind,
            ceiling,
            consumer_overflow,
            imp,
            display,
            ws_canon,
            opts,
            registry,
            active,
            diags,
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn check_single_import(
    owner_dir: &Path,
    owner_kind: DocumentKind,
    ceiling: &SpecPermissions,
    consumer_overflow: OverflowMode,
    imp: &SpecImport,
    display: &str,
    ws_canon: &Path,
    opts: &VerifyOptions,
    registry: &mut VerifiedRegistry,
    active: &mut BTreeSet<PathBuf>,
    diags: &mut Vec<Diagnostic>,
) -> Result<(), PlimsollError> {
    let Some(target_canon) =
        resolve_import_target_path(owner_dir, imp, display, ws_canon, active, registry, diags)?
    else {
        return Ok(());
    };
    let target_display = target_canon.display().to_string();
    if !imp.path.ends_with(".rs.v.md") {
        return check_foreign_import(
            &target_canon,
            &target_display,
            owner_kind,
            ceiling,
            consumer_overflow,
            imp,
            display,
            ws_canon,
            opts,
            registry,
            active,
            diags,
        );
    }
    let Some(target_spec) = load_rust_import_spec(
        &target_canon,
        &target_display,
        owner_kind,
        imp,
        display,
        diags,
    )?
    else {
        return Ok(());
    };

    let prev_diags = diags.len();
    let effective_ceiling =
        check_import_capabilities(ceiling, &target_spec.permissions, imp, display, diags);
    if diags.len() > prev_diags {
        return Ok(());
    }

    active.insert(target_canon.clone());
    verify_imports_recursive(
        &target_canon,
        &target_spec.imports,
        target_spec.document_kind,
        &effective_ceiling,
        target_spec.limits.overflow,
        &target_display,
        ws_canon,
        opts,
        registry,
        active,
        diags,
    )?;
    active.remove(&target_canon);

    if !opts.check_only && target_spec.document_kind == DocumentKind::Behavior {
        if !registry.entries.contains_key(&target_canon)
            && !registry.failed.contains_key(&target_canon)
            && let Err(cycle_msg) = registry.verify_dependency_spec(&target_canon, opts)
        {
            diags.push(
                Diagnostic::error("dependencies", cycle_msg)
                    .with_spec(display)
                    .with_line(imp.line),
            );
            return Ok(());
        }
        if let Some(reason) = registry.failed.get(&target_canon) {
            diags.push(
                Diagnostic::error(
                    "dependencies",
                    format!(
                        "imported specification '{}' failed verification: {reason}",
                        imp.path
                    ),
                )
                .with_spec(display)
                .with_line(imp.line),
            );
        }
    }
    Ok(())
}

fn load_rust_import_spec(
    target_canon: &Path,
    target_display: &str,
    owner_kind: DocumentKind,
    imp: &SpecImport,
    display: &str,
    diags: &mut Vec<Diagnostic>,
) -> Result<Option<SpecDocument>, PlimsollError> {
    let text = std::fs::read_to_string(target_canon)?;
    let parsed = parse_document(&text, Some(target_display));
    let Some(raw_target) = parsed.spec else {
        let msg = parsed
            .diagnostics
            .first()
            .map_or_else(|| "parse failed".to_string(), |d| d.message.clone());
        diags.push(
            Diagnostic::error(
                "dependencies",
                format!(
                    "imported specification '{}' failed to parse: {msg}",
                    imp.path
                ),
            )
            .with_spec(display)
            .with_line(imp.line),
        );
        return Ok(None);
    };
    let (target_spec, comp_diags) =
        compose_with_ancestors(target_canon, &raw_target, target_display)?;
    if let Some(first) = comp_diags.first() {
        diags.push(
            Diagnostic::error(
                "dependencies",
                format!(
                    "imported specification '{}' failed manifest composition: {}",
                    imp.path, first.message
                ),
            )
            .with_spec(display)
            .with_line(imp.line),
        );
        return Ok(None);
    }
    if target_spec.document_kind == DocumentKind::Tests && owner_kind != DocumentKind::Tests {
        diags.push(
            Diagnostic::error(
                "dependencies",
                format!(
                    "cannot import '## Tests' specification '{}' into a production specification (excluded from production exports)",
                    imp.path
                ),
            )
            .with_spec(display)
            .with_line(imp.line),
        );
        return Ok(None);
    }
    Ok(Some(target_spec))
}

#[allow(clippy::too_many_arguments)]
fn check_foreign_import(
    target_canon: &Path,
    target_display: &str,
    owner_kind: DocumentKind,
    ceiling: &SpecPermissions,
    consumer_overflow: OverflowMode,
    imp: &SpecImport,
    display: &str,
    ws_canon: &Path,
    opts: &VerifyOptions,
    registry: &mut VerifiedRegistry,
    active: &mut BTreeSet<PathBuf>,
    diags: &mut Vec<Diagnostic>,
) -> Result<(), PlimsollError> {
    let Some((meta, ev_perms)) = verify_foreign_receipt(
        target_canon,
        imp,
        display,
        ws_canon,
        consumer_overflow,
        opts.attestations_path.as_deref(),
        diags,
    )?
    else {
        return Ok(());
    };
    let prev_diags = diags.len();
    let effective_ceiling = check_import_capabilities(ceiling, &ev_perms, imp, display, diags);
    if diags.len() > prev_diags {
        return Ok(());
    }
    let effective_ceiling =
        check_import_capabilities(&effective_ceiling, &meta.permissions, imp, display, diags);
    if diags.len() > prev_diags {
        return Ok(());
    }
    active.insert(target_canon.to_path_buf());
    verify_imports_recursive(
        target_canon,
        &meta.imports,
        owner_kind,
        &effective_ceiling,
        consumer_overflow,
        target_display,
        ws_canon,
        opts,
        registry,
        active,
        diags,
    )?;
    active.remove(target_canon);
    Ok(())
}

fn resolve_import_target_path(
    owner_dir: &Path,
    imp: &SpecImport,
    display: &str,
    ws_canon: &Path,
    active: &BTreeSet<PathBuf>,
    registry: &VerifiedRegistry,
    diags: &mut Vec<Diagnostic>,
) -> Result<Option<PathBuf>, PlimsollError> {
    if !is_safe_relative_path(&imp.path, true) {
        diags.push(
            Diagnostic::error("dependencies", format!("unsafe import path '{}'", imp.path))
                .with_spec(display)
                .with_line(imp.line),
        );
        return Ok(None);
    }
    let candidate = owner_dir.join(&imp.path);
    if !candidate.is_file() {
        diags.push(
            Diagnostic::error(
                "dependencies",
                format!("imported specification '{}' does not exist", imp.path),
            )
            .with_spec(display)
            .with_line(imp.line),
        );
        return Ok(None);
    }
    let target_canon = std::fs::canonicalize(&candidate)?;
    if !target_canon.starts_with(ws_canon) {
        diags.push(
            Diagnostic::error(
                "dependencies",
                format!(
                    "import path '{}' escapes workspace root '{}' (fail-closed)",
                    imp.path,
                    ws_canon.display()
                ),
            )
            .with_spec(display)
            .with_line(imp.line),
        );
        return Ok(None);
    }
    if active.contains(&target_canon) || registry.in_progress.contains(&target_canon) {
        diags.push(
            Diagnostic::error(
                "dependencies",
                format!("cyclic '## Imports' dependency involving '{}'", imp.path),
            )
            .with_spec(display)
            .with_line(imp.line),
        );
        return Ok(None);
    }
    Ok(Some(target_canon))
}

fn check_import_capabilities(
    consumer: &SpecPermissions,
    imported: &SpecPermissions,
    imp: &SpecImport,
    display: &str,
    diags: &mut Vec<Diagnostic>,
) -> SpecPermissions {
    let ctx = CeilingContext {
        stage: "dependencies",
        subject: "imported specification",
        display,
        target: None,
        line: imp.line,
    };
    if imp.allow.is_empty() {
        return check_within_ceiling(consumer, display, imported, &imp.path, &ctx, diags);
    }

    let attenuated = SpecPermissions {
        mode: PermissionMode::Only,
        capabilities: imp.allow.clone(),
        denied: imported.denied.clone(),
    };
    let allow_label = format!("{} (allow: ...)", imp.path);
    let narrowed_consumer =
        check_within_ceiling(consumer, display, &attenuated, &allow_label, &ctx, diags);
    // Rust has no runtime capability attenuation at module import boundaries, so the imported
    // spec's own declared permissions must also fit within the narrowed `(allow: ...)` ceiling.
    check_within_ceiling(
        &narrowed_consumer,
        &allow_label,
        imported,
        &imp.path,
        &ctx,
        diags,
    )
}

fn resolve_workspace_root(spec_path: &Path) -> PathBuf {
    let start_dir = spec_path.parent().unwrap_or_else(|| Path::new("."));
    if let Some(ws) = find_workspace_root(start_dir) {
        return ws;
    }
    if let Some(crate_root) = find_crate_root(spec_path) {
        return crate_root;
    }
    start_dir.to_path_buf()
}
