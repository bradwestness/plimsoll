//! Core `v0.3` structured `evidence[]` validation for cross-profile `## Imports` receipts.

use std::path::{Path, PathBuf};

use crate::CORE_ID;
use crate::manifest::attestation::path_key_matches;
use crate::manifest::digests::verify_content_digest;
use crate::spec::evidence::is_valid_profile_id;
use crate::spec::syntax::is_safe_relative_path;
use crate::spec::{OverflowMode, SpecPermissions, VerificationEvidence, VerifyReport};

/// Validates `report.evidence[]` for `target_canon` under Core `v0.3` §10.4 rules and returns
/// the attested effective permissions for monotonic ceiling checking.
pub(crate) fn validate_receipt_evidence(
    report: &VerifyReport,
    base_dir: &Path,
    target_canon: &Path,
    raw_bytes: &[u8],
    ws_canon: &Path,
    expected_profile_prefix: Option<&str>,
    consumer_overflow: OverflowMode,
) -> Result<SpecPermissions, String> {
    let Some(evidence) = &report.evidence else {
        return Err("receipt is missing 'evidence' array (required by Core v0.3 §10.4)".into());
    };
    let matching: Vec<&VerificationEvidence> = evidence
        .iter()
        .filter(|ev| path_key_matches(&ev.spec, base_dir, target_canon, ws_canon))
        .collect();
    if matching.is_empty() {
        return Err("receipt 'evidence' does not include an entry for the imported spec".into());
    }
    if matching.len() > 1 {
        return Err(
            "receipt 'evidence' contains ambiguous duplicate entries for the imported spec".into(),
        );
    }
    let ev = matching[0];

    if !ev.eligible {
        return Err("evidence is not eligible for federation trust (eligible != true)".into());
    }
    if !matches!(
        ev.core.as_str(),
        CORE_ID | "verifiedmark-core/0.4" | "verifiedmark-core/0.3"
    ) {
        return Err(format!(
            "evidence core '{}' does not match required '{CORE_ID}' (or 'verifiedmark-core/0.4' / 'verifiedmark-core/0.3')",
            ev.core
        ));
    }
    if !is_valid_profile_id(&ev.profile) {
        return Err(format!("invalid evidence profile ID '{}'", ev.profile));
    }
    if let Some(prefix) = expected_profile_prefix
        && !ev.profile.starts_with(prefix)
    {
        return Err(format!(
            "evidence profile '{}' does not match expected profile '{prefix}*'",
            ev.profile
        ));
    }
    if !report.profile.is_empty()
        && !report.profile.starts_with("verifiedmark-core/")
        && ev.profile != report.profile
    {
        return Err(format!(
            "evidence profile '{}' does not match report profile '{}'",
            ev.profile, report.profile
        ));
    }
    if !verify_content_digest(raw_bytes, &ev.spec_digest)? {
        return Err(format!(
            "stale evidence: spec_digest mismatch (expected '{}')",
            ev.spec_digest
        ));
    }
    if ev.effective_policy.overflow != consumer_overflow {
        return Err(format!(
            "policy mismatch: evidence effective_policy.overflow '{:?}' is incompatible with consumer overflow '{:?}'",
            ev.effective_policy.overflow, consumer_overflow
        ));
    }

    let spec_dir = target_canon.parent().unwrap_or(base_dir);
    for (rel_path, expected_digest) in &ev.checked_inputs {
        let resolved =
            resolve_confined_input(rel_path, spec_dir, base_dir, ws_canon, "checked_inputs")?;
        let bytes = std::fs::read(&resolved)
            .map_err(|e| format!("checked_inputs file '{rel_path}' could not be read: {e}"))?;
        if !verify_content_digest(&bytes, expected_digest)? {
            return Err(format!(
                "stale evidence: checked_inputs digest mismatch for '{rel_path}' (expected '{expected_digest}')"
            ));
        }
    }

    if let Some(art) = &ev.artifact {
        let resolved = resolve_confined_input(&art.path, spec_dir, base_dir, ws_canon, "artifact")?;
        let art_bytes = std::fs::read(&resolved)
            .map_err(|e| format!("attested artifact '{}' could not be read: {e}", art.path))?;
        if !verify_content_digest(&art_bytes, &art.digest)? {
            return Err(format!(
                "artifact digest mismatch for '{}' (expected '{}')",
                art.path, art.digest
            ));
        }
    }

    Ok(SpecPermissions::from(&ev.effective_policy.permissions))
}

fn resolve_confined_input(
    rel_path: &str,
    spec_dir: &Path,
    base_dir: &Path,
    ws_canon: &Path,
    kind: &str,
) -> Result<PathBuf, String> {
    if !is_safe_relative_path(rel_path, true) {
        return Err(format!("unsafe {kind} path '{rel_path}'"));
    }
    for root in [spec_dir, base_dir, ws_canon] {
        let cand = root.join(rel_path);
        if cand.is_file() {
            let canon = std::fs::canonicalize(&cand)
                .map_err(|e| format!("failed to canonicalize {kind} '{rel_path}': {e}"))?;
            if !canon.starts_with(ws_canon) {
                return Err(format!(
                    "{kind} path '{rel_path}' escapes workspace root (fail-closed)"
                ));
            }
            return Ok(canon);
        }
    }
    Err(format!("attested {kind} file '{rel_path}' does not exist"))
}
