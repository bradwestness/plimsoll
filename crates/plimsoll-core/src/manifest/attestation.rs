//! Cross-profile `## Imports` attestation receipt verification (`SPEC.md` §10.4, `ORACLE.md` §1.3).

use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::Value;

use crate::manifest::digests::{ForeignSpecMeta, parse_foreign_spec_meta, verify_content_digest};
use crate::manifest::evidence_check::validate_receipt_evidence;
use crate::spec::evidence::is_valid_profile_id;
use crate::spec::{Diagnostic, OverflowMode, Severity, SpecImport, SpecPermissions, VerifyReport};
use crate::{PlimsollError, REPORT_SCHEMA_VERSION};

#[derive(Debug, Deserialize)]
struct AttestationEnvelope {
    spec: String,
    report: VerifyReport,
}

/// Validates a cross-profile foreign import receipt from `--attestations` or `<spec>.verified.json`.
///
/// Returns `Ok(Some((ForeignSpecMeta, effective_permissions)))` if receipt validation passed, or
/// `Ok(None)` after recording a `stage = "dependencies"` diagnostic on any failure.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_foreign_receipt(
    target_canon: &Path,
    imp: &SpecImport,
    display: &str,
    ws_canon: &Path,
    consumer_overflow: OverflowMode,
    attestations_path: Option<&Path>,
    diags: &mut Vec<Diagnostic>,
) -> Result<Option<(ForeignSpecMeta, SpecPermissions)>, PlimsollError> {
    let raw_bytes = std::fs::read(target_canon)?;
    let text = String::from_utf8(raw_bytes.clone()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("imported specification '{}' is not valid UTF-8", imp.path),
        )
    })?;

    let expected_prefix = expected_profile_prefix(target_canon);
    let receipt = match locate_receipt(target_canon, ws_canon, attestations_path) {
        Ok(Some(found)) => found,
        Ok(None) => {
            diags.push(
                Diagnostic::error(
                    "dependencies",
                    format!(
                        "cross-profile import '{}' cannot be verified without a valid verification receipt (checked sibling '<spec>.verified.json' and --attestations; fail-closed)",
                        imp.path
                    ),
                )
                .with_spec(display)
                .with_line(imp.line),
            );
            return Ok(None);
        }
        Err(msg) => {
            diags.push(
                Diagnostic::error(
                    "dependencies",
                    format!("cross-profile import '{}' receipt error: {msg}", imp.path),
                )
                .with_spec(display)
                .with_line(imp.line),
            );
            return Ok(None);
        }
    };

    let ev_perms = match validate_receipt_report(
        &receipt.report,
        &receipt.base_dir,
        target_canon,
        &raw_bytes,
        ws_canon,
        expected_prefix,
        consumer_overflow,
    ) {
        Ok(p) => p,
        Err(msg) => {
            diags.push(
                Diagnostic::error(
                    "dependencies",
                    format!("cross-profile import '{}' rejected: {msg}", imp.path),
                )
                .with_spec(display)
                .with_line(imp.line),
            );
            return Ok(None);
        }
    };

    let meta = match parse_foreign_spec_meta(&text) {
        Ok(m) => m,
        Err(msg) => {
            diags.push(
                Diagnostic::error(
                    "dependencies",
                    format!(
                        "cross-profile import '{}' metadata parse error: {msg}",
                        imp.path
                    ),
                )
                .with_spec(display)
                .with_line(imp.line),
            );
            return Ok(None);
        }
    };

    Ok(Some((meta, ev_perms)))
}

struct LocatedReceipt {
    report: VerifyReport,
    base_dir: PathBuf,
}

fn locate_receipt(
    target_canon: &Path,
    ws_canon: &Path,
    attestations_path: Option<&Path>,
) -> Result<Option<LocatedReceipt>, String> {
    if let Some(att_path) = attestations_path {
        let content = std::fs::read_to_string(att_path).map_err(|e| {
            format!(
                "failed to read attestations file '{}': {e}",
                att_path.display()
            )
        })?;
        let base_dir = att_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let value: Value = serde_json::from_str(&content).map_err(|e| {
            format!(
                "invalid JSON in attestations file '{}': {e}",
                att_path.display()
            )
        })?;
        if let Some(report) = extract_matching_report(&value, &base_dir, target_canon, ws_canon)? {
            return Ok(Some(LocatedReceipt { report, base_dir }));
        }
    }

    let sidecar = sidecar_path_for(target_canon);
    if sidecar.is_file() {
        let content = std::fs::read_to_string(&sidecar)
            .map_err(|e| format!("failed to read sidecar '{}': {e}", sidecar.display()))?;
        let report: VerifyReport = serde_json::from_str(&content)
            .map_err(|e| format!("invalid JSON in sidecar '{}': {e}", sidecar.display()))?;
        let base_dir = target_canon
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let matched =
            find_report_for_target(&report, &base_dir, target_canon, ws_canon).unwrap_or(report);
        return Ok(Some(LocatedReceipt {
            report: matched,
            base_dir,
        }));
    }

    Ok(None)
}

fn sidecar_path_for(spec_path: &Path) -> PathBuf {
    let mut os = spec_path.as_os_str().to_os_string();
    os.push(".verified.json");
    PathBuf::from(os)
}

fn extract_matching_report(
    value: &Value,
    base_dir: &Path,
    target_canon: &Path,
    ws_canon: &Path,
) -> Result<Option<VerifyReport>, String> {
    if let Some(arr) = value.as_array() {
        for item in arr {
            if item.get("spec").is_some() && item.get("report").is_some() {
                let env: AttestationEnvelope = serde_json::from_value(item.clone())
                    .map_err(|e| format!("invalid attestation entry: {e}"))?;
                if path_key_matches(&env.spec, base_dir, target_canon, ws_canon) {
                    return Ok(Some(env.report));
                }
            } else {
                let rep: VerifyReport = serde_json::from_value(item.clone())
                    .map_err(|e| format!("invalid VerifyReport in attestations array: {e}"))?;
                if let Some(matched) =
                    find_report_for_target(&rep, base_dir, target_canon, ws_canon)
                {
                    return Ok(Some(matched));
                }
            }
        }
        return Ok(None);
    }

    let rep: VerifyReport = serde_json::from_value(value.clone())
        .map_err(|e| format!("invalid VerifyReport in attestations file: {e}"))?;
    Ok(find_report_for_target(
        &rep,
        base_dir,
        target_canon,
        ws_canon,
    ))
}

fn find_report_for_target(
    report: &VerifyReport,
    base_dir: &Path,
    target_canon: &Path,
    ws_canon: &Path,
) -> Option<VerifyReport> {
    if let Some(evidence) = &report.evidence
        && evidence
            .iter()
            .any(|ev| path_key_matches(&ev.spec, base_dir, target_canon, ws_canon))
    {
        return Some(report.clone());
    }
    if let Some(digests) = &report.digests
        && digests
            .keys()
            .any(|k| path_key_matches(k, base_dir, target_canon, ws_canon))
    {
        return Some(report.clone());
    }
    if let Some(children) = &report.reports {
        for child in children {
            if let Some(found) = find_report_for_target(child, base_dir, target_canon, ws_canon) {
                if !report.passed {
                    let mut failed = found;
                    failed.passed = false;
                    return Some(failed);
                }
                return Some(found);
            }
        }
    }
    None
}

fn validate_receipt_report(
    report: &VerifyReport,
    base_dir: &Path,
    target_canon: &Path,
    raw_bytes: &[u8],
    ws_canon: &Path,
    expected_profile_prefix: Option<&str>,
    consumer_overflow: OverflowMode,
) -> Result<SpecPermissions, String> {
    if !matches!(
        report.schema_version.as_str(),
        REPORT_SCHEMA_VERSION | "verifiedmark-report/0.4" | "verifiedmark-report/0.3"
    ) {
        return Err(format!(
            "unsupported receipt schema_version '{}' (expected '{REPORT_SCHEMA_VERSION}', 'verifiedmark-report/0.4', or 'verifiedmark-report/0.3')",
            report.schema_version
        ));
    }
    report
        .validate()
        .map_err(|e| format!("invalid receipt report: {e}"))?;
    if !report.passed
        || report
            .diagnostics
            .iter()
            .any(|d| d.severity == Severity::Error)
    {
        return Err("receipt indicates verification did not pass (passed != true)".into());
    }
    if !is_valid_profile_id(&report.profile) {
        return Err(format!(
            "missing or invalid receipt profile ID '{}'",
            report.profile
        ));
    }
    if let Some(prefix) = expected_profile_prefix
        && !report.profile.starts_with("verifiedmark-core/")
        && !report.profile.starts_with(prefix)
    {
        return Err(format!(
            "receipt profile '{}' does not match expected profile '{prefix}*' for '{}'",
            report.profile,
            target_canon
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
        ));
    }

    let ev_perms = validate_receipt_evidence(
        report,
        base_dir,
        target_canon,
        raw_bytes,
        ws_canon,
        expected_profile_prefix,
        consumer_overflow,
    )?;

    if let Some(digests) = &report.digests {
        for (k, digest_val) in digests {
            if path_key_matches(k, base_dir, target_canon, ws_canon)
                && !verify_content_digest(raw_bytes, digest_val)?
            {
                return Err(format!(
                    "stale receipt: spec content digest mismatch (expected '{digest_val}')"
                ));
            }
        }
    }

    // Also verify optional `extensions.artifact_digests` if attested by an orchestrator.
    if let Some(ext) = &report.extensions
        && let Some(Value::Object(artifacts)) = ext.get("artifact_digests")
    {
        let spec_dir = target_canon.parent().unwrap_or(base_dir);
        for (rel_name, digest_val) in artifacts {
            if !crate::spec::syntax::is_safe_relative_path(rel_name, false) {
                return Err(format!("unsafe artifact_digests path '{rel_name}'"));
            }
            let Some(expected_digest) = digest_val.as_str() else {
                return Err(format!(
                    "invalid artifact_digests entry for '{rel_name}': expected string digest"
                ));
            };
            let candidate = if spec_dir.join(rel_name).is_file() {
                spec_dir.join(rel_name)
            } else {
                base_dir.join(rel_name)
            };
            let art_bytes = std::fs::read(&candidate)
                .map_err(|e| format!("attested artifact '{rel_name}' could not be read: {e}"))?;
            if !verify_content_digest(&art_bytes, expected_digest)? {
                return Err(format!(
                    "artifact digest mismatch for '{rel_name}' (expected '{expected_digest}')"
                ));
            }
        }
    }

    Ok(ev_perms)
}

pub(crate) fn path_key_matches(
    key: &str,
    base_dir: &Path,
    target_canon: &Path,
    ws_canon: &Path,
) -> bool {
    let key_path = Path::new(key);
    if key_path.is_absolute() {
        return std::fs::canonicalize(key_path).is_ok_and(|p| p == target_canon);
    }
    for root in [base_dir, ws_canon] {
        if let Ok(canon) = std::fs::canonicalize(root.join(key_path))
            && canon == target_canon
        {
            return true;
        }
    }
    if let Some(target_dir) = target_canon.parent()
        && let Ok(canon) = std::fs::canonicalize(target_dir.join(key_path))
        && canon == target_canon
    {
        return true;
    }
    false
}

fn expected_profile_prefix(path: &Path) -> Option<&'static str> {
    let name = path.file_name()?.to_str()?;
    if name.ends_with(".cs.v.md") {
        Some("verifiedmark-dotnet/")
    } else if name.ends_with(".wasm.v.md") || name.ends_with(".trn.v.md") {
        Some("verifiedmark-wasm/")
    } else if name.ends_with(".py.v.md") {
        Some("verifiedmark-python/")
    } else if name.ends_with(".go.v.md") {
        Some("verifiedmark-go/")
    } else if name.ends_with(".ts.v.md") || name.ends_with(".js.v.md") {
        Some("verifiedmark-ts/")
    } else if name.ends_with(".rs.v.md") {
        Some("verifiedmark-rust/")
    } else {
        None
    }
}
