//! Structured Core `v0.3` federation evidence types and validation (`SPEC.md` §10.4, `ORACLE.md` §1.3).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::spec::model::{OverflowMode, PermissionMode, SpecPermissions};

/// Resolved effective permissions active when verifying a subject (`effective_policy.permissions`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectivePermissions {
    /// Permission directive mode (`only`, `allow`, `deny`, `unspecified`).
    pub mode: PermissionMode,
    /// Allowed capability tokens.
    pub capabilities: Vec<String>,
    /// Explicitly denied capability tokens (omitted when empty).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied: Vec<String>,
}

impl From<&SpecPermissions> for EffectivePermissions {
    fn from(perms: &SpecPermissions) -> Self {
        Self {
            mode: perms.mode,
            capabilities: perms.capabilities.clone(),
            denied: perms.denied.clone(),
        }
    }
}

impl From<&EffectivePermissions> for SpecPermissions {
    fn from(perms: &EffectivePermissions) -> Self {
        Self {
            mode: perms.mode,
            capabilities: perms.capabilities.clone(),
            denied: perms.denied.clone(),
        }
    }
}

/// Resolved effective permissions and limits active when verifying a subject (`verify-report.v0.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectivePolicy {
    /// Resolved effective capability permissions.
    pub permissions: EffectivePermissions,
    /// Resolved arithmetic overflow proof mode (`unbounded`, `checked`, `bv`).
    pub overflow: OverflowMode,
    /// Optional resolved profile limit directives (e.g. `Panic`, `Pointer width`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<BTreeMap<String, String>>,
}

/// Executable artifact identity and profile ABI mapping for cross-profile linking (`SPEC.md` §10.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactBinding {
    /// Workspace-relative artifact path (e.g. `native.wasm`).
    pub path: String,
    /// Prefixed lowercase hex content digest (`sha256:<64 hex>` or `blake3:<64 hex>`).
    pub digest: String,
    /// Profile ABI identifier (e.g. `wasm-core-v1`).
    pub abi: String,
}

/// Per-subject verification evidence record for Core `v0.3` federation (`SPEC.md` §10.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationEvidence {
    /// Workspace-relative specification path.
    pub spec: String,
    /// Prefixed lowercase hex content digest of the verified specification.
    pub spec_digest: String,
    /// VerifiedMark Core identifier (e.g. `"verifiedmark-core/0.3"`).
    pub core: String,
    /// VerifiedMark Profile identifier (e.g. `"verifiedmark-rust/0.3"`).
    pub profile: String,
    /// Effective permissions and limits active during verification.
    pub effective_policy: EffectivePolicy,
    /// Map of workspace-relative checked implementation, manifest, or dependency input paths to digests.
    pub checked_inputs: BTreeMap<String, String>,
    /// Optional linked executable artifact identity and ABI binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact: Option<ArtifactBinding>,
    /// `true` iff full mandatory verification succeeded and the record is eligible for federation trust.
    pub eligible: bool,
}

/// Returns `true` if `value` matches `^(sha256|blake3):[0-9a-f]{64}$`.
pub(crate) fn is_valid_content_digest(value: &str) -> bool {
    let hex = value
        .strip_prefix("sha256:")
        .or_else(|| value.strip_prefix("blake3:"));
    hex.is_some_and(|h| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// Returns `true` if `value` matches `^verifiedmark-core/[0-9]+\.[0-9]+$`.
pub(crate) fn is_valid_core_id(value: &str) -> bool {
    let Some(ver) = value.strip_prefix("verifiedmark-core/") else {
        return false;
    };
    is_major_minor(ver)
}

/// Returns `true` if `value` matches `^verifiedmark-[a-z0-9-]+/[0-9]+\.[0-9]+$`.
pub(crate) fn is_valid_profile_id(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("verifiedmark-") else {
        return false;
    };
    let Some((name, ver)) = rest.split_once('/') else {
        return false;
    };
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && is_major_minor(ver)
}

fn is_major_minor(ver: &str) -> bool {
    let Some((maj, min)) = ver.split_once('.') else {
        return false;
    };
    !maj.is_empty()
        && !min.is_empty()
        && maj.bytes().all(|b| b.is_ascii_digit())
        && min.bytes().all(|b| b.is_ascii_digit())
}

/// Validates every item in `VerifyReport::evidence` against `verify-report.v0.3.schema.json`.
pub(crate) fn validate_evidence_list(evidence: &[VerificationEvidence]) -> Result<(), String> {
    for (idx, item) in evidence.iter().enumerate() {
        let prefix = format!("evidence[{idx}]");
        if item.spec.is_empty() {
            return Err(format!("{prefix}.spec must be a non-empty string"));
        }
        if !is_valid_content_digest(&item.spec_digest) {
            return Err(format!(
                "{prefix}.spec_digest must match 'sha256:<64 hex>' or 'blake3:<64 hex>'"
            ));
        }
        if !is_valid_core_id(&item.core) {
            return Err(format!(
                "{prefix}.core '{}' must match 'verifiedmark-core/<major>.<minor>'",
                item.core
            ));
        }
        if !is_valid_profile_id(&item.profile) {
            return Err(format!(
                "{prefix}.profile '{}' must match 'verifiedmark-<profile>/<major>.<minor>'",
                item.profile
            ));
        }
        if item
            .effective_policy
            .permissions
            .capabilities
            .iter()
            .any(String::is_empty)
        {
            return Err(format!(
                "{prefix}.effective_policy.permissions.capabilities entries must be non-empty"
            ));
        }
        if item
            .effective_policy
            .permissions
            .denied
            .iter()
            .any(String::is_empty)
        {
            return Err(format!(
                "{prefix}.effective_policy.permissions.denied entries must be non-empty"
            ));
        }
        for (path, digest) in &item.checked_inputs {
            if path.is_empty() {
                return Err(format!(
                    "{prefix}.checked_inputs keys must be non-empty strings"
                ));
            }
            if !is_valid_content_digest(digest) {
                return Err(format!(
                    "{prefix}.checked_inputs['{path}'] must match 'sha256:<64 hex>' or 'blake3:<64 hex>'"
                ));
            }
        }
        if let Some(art) = &item.artifact {
            if art.path.is_empty() {
                return Err(format!("{prefix}.artifact.path must be non-empty"));
            }
            if !is_valid_content_digest(&art.digest) {
                return Err(format!(
                    "{prefix}.artifact.digest must match 'sha256:<64 hex>' or 'blake3:<64 hex>'"
                ));
            }
            if art.abi.is_empty() {
                return Err(format!("{prefix}.artifact.abi must be non-empty"));
            }
        }
    }
    Ok(())
}

/// Validates a `VerifyReport::digests` map (`sha256:` or `blake3:` 64-hex digests).
pub(crate) fn validate_digests(digests: &BTreeMap<String, String>) -> Result<(), String> {
    for (path, digest) in digests {
        if path.is_empty() {
            return Err("digests keys must be non-empty strings".into());
        }
        if !is_valid_content_digest(digest) {
            return Err(format!(
                "digests['{path}'] must match 'sha256:<64 hex>' or 'blake3:<64 hex>'"
            ));
        }
    }
    Ok(())
}

/// Validates a single `VerifyReport` diagnostic against `ORACLE.md` §1.3 rules.
pub(crate) fn validate_diagnostic(d: &crate::spec::report::Diagnostic) -> Result<(), String> {
    if !crate::spec::report::is_valid_diagnostic_stage(&d.stage) {
        return Err(format!("invalid diagnostic stage '{}'", d.stage));
    }
    if d.message.is_empty() {
        return Err("diagnostic message must be non-empty".into());
    }
    for (name, val) in [
        ("line", d.line),
        ("column", d.column),
        ("end_line", d.end_line),
        ("end_column", d.end_column),
    ] {
        if val == Some(0) {
            return Err(format!("diagnostic {name} must be >= 1"));
        }
    }
    if let (Some(line), Some(end_line)) = (d.line, d.end_line)
        && end_line < line
    {
        return Err(format!(
            "diagnostic end_line ({end_line}) must be >= line ({line})"
        ));
    }
    if let Some(w) = &d.witness
        && let Some(kind) = &w.kind
        && !crate::spec::report::VALID_WITNESS_KINDS.contains(&kind.as_str())
    {
        return Err(format!("invalid witness.kind '{kind}'"));
    }
    Ok(())
}
