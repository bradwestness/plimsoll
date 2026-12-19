//! Per-subject `verifiedmark-report/0.3` federation evidence construction (`SPEC.md` §10.4).

use std::collections::BTreeMap;
use std::path::Path;

use crate::manifest::compose::discover_ancestor_manifests;
use crate::manifest::digests::{relative_digest_key, sha256_prefixed};
use crate::manifest::is_crate_manifest;
use crate::pipeline::{RunCounters, VerifyOptions};
use crate::spec::{
    Diagnostic, DocumentKind, EffectivePermissions, EffectivePolicy, PanicMode, PointerWidth,
    Severity, SpecDocument, VerificationEvidence,
};
use crate::{CORE_ID, PROFILE_ID};

/// Builds a `VerificationEvidence` record for a verified specification subject.
pub(crate) fn build_subject_evidence(
    spec_path: &Path,
    raw_bytes: &[u8],
    spec: &SpecDocument,
    impl_path: Option<&Path>,
    opts: &VerifyOptions,
) -> VerificationEvidence {
    let mut limits = spec.limits.directives.clone();
    limits.insert(
        "Panic".to_string(),
        match spec.limits.panic {
            PanicMode::Forbid => "forbid",
            PanicMode::Allow => "allow",
        }
        .to_string(),
    );
    limits.insert(
        "Pointer width".to_string(),
        match spec.limits.pointer_width {
            PointerWidth::Bits64 => "64",
            PointerWidth::Bits32 => "32",
            PointerWidth::Portable => "portable",
        }
        .to_string(),
    );

    let effective_policy = EffectivePolicy {
        permissions: EffectivePermissions::from(&spec.permissions),
        overflow: spec.limits.overflow,
        limits: Some(limits),
    };

    let checked_inputs = collect_checked_inputs(spec_path, spec, impl_path);
    let eligible =
        !opts.check_only && opts.function_filter.is_none() && spec.expect_failure.is_none();

    VerificationEvidence {
        spec: relative_digest_key(spec_path),
        spec_digest: sha256_prefixed(raw_bytes),
        core: CORE_ID.to_string(),
        profile: PROFILE_ID.to_string(),
        effective_policy,
        checked_inputs,
        artifact: None,
        eligible,
    }
}

/// Records `digests` and `evidence` when the current spec produced zero error diagnostics.
pub(crate) fn record_evidence_if_ok(
    spec_path: &Path,
    raw_bytes: &[u8],
    spec: Option<&SpecDocument>,
    impl_path: Option<&Path>,
    opts: &VerifyOptions,
    new_diags: &[Diagnostic],
    counters: &mut RunCounters,
) {
    if new_diags.iter().any(|d| d.severity == Severity::Error) {
        return;
    }
    counters
        .digests
        .insert(relative_digest_key(spec_path), sha256_prefixed(raw_bytes));
    if let Some(doc) = spec {
        counters.evidence.push(build_subject_evidence(
            spec_path, raw_bytes, doc, impl_path, opts,
        ));
    }
}

fn collect_checked_inputs(
    spec_path: &Path,
    spec: &SpecDocument,
    impl_path: Option<&Path>,
) -> BTreeMap<String, String> {
    let mut inputs = BTreeMap::new();
    if matches!(
        spec.document_kind,
        DocumentKind::Behavior | DocumentKind::Tests
    ) && let Some(p) = impl_path
        && p.is_file()
        && let Ok(bytes) = std::fs::read(p)
    {
        inputs.insert(relative_digest_key(p), sha256_prefixed(&bytes));
    }
    for anc in discover_ancestor_manifests(spec_path) {
        if anc.is_file()
            && let Ok(bytes) = std::fs::read(&anc)
        {
            inputs.insert(relative_digest_key(&anc), sha256_prefixed(&bytes));
        }
    }
    if is_crate_manifest(spec_path)
        && let Some(dir) = spec_path.parent()
    {
        for name in ["Cargo.toml", "Cargo.lock"] {
            let cand = dir.join(name);
            if cand.is_file()
                && let Ok(bytes) = std::fs::read(&cand)
            {
                inputs.insert(relative_digest_key(&cand), sha256_prefixed(&bytes));
            }
        }
    }
    inputs
}
