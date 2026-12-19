//! Capability-ceiling monotonicity checks shared across `## Imports`, `## Bindings`, and `## Topology`.

use crate::manifest::compose::compose_permissions;
use crate::spec::{Diagnostic, PermissionMode, SpecPermissions};

/// Diagnostic metadata for [`check_within_ceiling`].
pub(crate) struct CeilingContext<'a> {
    pub stage: &'a str,
    pub subject: &'a str,
    pub display: &'a str,
    pub target: Option<&'a str>,
    pub line: usize,
}

fn push_ceiling_err(ctx: &CeilingContext<'_>, msg: String, diags: &mut Vec<Diagnostic>) {
    let mut diag = Diagnostic::error(ctx.stage, msg)
        .with_spec(ctx.display)
        .with_line(ctx.line);
    if let Some(target) = ctx.target {
        diag = diag.with_target(target);
    }
    diags.push(diag);
}

/// Checks that `candidate` stays within `ceiling`, rejecting `unsafe` widening, `Unspecified`
/// under a constrained ceiling, `Deny` under `Only`/`Allow`, and weaker `Deny` sets.
pub(crate) fn check_within_ceiling(
    ceiling: &SpecPermissions,
    ceiling_src: &str,
    candidate: &SpecPermissions,
    candidate_src: &str,
    ctx: &CeilingContext<'_>,
    diags: &mut Vec<Diagnostic>,
) -> SpecPermissions {
    if candidate.allows("unsafe") && !ceiling.allows("unsafe") {
        push_ceiling_err(
            ctx,
            format!(
                "{} '{candidate_src}' grants 'unsafe' which is not permitted by '{ceiling_src}'",
                ctx.subject
            ),
            diags,
        );
        return ceiling.clone();
    }
    if ceiling.mode != PermissionMode::Unspecified && candidate.mode == PermissionMode::Unspecified
    {
        push_ceiling_err(
            ctx,
            format!(
                "{} '{candidate_src}' has unspecified '## Permissions' (must declare permissions within '{ceiling_src}' ceiling)",
                ctx.subject
            ),
            diags,
        );
        return ceiling.clone();
    }
    if matches!(ceiling.mode, PermissionMode::Only | PermissionMode::Allow)
        && candidate.mode == PermissionMode::Deny
    {
        push_ceiling_err(
            ctx,
            format!(
                "{} '{candidate_src}' uses '- Deny:' permissions which cannot be confined within '{ceiling_src}' allowlist ceiling",
                ctx.subject
            ),
            diags,
        );
        return ceiling.clone();
    }
    if ceiling.mode == PermissionMode::Deny && candidate.mode == PermissionMode::Deny {
        for cap in &ceiling.denied {
            if candidate.allows(cap) {
                push_ceiling_err(
                    ctx,
                    format!(
                        "{} '{candidate_src}' does not deny capability '{cap}' denied by '{ceiling_src}'",
                        ctx.subject
                    ),
                    diags,
                );
            }
        }
        return compose_permissions(
            ceiling,
            ceiling_src,
            candidate,
            candidate_src,
            &mut Vec::new(),
        );
    }
    let mut perm_diags = Vec::new();
    let merged = compose_permissions(
        ceiling,
        ceiling_src,
        candidate,
        candidate_src,
        &mut perm_diags,
    );
    for mut d in perm_diags {
        d.stage = ctx.stage.to_string();
        d.spec = Some(ctx.display.to_string());
        d.line = Some(ctx.line);
        if let Some(target) = ctx.target {
            d.target = Some(target.to_string());
        }
        diags.push(d);
    }
    merged
}
