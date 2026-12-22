//! Document-wide invariants that apply after parsing all sections.

use super::SpecParser;
use crate::spec::{
    DocumentKind, body::BodyState, core03_syntax::fuzz_has_distinct_endpoints,
    core05_syntax::validate_core05_document,
};

impl SpecParser {
    pub(super) fn finalize(&mut self) {
        if self.h1_count == 0 || self.name.is_empty() {
            self.err("missing top-level '# <name>' heading", Some(1), None);
        }
        if self.doc_kinds_seen > 1 {
            self.err(
                "document must contain at most one of '## Behavior', '## Interface', or '## Tests'",
                None,
                None,
            );
        }
        let kind = self.doc_kind;
        if self.implements_line.is_some() && kind != Some(DocumentKind::Behavior) {
            self.err(
                "'## Implements' is only allowed on '## Behavior' documents",
                self.implements_line,
                None,
            );
        }
        let bad_bind = !matches!(kind, None | Some(DocumentKind::Behavior));
        if self.seen_h2.contains("bindings") && bad_bind {
            let line = self.bindings.first().map(|b| b.line);
            self.err("'## Bindings' not allowed on Interface/Tests", line, None);
        }
        let missing_expect = self.has_expect_section && self.expect_stage.is_none();
        if missing_expect
            && !self
                .diagnostics
                .iter()
                .any(|d| d.message.contains("Expect Failure"))
        {
            self.err(
                "'## Expect Failure' requires '- Stage: `<stage>`'",
                None,
                None,
            );
        }
        let mut single_run_errs = Vec::new();
        for f in &self.functions {
            for fz in &f.fuzz {
                if fz.runs == 1 && fuzz_has_distinct_endpoints(fz, &self.constants) {
                    single_run_errs.push((f.line, f.name.clone()));
                }
            }
        }
        for (line, name) in single_run_errs {
            self.err(
                "a varying Fuzz range requires at least two runs",
                Some(line),
                Some(&name),
            );
        }
        for (msg, line, name) in BodyState::validate_functions(&self.functions) {
            self.err(msg, Some(line), Some(&name));
        }
        let core05_errs = validate_core05_document(
            self.doc_kind,
            &self.functions,
            &self.invariants,
            &self.state_machines,
            &self.sequences,
            &self.constants,
        );
        for (msg, line, target) in core05_errs {
            self.err(msg, Some(line), target.as_deref());
        }
    }
}
