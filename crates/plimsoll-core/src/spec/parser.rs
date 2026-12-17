//! State-machine parser for VerifiedMark Core `v0.2` + Rust Profile (`verifiedmark-rust/0.2`).

use std::collections::{BTreeMap, BTreeSet};

use crate::spec::body::{BodyState, FenceOutcome};
use crate::spec::directives::{
    LimitsState, PermissionState, parse_expect_failure_line, parse_implements_bullet,
    parse_import_bullet, parse_limits_line, parse_permissions_line,
};
use crate::spec::model::{
    Diagnostic, DocumentKind, Severity, SpecBinding, SpecConstant, SpecDocument, SpecExpectFailure,
    SpecFunction, SpecImplements, SpecImport, SpecInvariant, SpecSequence, SpecStateMachine,
};
use crate::spec::syntax::{
    detect_fence_open, find_unsafe_at_file_refs, parse_binding_bullet, parse_constant_bullet,
    parse_function_signature, parse_invariant_bullet,
};

const ALLOWED_H2: &[&str] = &[
    "permissions",
    "constants",
    "invariants",
    "limits",
    "implements",
    "imports",
    "bindings",
    "behavior",
    "interface",
    "tests",
    "expect failure",
    "state machine",
    "topology",
    "dependencies",
];

/// Result of parsing a VerifiedMark specification document.
#[derive(Debug, Clone)]
pub struct ParseResult {
    /// Parsed AST when no error diagnostics occurred.
    pub spec: Option<SpecDocument>,
    /// All collected parse diagnostics.
    pub diagnostics: Vec<Diagnostic>,
}

impl ParseResult {
    /// Returns `true` when zero error diagnostics were collected.
    pub fn passed(&self) -> bool {
        !self
            .diagnostics
            .iter()
            .any(|d| d.severity == Severity::Error)
    }
}

/// Parses a `*.rs.v.md` specification document, collecting all structural diagnostics.
pub fn parse_document(text: &str, spec_path: Option<&str>) -> ParseResult {
    let mut parser = SpecParser::new(text, spec_path);
    parser.parse()
}

#[derive(Default)]
struct SpecParser {
    lines: Vec<String>,
    spec_path: Option<String>,
    diagnostics: Vec<Diagnostic>,

    name: String,
    description_lines: Vec<String>,
    h1_count: usize,
    seen_h2: BTreeSet<String>,
    doc_kinds_seen: usize,
    doc_kind: Option<DocumentKind>,

    section: String,
    section_raw: String,
    perms: PermissionState,
    limits: LimitsState,
    body: BodyState,

    constants: Vec<SpecConstant>,
    seen_constants: BTreeSet<String>,
    invariants: Vec<SpecInvariant>,
    implements: Vec<SpecImplements>,
    implements_line: Option<usize>,
    imports: Vec<SpecImport>,
    bindings: Vec<SpecBinding>,
    seen_bindings: BTreeSet<String>,
    functions: Vec<SpecFunction>,
    state_machines: Vec<SpecStateMachine>,
    sequences: Vec<SpecSequence>,
    topology: Option<String>,
    expect_stage: Option<String>,
    expect_contains: Option<String>,
    has_expect_section: bool,
    profile_sections: BTreeMap<String, Vec<String>>,

    cur_seq_label: String,
    cur_seq_seed: Option<u64>,
}

impl SpecParser {
    fn new(text: &str, spec_path: Option<&str>) -> Self {
        let clean = text.strip_prefix('\u{feff}').unwrap_or(text);
        let normalized = clean.replace("\r\n", "\n").replace('\r', "\n");
        Self {
            lines: normalized.split('\n').map(String::from).collect(),
            spec_path: spec_path.map(String::from),
            ..Self::default()
        }
    }

    fn err(&mut self, message: impl Into<String>, line: Option<usize>, target: Option<&str>) {
        let mut diag = Diagnostic::error("parse", message);
        if let Some(path) = &self.spec_path {
            diag = diag.with_spec(path.clone());
        }
        if let Some(t) = target {
            diag = diag.with_target(t);
        }
        if let Some(l) = line {
            diag = diag.with_line(l);
        }
        self.diagnostics.push(diag);
    }

    fn parse(&mut self) -> ParseResult {
        let mut in_fence = false;
        let mut fence_char = '`';
        let mut fence_len = 0usize;
        let mut fence_info = String::new();
        let mut fence_start = 0usize;
        let mut fence_buf: Vec<String> = Vec::new();

        for idx in 0..self.lines.len() {
            let line_no = idx + 1;
            let raw = self.lines[idx].clone();
            let stripped = raw.trim().to_string();

            if in_fence {
                if !stripped.is_empty()
                    && stripped.chars().all(|c| c == fence_char)
                    && stripped.len() >= fence_len
                {
                    let content = fence_buf.join("\n");
                    self.handle_fence_block(&fence_info, &content);
                    in_fence = false;
                    fence_buf.clear();
                } else {
                    fence_buf.push(raw);
                }
                continue;
            }

            if let Some((ch, len, info)) = detect_fence_open(&stripped) {
                fence_char = ch;
                fence_len = len;
                fence_info = info;
                fence_start = line_no;
                in_fence = true;
                fence_buf.clear();
                continue;
            }

            for bad_ref in find_unsafe_at_file_refs(&stripped) {
                self.err(
                    format!("unsafe @file fixture path '{bad_ref}'"),
                    Some(line_no),
                    None,
                );
            }
            self.process_line(&stripped, line_no);
        }

        if in_fence {
            self.err("unclosed fenced code block", Some(fence_start), None);
        }

        self.finalize();
        if self
            .diagnostics
            .iter()
            .any(|d| d.severity == Severity::Error)
        {
            return ParseResult {
                spec: None,
                diagnostics: self.diagnostics.clone(),
            };
        }

        let document_kind = self.doc_kind.unwrap_or(DocumentKind::Manifest);

        let doc = SpecDocument {
            name: self.name.clone(),
            description: self.description_lines.join("\n").trim().to_string(),
            document_kind,
            permissions: self.perms.to_spec(),
            limits: self.limits.to_spec(),
            constants: self.constants.clone(),
            invariants: self.invariants.clone(),
            implements: self.implements.clone(),
            imports: self.imports.clone(),
            bindings: self.bindings.clone(),
            functions: self.functions.clone(),
            state_machines: self.state_machines.clone(),
            sequences: self.sequences.clone(),
            topology: self.topology.clone(),
            expect_failure: self.expect_stage.clone().map(|stage| SpecExpectFailure {
                stage,
                contains: self.expect_contains.clone(),
            }),
            profile_sections: self.profile_sections.clone(),
        };

        ParseResult {
            spec: Some(doc),
            diagnostics: self.diagnostics.clone(),
        }
    }

    fn handle_fence_block(&mut self, info: &str, content: &str) {
        let last_name = self.functions.last().map(|f| f.name.clone());
        match self.body.close_fence(
            &self.section,
            info,
            content,
            self.functions.last_mut(),
            &self.cur_seq_label,
            self.cur_seq_seed,
        ) {
            FenceOutcome::None => {}
            FenceOutcome::StateMachine(mut sm, bind_fn) => {
                if bind_fn {
                    sm.target_method = last_name;
                }
                self.state_machines.push(sm);
            }
            FenceOutcome::Sequence(seq) => self.sequences.push(seq),
            FenceOutcome::Topology(top) => self.topology = Some(top),
        }
    }

    fn process_line(&mut self, stripped: &str, line_no: usize) {
        if let Some(title) = stripped.strip_prefix("# ") {
            self.h1_count += 1;
            if self.h1_count > 1 {
                self.err(
                    "duplicate top-level '# <name>' heading",
                    Some(line_no),
                    None,
                );
            } else {
                self.name = title.trim().to_string();
            }
            self.section = "header".to_string();
            self.body.reset();
            return;
        }
        if let Some(heading) = stripped.strip_prefix("## ") {
            self.handle_h2(heading.trim(), line_no);
            return;
        }
        if let Some(sig) = stripped.strip_prefix("### ")
            && matches!(self.section.as_str(), "behavior" | "interface" | "tests")
        {
            self.handle_h3(sig.trim(), line_no);
            return;
        }
        if let Some(sub) = stripped.strip_prefix("#### ")
            && matches!(self.section.as_str(), "behavior" | "interface" | "tests")
            && let Some(func) = self.functions.last_mut()
        {
            if let Some(msg) = self.body.enter_h4(func, sub.trim()) {
                let target = func.name.clone();
                self.err(msg, Some(line_no), Some(&target));
            }
            return;
        }
        if stripped.is_empty() {
            self.body.in_table = false;
            self.body.expecting_table_sep = false;
            return;
        }
        self.dispatch_line(stripped, line_no);
    }

    fn handle_h2(&mut self, heading: &str, line_no: usize) {
        self.body.reset();
        let low = heading.to_ascii_lowercase();
        let is_multi = low == "sequence" || low.starts_with("sequence:") || low == "state machine";
        if !is_multi {
            if !ALLOWED_H2.contains(&low.as_str()) {
                let hint = if low == "states" {
                    " (removed in v0.2; use '## State Machine')"
                } else {
                    ""
                };
                self.err(
                    format!("unknown H2 section '{heading}'{hint}"),
                    Some(line_no),
                    None,
                );
            } else if !self.seen_h2.insert(low.clone()) {
                self.err(
                    format!("duplicate H2 section '{heading}'"),
                    Some(line_no),
                    None,
                );
            }
        }
        match low.as_str() {
            "implements" => self.implements_line = Some(line_no),
            "behavior" => {
                self.doc_kinds_seen += 1;
                self.doc_kind = Some(DocumentKind::Behavior);
            }
            "interface" => {
                self.doc_kinds_seen += 1;
                self.doc_kind = Some(DocumentKind::Interface);
            }
            "tests" => {
                self.doc_kinds_seen += 1;
                self.doc_kind = Some(DocumentKind::Tests);
            }
            "expect failure" => self.has_expect_section = true,
            _ if low == "sequence" || low.starts_with("sequence:") => {
                self.cur_seq_label = heading
                    .split_once(':')
                    .map(|(_, r)| r.trim().to_string())
                    .unwrap_or_default();
                self.cur_seq_seed = None;
            }
            _ => {}
        }
        self.section = low;
        self.section_raw = heading.to_string();
    }

    fn handle_h3(&mut self, sig: &str, line_no: usize) {
        self.body.reset();
        let Some((fn_name, parameters, return_type, errs)) = parse_function_signature(sig) else {
            self.err(
                format!("malformed function signature '{sig}'"),
                Some(line_no),
                None,
            );
            return;
        };
        for msg in errs {
            self.err(msg, Some(line_no), Some(&fn_name));
        }
        self.functions.push(SpecFunction {
            name: fn_name,
            parameters,
            return_type,
            line: line_no,
            contracts: Vec::new(),
            examples: None,
            cases: Vec::new(),
            scenarios: Vec::new(),
            fuzz: Vec::new(),
            simulate: Vec::new(),
        });
    }

    fn dispatch_line(&mut self, stripped: &str, line_no: usize) {
        match self.section.as_str() {
            "header" => self.description_lines.push(stripped.to_string()),
            "permissions" => {
                if let Err(msg) = parse_permissions_line(&mut self.perms, stripped) {
                    self.err(msg, Some(line_no), None);
                }
            }
            "constants" if stripped.starts_with("- ") => {
                match parse_constant_bullet(stripped, line_no) {
                    Ok(c) if !self.seen_constants.insert(c.name.clone()) => {
                        self.err(
                            format!("duplicate constant '{}'", c.name),
                            Some(line_no),
                            None,
                        );
                    }
                    Ok(c) => self.constants.push(c),
                    Err(msg) => self.err(msg, Some(line_no), None),
                }
            }
            "invariants" if stripped.starts_with("- ") => {
                match parse_invariant_bullet(stripped, line_no) {
                    Ok(inv) => self.invariants.push(inv),
                    Err(msg) => self.err(msg, Some(line_no), None),
                }
            }
            "limits" => {
                if let Err(msg) = parse_limits_line(&mut self.limits, stripped) {
                    self.err(msg, Some(line_no), None);
                }
            }
            "implements" if stripped.starts_with("- ") => {
                match parse_implements_bullet(stripped, line_no) {
                    Ok(item) => self.implements.push(item),
                    Err(msg) => self.err(msg, Some(line_no), None),
                }
            }
            "imports" if stripped.starts_with("- ") => {
                match parse_import_bullet(stripped, line_no) {
                    Ok(item) => self.imports.push(item),
                    Err(msg) => self.err(msg, Some(line_no), None),
                }
            }
            "bindings" if stripped.starts_with("- ") => {
                match parse_binding_bullet(stripped, line_no) {
                    Ok(b) if !self.seen_bindings.insert(b.interface.clone()) => self.err(
                        format!(
                            "duplicate '## Bindings' entry for interface '{}'",
                            b.interface
                        ),
                        Some(line_no),
                        Some(&b.interface),
                    ),
                    Ok(b) => self.bindings.push(b),
                    Err(msg) => self.err(msg, Some(line_no), None),
                }
            }
            "expect failure" => {
                if let Err(msg) = parse_expect_failure_line(
                    stripped,
                    &mut self.expect_stage,
                    &mut self.expect_contains,
                ) {
                    self.err(msg, Some(line_no), None);
                }
            }
            "state machine" => self.body.parse_fsm_directive(stripped),
            "behavior" | "interface" | "tests" => {
                if let Some(func) = self.functions.last_mut()
                    && let Some(msg) = self.body.parse_function_body_line(func, stripped, line_no)
                {
                    let target = func.name.clone();
                    self.err(msg, Some(line_no), Some(&target));
                }
            }
            "dependencies" => {
                self.profile_sections
                    .entry(self.section_raw.clone())
                    .or_default()
                    .push(stripped.to_string());
            }
            _ if self.section == "sequence" || self.section.starts_with("sequence:") => {
                if let Some(rest) = stripped.strip_prefix("- Seed:")
                    && let Ok(seed) = rest.trim().parse::<u64>()
                {
                    self.cur_seq_seed = Some(seed);
                }
            }
            _ => {}
        }
    }

    fn finalize(&mut self) {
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
        for (msg, line, name) in BodyState::validate_functions(&self.functions) {
            self.err(msg, Some(line), Some(&name));
        }
    }
}
