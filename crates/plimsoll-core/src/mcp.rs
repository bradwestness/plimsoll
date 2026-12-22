//! Stdio JSON-RPC 2.0 MCP oracle server conforming to VerifiedMark `ORACLE.md` (`v0.5`).

use std::collections::BTreeSet;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

use crate::pipeline::{VerifyOptions, verify_paths};
use crate::smt::{Z3Config, Z3ProvisionEnv, resolve_z3};
use crate::spec::{OverflowMode, VerifyReport, parse_document};
use crate::{AST_SCHEMA_VERSION, PROFILE_ID, PlimsollError};

/// Returns the concise Markdown authoring guide for Plimsoll (`verifiedmark-rust/0.5`).
pub fn guide_markdown() -> &'static str {
    guide_markdown_for_topic("all")
}

/// Returns the version-locked authoring reference for a specific `verifiedmark_guide` topic
/// (`"all"`, `"spec"`, `"contracts"`, or `"workflow"`).
pub fn guide_markdown_for_topic(topic: &str) -> &'static str {
    match topic {
        "spec" => {
            "# Plimsoll Spec Structure (`verifiedmark-rust/0.5`)\n\n\
            - Sections: `## Permissions` (`Only:`/`Allow:`/`Deny:`), `## Constants`, `## Invariants`, \
              `## Limits` (`Overflow: checked|unbounded|bv`, `Panic: forbid|allow`, `Pointer width: 64|32|portable`), \
              `## Implements`, `## Imports`, `## Bindings`, `## Dependencies`, `## State Machine`, \
              and at most one of `## Behavior`, `## Interface`, or `## Tests`.\n\
            - Capabilities: `pure`, `alloc`, `io`, `clock`, `rng`, `async`, `fs`, `http`, `db`, `net`, `proc`, \
              plus Rust tokens `unsafe`, `env`, `process`, `threads`.\n\
            - Every `## Behavior` export requires a postcondition, executable check/diagram, or `- Unchecked: <reason>`.\n"
        }
        "contracts" => {
            "# Plimsoll Contracts (`verifiedmark-rust/0.5`)\n\n\
            - Clauses: `- Given <expr>`, `- Returns <expr>`, `- When <cond>, returns <post>` (backtick-quoted).\n\
            - `result` is out of scope in `- Given` and `- When` conditions.\n\
            - Logical operators: `not`, `and`, `or`, `implies` (never `!`, `&&`, `||`, `=>`).\n\
            - Quantifiers & collections: `forall(i, lo, hi, body)`, `exists(i, lo, hi, body)`, \
              `count(i, lo, hi, body)`, `permutation(a, b)`, `len`, `load`, `load_u8`.\n\
            - Portable string predicates: `is_empty`, `starts_with`, `ends_with`, `contains`, `is_ascii`, \
              `is_ascii_printable`, `is_ascii_alphanumeric`, `has_control_chars`.\n"
        }
        "workflow" => {
            "# Plimsoll Workflow (`verifiedmark-rust/0.5`)\n\n\
            1. Update `<module>.rs.v.md` first before editing `<module>.rs`.\n\
            2. Add `plimsoll` under `[dev-dependencies]` for `plimsoll::spec_tests!` (zero runtime dep).\n\
            3. Run `verifiedmark_parse` -> `verifiedmark_prove_fn` -> `verifiedmark_verify` until `passed == true`.\n\
            4. Run `cargo test` to execute inline GFM example tables.\n"
        }
        _ => {
            "# Plimsoll Agent Guide (`verifiedmark-rust/0.5`)\n\n\
            1. Author or update `<module>.rs.v.md` FIRST (capabilities, limits, contracts, `## State Machine`, examples).\n\
            2. Implement the verified Rust module in the paired `<module>.rs` file (standard `pub mod <module>;`, zero runtime dependency).\n\
            3. Under `- Only: pure`, never use `unsafe`, ambient `std::{fs,net,io,env,process,time,thread}`, `println!`, interior-mutable `static`s, or default-RandomState `HashMap`/`HashSet` (use `BTreeMap`/`BTreeSet`).\n\
            4. Under `- Panic: forbid` (default), prove `.unwrap()`, `.expect()`, division, shift bounds, and `panic!()` unreachable.\n\
            5. Run `cargo plimsoll setup`, add `plimsoll` under `[dev-dependencies]` for `plimsoll::spec_tests!`, and run `cargo plimsoll verify <path> --json` and `cargo test` until `passed == true`.\n"
        }
    }
}

/// Runs the newline-delimited JSON-RPC 2.0 MCP server on `reader` / `writer`.
pub fn run_mcp_stdio<R: BufRead, W: Write>(
    mut reader: R,
    mut writer: W,
) -> Result<(), PlimsollError> {
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => {
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": format!("parse error: {err}") }
                });
                writeln!(writer, "{resp}")?;
                writer.flush()?;
                continue;
            }
        };
        if let Some(resp) = handle_rpc_request(&req) {
            writeln!(writer, "{resp}")?;
            writer.flush()?;
        }
    }
    Ok(())
}

/// Handles a single JSON-RPC 2.0 request value, returning `None` for notifications.
pub fn handle_rpc_request(req: &Value) -> Option<Value> {
    let id = req.get("id")?.clone();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    let result = match method {
        "initialize" => json!({
            "protocolVersion": "2024-11-05",
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "plimsoll", "version": env!("CARGO_PKG_VERSION") }
        }),
        "tools/list" => tools_list_payload(),
        "tools/call" => dispatch_tool_call(&params),
        _ => {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("method not found: {method}") }
            }));
        }
    };

    Some(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
}

fn tools_list_payload() -> Value {
    let overflow_schema = json!({
        "type": "string",
        "enum": ["unbounded", "checked", "bv"]
    });
    json!({
        "tools": [
            {
                "name": "verifiedmark_verify",
                "description": "Run the full VerifiedMark verification pipeline on a spec file or workspace directory and return verifiedmark-report/0.5 JSON.",
                "inputSchema": {
                    "type": "object",
                    "required": ["path"],
                    "additionalProperties": false,
                    "properties": {
                        "path": { "type": "string", "minLength": 1 },
                        "implementation_path": { "type": "string", "minLength": 1 },
                        "overflow": overflow_schema,
                        "seed": { "type": "integer", "minimum": 0 },
                        "no_cache": { "type": "boolean", "default": false }
                    }
                }
            },
            {
                "name": "verifiedmark_prove_fn",
                "description": "Run fast targeted SMT proving for one or more functions in a specification/implementation pair and return verifiedmark-report/0.5 JSON.",
                "inputSchema": {
                    "type": "object",
                    "required": ["path"],
                    "additionalProperties": false,
                    "properties": {
                        "path": { "type": "string", "minLength": 1 },
                        "function": { "type": "string", "minLength": 1 },
                        "functions": {
                            "type": "array",
                            "items": { "type": "string", "minLength": 1 },
                            "minItems": 1
                        },
                        "overflow": overflow_schema,
                        "no_cache": { "type": "boolean", "default": false }
                    }
                }
            },
            {
                "name": "verifiedmark_parse",
                "description": "Parse a VerifiedMark specification (from disk or inline Markdown) into verifiedmark-ast/0.5 JSON without invoking SMT solvers.",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "path": { "type": "string", "minLength": 1 },
                        "markdown": { "type": "string", "minLength": 1 }
                    },
                    "oneOf": [
                        { "required": ["path"] },
                        { "required": ["markdown"] }
                    ]
                }
            },
            {
                "name": "verifiedmark_guide",
                "description": "Return the version-locked Core and Rust Profile authoring reference for coding agents.",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "topic": {
                            "type": "string",
                            "enum": ["all", "spec", "contracts", "workflow"],
                            "default": "all"
                        }
                    }
                }
            }
        ]
    })
}

fn dispatch_tool_call(params: &Value) -> Value {
    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let Some(obj) = args.as_object() else {
        return tool_text("tool arguments must be a JSON object", true);
    };
    match name {
        "verifiedmark_guide" => call_guide(obj),
        "verifiedmark_parse" => call_parse(obj),
        "verifiedmark_verify" => call_verify(obj),
        "verifiedmark_prove_fn" => call_prove_fn(obj),
        _ => tool_text(&format!("unknown tool '{name}'"), true),
    }
}

fn check_allowed_keys(obj: &Map<String, Value>, allowed: &[&str]) -> Result<(), String> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unexpected argument '{key}'"));
        }
    }
    Ok(())
}

fn call_guide(obj: &Map<String, Value>) -> Value {
    if let Err(msg) = check_allowed_keys(obj, &["topic"]) {
        return tool_text(&msg, true);
    }
    let topic = match obj.get("topic") {
        None => "all",
        Some(v) => match v.as_str() {
            Some(t @ ("all" | "spec" | "contracts" | "workflow")) => t,
            _ => {
                return tool_text(
                    "invalid 'topic'; expected all, spec, contracts, or workflow",
                    true,
                );
            }
        },
    };
    let payload = json!({
        "profile": PROFILE_ID,
        "topic": topic,
        "markdown": guide_markdown_for_topic(topic),
    });
    tool_text(&payload.to_string(), false)
}

fn call_parse(obj: &Map<String, Value>) -> Value {
    if let Err(msg) = check_allowed_keys(obj, &["path", "markdown"]) {
        return tool_text(&msg, true);
    }
    let path_arg = obj
        .get("path")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let md_arg = obj
        .get("markdown")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let (md, path_opt) = match (path_arg, md_arg) {
        (Some(p), None) => match std::fs::read_to_string(p) {
            Ok(text) => (text, Some(p)),
            Err(err) => return tool_text(&format!("failed to read '{p}': {err}"), true),
        },
        (None, Some(m)) => (m.to_string(), None),
        _ => {
            return tool_text(
                "verifiedmark_parse requires exactly one non-empty 'path' or 'markdown' argument",
                true,
            );
        }
    };
    let parsed = parse_document(&md, path_opt);
    let mut payload = Map::new();
    payload.insert("schema_version".to_string(), json!(AST_SCHEMA_VERSION));
    payload.insert("profile".to_string(), json!(PROFILE_ID));
    payload.insert("passed".to_string(), json!(parsed.passed()));
    if let Some(spec) = parsed.spec
        && let Ok(spec_val) = serde_json::to_value(spec)
    {
        payload.insert("spec".to_string(), spec_val);
    }
    payload.insert(
        "diagnostics".to_string(),
        serde_json::to_value(parsed.diagnostics).unwrap_or_else(|_| json!([])),
    );
    tool_text(&Value::Object(payload).to_string(), false)
}

fn parse_overflow_arg(obj: &Map<String, Value>) -> Result<Option<OverflowMode>, String> {
    let Some(val) = obj.get("overflow") else {
        return Ok(None);
    };
    match val.as_str() {
        Some("checked") => Ok(Some(OverflowMode::Checked)),
        Some("unbounded") => Ok(Some(OverflowMode::Unbounded)),
        Some("bv") => Ok(Some(OverflowMode::Bv)),
        _ => Err("invalid 'overflow'; expected 'checked', 'unbounded', or 'bv'".to_string()),
    }
}

fn resolve_z3_config(no_cache: bool) -> Result<Z3Config, Box<VerifyReport>> {
    let mut z3 = Z3Config::default();
    if no_cache {
        z3.cache_dir = None;
    }
    let env = Z3ProvisionEnv::from_system();
    let resolved = resolve_z3(true, false, None, &env);
    if let Some(bin) = resolved.executable_path {
        z3.binary = bin;
        Ok(z3)
    } else {
        let msg = resolved
            .error
            .unwrap_or_else(|| "Z3 solver is unavailable".to_string());
        Err(Box::new(VerifyReport::tool_error(msg)))
    }
}

fn report_tool_result(report: &VerifyReport) -> Value {
    let body = serde_json::to_string(report).unwrap_or_else(|_| "{}".to_string());
    // ORACLE.md §2.1 #1: verification failure is data, not an RPC crash.
    tool_text(&body, false)
}

fn call_verify(obj: &Map<String, Value>) -> Value {
    if let Err(msg) = check_allowed_keys(
        obj,
        &[
            "path",
            "implementation_path",
            "overflow",
            "seed",
            "no_cache",
        ],
    ) {
        return tool_text(&msg, true);
    }
    let Some(path) = obj
        .get("path")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return tool_text(
            "verifiedmark_verify requires a non-empty 'path' argument",
            true,
        );
    };
    let impl_path = match obj.get("implementation_path") {
        None => None,
        Some(v) => match v.as_str().filter(|s| !s.is_empty()) {
            Some(p) => Some(PathBuf::from(p)),
            None => return tool_text("'implementation_path' must be a non-empty string", true),
        },
    };
    let overflow_override = match parse_overflow_arg(obj) {
        Ok(v) => v,
        Err(msg) => return tool_text(&msg, true),
    };
    let seed_override = match obj.get("seed") {
        None => None,
        Some(v) => match v.as_u64() {
            Some(s) => Some(s),
            None => return tool_text("'seed' must be a non-negative integer", true),
        },
    };
    let no_cache = match obj.get("no_cache") {
        None => false,
        Some(v) => match v.as_bool() {
            Some(b) => b,
            None => return tool_text("'no_cache' must be a boolean", true),
        },
    };
    let z3 = match resolve_z3_config(no_cache) {
        Ok(cfg) => cfg,
        Err(report) => return report_tool_result(&report),
    };
    let opts = VerifyOptions {
        z3,
        check_only: false,
        implementation_path: impl_path,
        overflow_override,
        seed_override,
        ..VerifyOptions::default()
    };
    match verify_paths(&[PathBuf::from(path)], &opts) {
        Ok(report) => report_tool_result(&report),
        Err(err) => report_tool_result(&VerifyReport::tool_error(err.to_string())),
    }
}

fn call_prove_fn(obj: &Map<String, Value>) -> Value {
    if let Err(msg) = check_allowed_keys(
        obj,
        &["path", "function", "functions", "overflow", "no_cache"],
    ) {
        return tool_text(&msg, true);
    }
    let Some(raw_path) = obj
        .get("path")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return tool_text(
            "verifiedmark_prove_fn requires a non-empty 'path' argument",
            true,
        );
    };
    let mut filter = BTreeSet::new();
    if let Some(f) = obj.get("function") {
        let Some(name) = f.as_str().filter(|s| !s.is_empty()) else {
            return tool_text("'function' must be a non-empty string", true);
        };
        filter.insert(name.to_string());
    }
    if let Some(arr) = obj.get("functions") {
        let Some(items) = arr.as_array().filter(|a| !a.is_empty()) else {
            return tool_text("'functions' must be a non-empty array of strings", true);
        };
        for item in items {
            let Some(name) = item.as_str().filter(|s| !s.is_empty()) else {
                return tool_text("'functions' items must be non-empty strings", true);
            };
            filter.insert(name.to_string());
        }
    }
    let overflow_override = match parse_overflow_arg(obj) {
        Ok(v) => v,
        Err(msg) => return tool_text(&msg, true),
    };
    let no_cache = match obj.get("no_cache") {
        None => false,
        Some(v) => match v.as_bool() {
            Some(b) => b,
            None => return tool_text("'no_cache' must be a boolean", true),
        },
    };
    let z3 = match resolve_z3_config(no_cache) {
        Ok(cfg) => cfg,
        Err(report) => return report_tool_result(&report),
    };
    let spec_path = resolve_spec_or_impl_path(Path::new(raw_path));
    let opts = VerifyOptions {
        z3,
        check_only: false,
        overflow_override,
        function_filter: (!filter.is_empty()).then_some(filter),
        ..VerifyOptions::default()
    };
    match verify_paths(&[spec_path], &opts) {
        Ok(report) => report_tool_result(&report),
        Err(err) => report_tool_result(&VerifyReport::tool_error(err.to_string())),
    }
}

fn resolve_spec_or_impl_path(path: &Path) -> PathBuf {
    if let Some(name) = path.file_name().and_then(|n| n.to_str())
        && !name.ends_with(".rs.v.md")
        && let Some(stem) = name.strip_suffix(".rs")
    {
        return path.with_file_name(format!("{stem}.rs.v.md"));
    }
    path.to_path_buf()
}

fn tool_text(text: &str, is_error: bool) -> Value {
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": is_error
    })
}
