//! Stdio JSON-RPC 2.0 MCP oracle server conforming to VerifiedMark `ORACLE.md`.

use std::io::{BufRead, Write};
use std::path::PathBuf;

use serde_json::{Value, json};

use crate::pipeline::{VerifyOptions, verify_paths};
use crate::smt::{Z3Config, Z3ProvisionEnv, resolve_z3};
use crate::spec::parse_document;
use crate::{AST_SCHEMA_VERSION, PROFILE_ID, PlimsollError};

/// Returns the concise Markdown authoring guide for Plimsoll (`verifiedmark-rust/0.1`).
pub fn guide_markdown() -> &'static str {
    "# Plimsoll Agent Guide (`verifiedmark-rust/0.1`)\n\n\
     1. Author or update `<module>.rs.v.md` FIRST (capabilities, limits, contracts, Mermaid FSM, examples).\n\
     2. Implement the verified Rust module directly in the paired `<module>.rs` file (standard `pub mod <module>;`—zero attributes or runtime dependencies required).\n\
     3. Under `- Only: pure`, never use `unsafe`, ambient `std::{fs,net,io,env,process,time,thread}`, `println!`, interior-mutable `static`s, or default-RandomState `HashMap`/`HashSet` (use `BTreeMap`/`BTreeSet`).\n\
     4. Under `- Panic: forbid` (default), prove `.unwrap()`, `.expect()`, division, shift bounds, and `panic!()` unreachable.\n\
     5. Run `cargo plimsoll setup` (or let `verify` auto-provision pinned Z3 into `~/.plimsoll/tools/z3/`), add `plimsoll` under `[dev-dependencies]` for `plimsoll::spec_tests!`, and run `cargo plimsoll verify <path> --json` and `cargo test` until `passed == true`.\n"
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
        "tools/list" => json!({
            "tools": [
                {
                    "name": "verifiedmark_verify",
                    "description": "Verify one or more *.rs.v.md paths and return canonical verifiedmark-report/0.1 JSON.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "path": { "type": "string" },
                            "check_only": { "type": "boolean" }
                        },
                        "required": ["path"]
                    }
                },
                {
                    "name": "verifiedmark_parse",
                    "description": "Parse a VerifiedMark *.rs.v.md document into verifiedmark-ast/0.1 JSON.",
                    "inputSchema": {
                        "type": "object",
                        "properties": { "markdown": { "type": "string" } },
                        "required": ["markdown"]
                    }
                },
                {
                    "name": "verifiedmark_guide",
                    "description": "Return the concise Plimsoll Rust Profile authoring guide.",
                    "inputSchema": { "type": "object", "properties": {} }
                }
            ]
        }),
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

fn dispatch_tool_call(params: &Value) -> Value {
    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    match name {
        "verifiedmark_guide" => tool_text(guide_markdown(), false),
        "verifiedmark_parse" => {
            let md = args.get("markdown").and_then(Value::as_str).unwrap_or("");
            let parsed = parse_document(md, None);
            let payload = json!({
                "schema_version": AST_SCHEMA_VERSION,
                "profile": PROFILE_ID,
                "passed": parsed.passed(),
                "spec": parsed.spec,
                "diagnostics": parsed.diagnostics,
            });
            tool_text(&payload.to_string(), !parsed.passed())
        }
        "verifiedmark_verify" => {
            let path = args.get("path").and_then(Value::as_str).unwrap_or(".");
            let check_only = args
                .get("check_only")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let mut z3 = Z3Config::default();
            if !check_only {
                let env = Z3ProvisionEnv::from_system();
                let resolved = resolve_z3(true, false, None, &env);
                if let Some(bin) = resolved.executable_path {
                    z3.binary = bin;
                } else {
                    let msg = resolved
                        .error
                        .unwrap_or_else(|| "Z3 solver is unavailable".to_string());
                    return tool_text(&format!("verification error: {msg}"), true);
                }
            }
            let opts = VerifyOptions { z3, check_only };
            match verify_paths(&[PathBuf::from(path)], &opts) {
                Ok(report) => {
                    let body = serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string());
                    tool_text(&body, !report.passed)
                }
                Err(err) => tool_text(&format!("verification error: {err}"), true),
            }
        }
        _ => tool_text(&format!("unknown tool '{name}'"), true),
    }
}

fn tool_text(text: &str, is_error: bool) -> Value {
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": is_error
    })
}
