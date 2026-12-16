//! `cargo plimsoll` CLI entry point (`init`, `setup`, `guide`, `check`, `parse`, `verify`, `mcp`).

use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use plimsoll_core::limits::clamp_timeout_secs;
use plimsoll_core::mcp::{guide_markdown, run_mcp_stdio};
use plimsoll_core::pipeline::{VerifyOptions, verify_paths};
use plimsoll_core::smt::z3::{Z3Config, detect_z3, z3_version};
use plimsoll_core::spec::parse_document;
use plimsoll_core::{AST_SCHEMA_VERSION, PROFILE_ID};

#[derive(Debug, Parser)]
#[command(
    name = "cargo-plimsoll",
    bin_name = "cargo plimsoll",
    version,
    about = "VerifiedMark (verifiedmark-rust/0.1) formal verification & capability confinement for Rust"
)]
struct Cli {
    #[command(subcommand)]
    command: TopCommand,
}

#[derive(Debug, Subcommand)]
enum TopCommand {
    /// Invoked automatically when executed via `cargo plimsoll <subcommand>`.
    Plimsoll {
        #[command(subcommand)]
        command: PlimsollCommand,
    },
    /// Direct invocation without leading `plimsoll` token.
    #[command(flatten)]
    Direct(PlimsollCommand),
}

#[derive(Debug, Subcommand)]
enum PlimsollCommand {
    /// Bootstrap `.gitattributes` PR diff-collapsing and optional starter `src/verified/` module.
    Init {
        /// Target repository root directory.
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Also create a starter `src/verified/quota.rs.v.md` + `src/verified/quota.rs`.
        #[arg(long)]
        sample: bool,
    },
    /// Inspect local Z3 solver detection and version.
    Setup,
    /// Print the concise Plimsoll Rust Profile authoring guide.
    Guide,
    /// Parse a single `*.rs.v.md` file (or `-` for stdin) and emit `verifiedmark-ast/0.1` JSON.
    Parse {
        /// Spec file path or `-` for stdin.
        file: String,
    },
    /// Run parse, capability confinement, and export signature checks without invoking Z3.
    Check {
        /// Paths to spec files or directories.
        #[arg(default_value = ".")]
        paths: Vec<PathBuf>,
        /// Emit canonical `verifiedmark-report/0.1` JSON.
        #[arg(long)]
        json: bool,
    },
    /// Run full verification (parse, capabilities, exports, Z3 proofs, and Mermaid FSMs).
    Verify {
        /// Paths to spec files or directories.
        #[arg(default_value = ".")]
        paths: Vec<PathBuf>,
        /// Emit canonical `verifiedmark-report/0.1` JSON.
        #[arg(long)]
        json: bool,
        /// Per-obligation Z3 timeout in seconds (clamped to `1..=300`).
        #[arg(long, default_value_t = 15)]
        timeout: u32,
        /// Disable on-disk `.plimsoll-cache/` lookup and persistence.
        #[arg(long)]
        no_cache: bool,
    },
    /// Start the stdio JSON-RPC 2.0 VerifiedMark MCP oracle server.
    Mcp,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let cmd = match cli.command {
        TopCommand::Plimsoll { command } | TopCommand::Direct(command) => command,
    };

    match run(cmd) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run(cmd: PlimsollCommand) -> Result<bool, String> {
    match cmd {
        PlimsollCommand::Init { path, sample } => run_init(&path, sample),
        PlimsollCommand::Setup => run_setup(),
        PlimsollCommand::Guide => {
            println!("{}", guide_markdown());
            Ok(true)
        }
        PlimsollCommand::Parse { file } => run_parse(&file),
        PlimsollCommand::Check { paths, json } => run_verify(&paths, json, true, 15, true),
        PlimsollCommand::Verify {
            paths,
            json,
            timeout,
            no_cache,
        } => run_verify(&paths, json, false, timeout, no_cache),
        PlimsollCommand::Mcp => {
            let stdin = io::stdin();
            let stdout = io::stdout();
            run_mcp_stdio(stdin.lock(), stdout.lock()).map_err(|e| e.to_string())?;
            Ok(true)
        }
    }
}

fn run_init(root: &Path, sample: bool) -> Result<bool, String> {
    let gitattrs_path = root.join(".gitattributes");
    let existing = std::fs::read_to_string(&gitattrs_path).unwrap_or_default();
    let rule = "src/verified/**/*.rs linguist-generated=true";
    if !existing.contains(rule) {
        let mut updated = existing;
        if !updated.is_empty() && !updated.ends_with('\n') {
            updated.push('\n');
        }
        updated.push_str(rule);
        updated.push('\n');
        std::fs::write(&gitattrs_path, updated)
            .map_err(|e| format!("failed to update {}: {e}", gitattrs_path.display()))?;
    }

    if sample {
        let verified_dir = root.join("src").join("verified");
        std::fs::create_dir_all(&verified_dir)
            .map_err(|e| format!("failed to create {}: {e}", verified_dir.display()))?;
        let spec_path = verified_dir.join("quota.rs.v.md");
        let impl_path = verified_dir.join("quota.rs");
        if !spec_path.exists() {
            std::fs::write(&spec_path, STARTER_SPEC)
                .map_err(|e| format!("failed to write {}: {e}", spec_path.display()))?;
        }
        if !impl_path.exists() {
            std::fs::write(&impl_path, STARTER_IMPL)
                .map_err(|e| format!("failed to write {}: {e}", impl_path.display()))?;
        }
    }

    println!(
        "Plimsoll initialized in '{}' (updated .gitattributes{}).",
        root.display(),
        if sample {
            " and created starter src/verified/quota.{rs.v.md,rs}"
        } else {
            ""
        }
    );
    Ok(true)
}

fn run_setup() -> Result<bool, String> {
    let Some(bin) = detect_z3() else {
        return Err(
            "z3 was not found on PATH or via PLIMSOLL_Z3. Install Z3 (e.g. `brew install z3` or `apt install z3`).".to_string(),
        );
    };
    let ver = z3_version(&bin).map_err(|e| e.to_string())?;
    println!("Z3 detected: {} ({ver})", bin.display());
    Ok(true)
}

fn run_parse(file: &str) -> Result<bool, String> {
    let (text, path_opt) = if file == "-" {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("failed to read stdin: {e}"))?;
        (buf, None)
    } else {
        let text =
            std::fs::read_to_string(file).map_err(|e| format!("failed to read '{file}': {e}"))?;
        (text, Some(file))
    };
    let parsed = parse_document(&text, path_opt);
    let payload = serde_json::json!({
        "schema_version": AST_SCHEMA_VERSION,
        "profile": PROFILE_ID,
        "passed": parsed.passed(),
        "spec": parsed.spec,
        "diagnostics": parsed.diagnostics,
    });
    let pretty = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
    println!("{pretty}");
    Ok(parsed.passed())
}

fn run_verify(
    paths: &[PathBuf],
    as_json: bool,
    check_only: bool,
    timeout: u32,
    no_cache: bool,
) -> Result<bool, String> {
    let clamped = clamp_timeout_secs(timeout);
    let mut z3 = Z3Config {
        timeout_secs: clamped,
        ..Z3Config::default()
    };
    if no_cache {
        z3.cache_dir = None;
    }
    let opts = VerifyOptions { z3, check_only };
    let report = verify_paths(paths, &opts).map_err(|e| e.to_string())?;

    if as_json {
        let out = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        println!("{out}");
    } else if report.passed {
        println!(
            "Plimsoll verification passed: {} spec(s), {} function(s) proved ({} cache hit(s)), {} FSM(s), {} example row(s).",
            report.summary.specs_checked,
            report.summary.functions_proved,
            report.summary.cache_hits,
            report.summary.state_machines_verified,
            report.summary.example_rows
        );
    } else {
        eprintln!(
            "Plimsoll verification FAILED at stage '{}' ({} diagnostic(s)):",
            report.stage,
            report.diagnostics.len()
        );
        for d in &report.diagnostics {
            let loc = match (&d.spec, d.line) {
                (Some(s), Some(l)) => format!("{s}:{l}: "),
                (Some(s), None) => format!("{s}: "),
                _ => String::new(),
            };
            eprintln!("  [{stage}] {loc}{msg}", stage = d.stage, msg = d.message);
            if let Some(w) = &d.witness {
                eprintln!("    counterexample: {w:?}");
            }
        }
    }

    Ok(report.passed)
}

const STARTER_SPEC: &str = "\
# verified/quota

Starter VerifiedMark Rust Profile (`verifiedmark-rust/0.1`) specification.

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `reserve(used: u64, requested: u64, limit: u64) -> Option<u64>`

Reserves `requested` units if and only if the new total stays at or below `limit`.

- Given `used <= limit`
- When `requested <= limit - used`, returns `result == Some(used + requested)`
- When `requested > limit - used`, returns `result == None`

| used | requested | limit | returns |
| --- | --- | --- | --- |
| 10 | 5 | 20 | Some(15) |
| 15 | 10 | 20 | None |
";

const STARTER_IMPL: &str = "\
//! Verified implementation paired with `quota.rs.v.md`.

/// Reserves `requested` units if and only if the new total stays at or below `limit`.
pub fn reserve(used: u64, requested: u64, limit: u64) -> Option<u64> {
    if requested <= limit - used {
        Some(used + requested)
    } else {
        None
    }
}
";
