//! `cargo plimsoll` CLI entry point (`init`, `setup`, `guide`, `check`, `parse`, `verify`, `mcp`).

mod output;
mod starter;

use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use output::print_human_report;
use plimsoll_core::limits::clamp_timeout_secs;
use plimsoll_core::mcp::{guide_markdown, run_mcp_stdio};
use plimsoll_core::pipeline::{VerifyOptions, verify_paths};
use plimsoll_core::smt::z3::{Z3Config, z3_version};
use plimsoll_core::smt::{Z3ProvisionEnv, resolve_z3};
use plimsoll_core::spec::{VerifyReport, parse_document};
use plimsoll_core::{AST_SCHEMA_VERSION, PROFILE_ID};
use starter::{STARTER_IMPL, STARTER_SPEC};

#[derive(Debug, Parser)]
#[command(
    name = "cargo-plimsoll",
    bin_name = "cargo plimsoll",
    version,
    about = "VerifiedMark (verifiedmark-rust/0.2) formal verification & capability confinement for Rust"
)]
struct Cli {
    #[command(subcommand)]
    command: TopCommand,
}

#[derive(Debug, Subcommand)]
enum TopCommand {
    /// Invoked automatically when executed via `cargo plimsoll <subcommand>`.
    #[command(version)]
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
    /// Inspect or auto-provision the pinned, SHA-256-verified Z3 solver binary.
    Setup {
        /// Inspect local/cached Z3 without downloading.
        #[arg(long, conflicts_with = "force")]
        check: bool,
        /// Force re-downloading the pinned Z3 binary into `~/.plimsoll/tools/z3/`.
        #[arg(long, conflicts_with = "check")]
        force: bool,
        /// Emit structured JSON resolution output.
        #[arg(long)]
        json: bool,
    },
    /// Print the concise Plimsoll Rust Profile authoring guide.
    Guide,
    /// Parse a single `*.rs.v.md` file (or `-` for stdin) and emit `verifiedmark-ast/0.2` JSON.
    Parse {
        /// Spec file path or `-` for stdin.
        file: String,
    },
    /// Run parse, capability confinement, and export signature checks without invoking Z3.
    Check {
        /// Paths to spec files or directories.
        #[arg(default_value = ".")]
        paths: Vec<PathBuf>,
        /// Emit canonical `verifiedmark-report/0.2` JSON.
        #[arg(long)]
        json: bool,
        /// Optional JSON attestation receipts file for cross-profile `## Imports`.
        #[arg(long)]
        attestations: Option<PathBuf>,
    },
    /// Run full verification (parse, capabilities, exports, Z3 proofs, and Mermaid FSMs).
    Verify {
        /// Paths to spec files or directories.
        #[arg(default_value = ".")]
        paths: Vec<PathBuf>,
        /// Emit canonical `verifiedmark-report/0.2` JSON.
        #[arg(long)]
        json: bool,
        /// Per-obligation Z3 timeout in seconds (clamped to `1..=300`).
        #[arg(long, default_value_t = 15)]
        timeout: u32,
        /// Disable on-disk `.plimsoll-cache/` lookup and persistence.
        #[arg(long)]
        no_cache: bool,
        /// Do not auto-download Z3 if missing locally.
        #[arg(long)]
        no_download: bool,
        /// Optional JSON attestation receipts file for cross-profile `## Imports`.
        #[arg(long)]
        attestations: Option<PathBuf>,
        /// Enable optional Stage 10 deterministic branch coverage (`summary.branch_coverage`).
        #[arg(long)]
        coverage: bool,
        /// Minimum branch coverage percentage (`0..=100`); fails at `stage: "coverage"` if below (implies `--coverage`).
        #[arg(long, value_parser = clap::value_parser!(u8).range(0..=100))]
        min_coverage: Option<u8>,
        /// Enable optional Stage 11 deterministic mutation testing (`summary.mutation_completeness`).
        #[arg(long)]
        mutation: bool,
        /// Minimum mutation score percentage (`0..=100`); fails at `stage: "mutation"` if below (implies `--mutation`).
        #[arg(long, value_parser = clap::value_parser!(u8).range(0..=100))]
        min_mutation: Option<u8>,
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
        PlimsollCommand::Setup { check, force, json } => run_setup(check, force, json),
        PlimsollCommand::Guide => {
            println!("{}", guide_markdown());
            Ok(true)
        }
        PlimsollCommand::Parse { file } => run_parse(&file),
        PlimsollCommand::Check {
            paths,
            json,
            attestations,
        } => run_verify(
            &paths,
            VerifyCliOptions {
                format: if json {
                    OutputFormat::Json
                } else {
                    OutputFormat::Human
                },
                mode: VerifyMode::CheckOnly,
                timeout: 15,
                no_cache: true,
                no_download: true,
                attestations,
                completeness: CompletenessCliOptions::default(),
            },
        ),
        PlimsollCommand::Verify {
            paths,
            json,
            timeout,
            no_cache,
            no_download,
            attestations,
            coverage,
            min_coverage,
            mutation,
            min_mutation,
        } => run_verify(
            &paths,
            VerifyCliOptions {
                format: if json {
                    OutputFormat::Json
                } else {
                    OutputFormat::Human
                },
                mode: VerifyMode::Full,
                timeout,
                no_cache,
                no_download,
                attestations,
                completeness: CompletenessCliOptions {
                    coverage,
                    min_coverage,
                    mutation,
                    min_mutation,
                },
            },
        ),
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

fn run_setup(check_only: bool, force_install: bool, as_json: bool) -> Result<bool, String> {
    let env = Z3ProvisionEnv::from_system();
    let mut stderr = io::stderr();
    let status_writer: Option<&mut dyn io::Write> = if as_json { None } else { Some(&mut stderr) };
    let mut result = resolve_z3(!check_only, force_install, status_writer, &env);

    let mut detected_version = None;
    if result.success
        && let Some(bin) = &result.executable_path
    {
        match z3_version(bin) {
            Ok(ver) => detected_version = Some(ver),
            Err(err) => {
                result.success = false;
                result.error = Some(format!(
                    "resolved Z3 binary '{}' failed health check: {err}",
                    bin.display()
                ));
            }
        }
    }

    if as_json {
        let payload = serde_json::json!({
            "success": result.success,
            "executable_path": result.executable_path,
            "source": result.source,
            "pinned_version": result.pinned_version,
            "detected_version": detected_version,
            "error": result.error,
        });
        let pretty = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
        println!("{pretty}");
    } else if result.success
        && let Some(bin) = &result.executable_path
    {
        let ver_suffix = detected_version
            .as_deref()
            .map(|v| format!(" ({v})"))
            .unwrap_or_default();
        println!(
            "OK    Z3 ready ({}): {}{ver_suffix}",
            result.source,
            bin.display()
        );
    } else {
        let msg = result
            .error
            .as_deref()
            .unwrap_or("Z3 solver could not be resolved.");
        eprintln!("FAIL  [solver] {msg}");
    }

    Ok(result.success)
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
    let is_ok = parsed.passed();
    let mut payload = serde_json::Map::new();
    payload.insert(
        "schema_version".to_string(),
        serde_json::json!(AST_SCHEMA_VERSION),
    );
    payload.insert("profile".to_string(), serde_json::json!(PROFILE_ID));
    payload.insert("passed".to_string(), serde_json::json!(is_ok));
    if let Some(spec) = parsed.spec {
        payload.insert(
            "spec".to_string(),
            serde_json::to_value(spec).map_err(|e| e.to_string())?,
        );
    }
    payload.insert(
        "diagnostics".to_string(),
        serde_json::to_value(parsed.diagnostics).map_err(|e| e.to_string())?,
    );
    let pretty = serde_json::to_string_pretty(&serde_json::Value::Object(payload))
        .map_err(|e| e.to_string())?;
    println!("{pretty}");
    Ok(is_ok)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Human,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VerifyMode {
    CheckOnly,
    Full,
}

#[derive(Debug, Clone, Default)]
struct CompletenessCliOptions {
    coverage: bool,
    min_coverage: Option<u8>,
    mutation: bool,
    min_mutation: Option<u8>,
}

#[derive(Debug, Clone)]
struct VerifyCliOptions {
    format: OutputFormat,
    mode: VerifyMode,
    timeout: u32,
    no_cache: bool,
    no_download: bool,
    attestations: Option<PathBuf>,
    completeness: CompletenessCliOptions,
}

fn run_verify(paths: &[PathBuf], cli_opts: VerifyCliOptions) -> Result<bool, String> {
    let clamped = clamp_timeout_secs(cli_opts.timeout);
    let as_json = cli_opts.format == OutputFormat::Json;
    let check_only = cli_opts.mode == VerifyMode::CheckOnly;
    let mut z3 = Z3Config {
        timeout_secs: clamped,
        ..Z3Config::default()
    };
    if cli_opts.no_cache {
        z3.cache_dir = None;
    }
    if !check_only {
        let env = Z3ProvisionEnv::from_system();
        let mut stderr = io::stderr();
        let status_writer: Option<&mut dyn io::Write> =
            if as_json { None } else { Some(&mut stderr) };
        let resolved = resolve_z3(!cli_opts.no_download, false, status_writer, &env);
        if let Some(bin) = resolved.executable_path {
            z3.binary = bin;
        } else {
            let msg = resolved
                .error
                .unwrap_or_else(|| "Z3 solver is unavailable.".to_string());
            if as_json {
                let report = VerifyReport::tool_error(msg);
                let out = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
                println!("{out}");
                return Ok(false);
            }
            return Err(msg);
        }
    }
    let opts = VerifyOptions {
        z3,
        check_only,
        attestations_path: cli_opts.attestations,
        coverage: cli_opts.completeness.coverage,
        min_coverage: cli_opts.completeness.min_coverage,
        mutation: cli_opts.completeness.mutation,
        min_mutation: cli_opts.completeness.min_mutation,
        ..VerifyOptions::default()
    };
    let report = verify_paths(paths, &opts).map_err(|e| e.to_string())?;

    if as_json {
        let out = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        println!("{out}");
    } else {
        print_human_report(&report);
    }

    Ok(report.passed)
}
