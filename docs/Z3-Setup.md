# Z3 Solver Setup & Auto-Provisioning

Plimsoll discharges `*.rs.v.md` contracts, panic-freedom obligations, and Mermaid `stateDiagram-v2` state machines using the [Z3](https://github.com/Z3Prover/z3) SMT solver.

## Resolution Precedence

The resolution order is formally verified in `crates/plimsoll-core/src/smt/policy.rs.v.md`:

1. **`PLIMSOLL_Z3`** — Explicit executable path override. Fails closed if the file is missing or not executable.
2. **`PATH` / System Install** — Existing `z3` executable on `PATH` (or standard Unix/Homebrew paths).
3. **Managed Cache** — Previously provisioned pinned binary in `~/.plimsoll/tools/z3/5.4.1/<rid>/` (or `$PLIMSOLL_HOME/tools/z3/`).
4. **Pinned Auto-Download** — Downloads the official `Z3Prover/z3` `5.4.1` archive over HTTPS, verifies its pinned SHA-256 digest in constant time, and atomically extracts `bin/z3` (plus allowlisted VC++ runtime DLLs on Windows) under a cross-process file lock.

## Supported Pinned Platforms (`z3` `5.4.1`)

| Platform | Architecture | RID | Archive |
| :--- | :--- | :--- | :--- |
| Linux (glibc 2.39+) | `x86_64` | `linux-x64` | `z3-5.4.1-x64-glibc-2.39.zip` |
| Linux (glibc 2.38+) | `aarch64` | `linux-arm64` | `z3-5.4.1-arm64-glibc-2.38.zip` |
| macOS (13.3+) | `aarch64` | `osx-arm64` | `z3-5.4.1-arm64-osx-13.3.zip` |
| macOS (13.3+) | `x86_64` | `osx-x64` | `z3-5.4.1-x64-osx-13.3.zip` |
| Windows | `x86_64` | `win-x64` | `z3-5.4.1-x64-win.zip` |
| Windows | `aarch64` | `win-arm64` | `z3-5.4.1-arm64-win.zip` |
| Windows | `x86` | `win-x86` | `z3-5.4.1-x86-win.zip` |

## CLI Commands & Environment Variables

```bash
# Detect existing Z3 or download and SHA-256-verify pinned Z3 5.4.1
cargo plimsoll setup

# Inspect-only mode (never downloads)
cargo plimsoll setup --check

# Force re-download of pinned Z3 into ~/.plimsoll/tools/z3/
cargo plimsoll setup --force

# Machine-readable JSON output
cargo plimsoll setup --json

# Run verification without allowing network downloads
cargo plimsoll verify --no-download ./crates
```

| Environment Variable | Effect |
| :--- | :--- |
| `PLIMSOLL_Z3` | Pin a specific `z3` executable path (fails closed if invalid). |
| `PLIMSOLL_HOME` | Override cache base directory (stores binaries under `$PLIMSOLL_HOME/tools/z3/`). |
| `PLIMSOLL_NO_DOWNLOAD` | Set to `1` or `true` to forbid network downloads in air-gapped/CI environments. |
