---
name: review-loop
description: >-
  Use this skill when the user asks to run an iterative multi-reviewer adversarial
  review-and-fix loop on a focused part of Plimsoll until no significant
  findings remain. Launches parallel read-only reviewers and a verifying fixer in
  rounds via `run_workflow` until convergence.
---

# Convergent Multi-Reviewer Audit & Fix Loop

Runs a bounded, iterative **Review → Triage & Fix → Verify** workflow on a focused slice of **Plimsoll** using `run_workflow` until zero significant findings remain.

## How It Works

Each round:
1. **Parallel Fresh Reviewers (`research` agents):** Fans out specialized read-only reviewers across the configured angles in `scripts/review_loop.py` (`REPO_CONFIG["default_angles"]`).
2. **Severity Filter:** Keeps only findings meeting `min_severity` (default: `high`). If none remain, the loop converges cleanly.
3. **Triage, Fix & Verify (`self` agent):** Deduplicates findings, verifies claims against actual code, fixes every confirmed bug, adds regression tests, and runs Plimsoll's verification gates.

## Invocation

Read the `run-workflow` skill if needed, then call `run_workflow`:

```json
{
  "ScriptPath": "/var/home/brad/source/repos/plimsoll/.agents/skills/review-loop/scripts/review_loop.py",
  "Cwd": "/var/home/brad/source/repos/plimsoll",
  "Description": "Convergent review loop on plimsoll-core SMT lowerer and capability analyzer",
  "Args": {
    "scope": [
      "crates/plimsoll-core/src"
    ],
    "focus": "Soundness of SMT-LIB2 lowering, panic/overflow proof obligations, and capability confinement bypasses",
    "min_severity": "high",
    "max_rounds": 4
  }
}
```
