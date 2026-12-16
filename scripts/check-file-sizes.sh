#!/usr/bin/env bash
# Source file line-count gate (Bash 3.2+ / macOS / Linux / Git Bash compatible).
# Every production source file under SEARCH_GLOBS must stay <= MAX_LINES (default 500).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BASELINE_FILE="$ROOT_DIR/scripts/file-size-baseline.txt"
MAX_LINES="${MAX_LINES:-500}"

SEARCH_GLOBS=("crates/*/src" "examples/*/crates/*/src")

if [[ ! "$MAX_LINES" =~ ^[1-9][0-9]{0,8}$ ]]; then
  echo "ERROR: MAX_LINES must be a positive integer (got: '$MAX_LINES')." >&2
  exit 2
fi

lookup_baseline() {
  local target="$1"
  if [[ ! -f "$BASELINE_FILE" ]]; then
    return 1
  fi
  awk -v key="$target" '
    /^[[:space:]]*(#|$)/ { next }
    {
      cap = $1
      sub(/^[[:space:]]*[^[:space:]]+[[:space:]]+/, "")
      if ($0 == key) { print cap; found = 1; exit 0 }
    }
    END { if (!found) exit 1 }
  ' "$BASELINE_FILE"
}

tmp_list="$(mktemp)"
trap 'rm -f "$tmp_list"' EXIT

shopt -s nullglob
search_dirs=()
for pattern in "${SEARCH_GLOBS[@]}"; do
  for match in "$ROOT_DIR"/$pattern; do
    [[ -d "$match" ]] && search_dirs+=("$match")
  done
done
shopt -u nullglob

if (( ${#search_dirs[@]} == 0 )); then
  echo "ERROR: no source directories matched SEARCH_GLOBS under $ROOT_DIR." >&2
  exit 1
fi

find "${search_dirs[@]}" -type f -name '*.rs' -print0 > "$tmp_list"

checked=0
failures=0

while IFS= read -r -d '' file; do
  rel="${file#"$ROOT_DIR/"}"
  lines="$(awk 'END { print NR }' < "$file")"
  checked=$((checked + 1))

  if baseline_cap="$(lookup_baseline "$rel")"; then
    cap="$baseline_cap"
    is_baselined=1
  else
    cap="$MAX_LINES"
    is_baselined=0
  fi

  if (( lines > cap )); then
    printf 'FAIL  %5d > %5d  %s\n' "$lines" "$cap" "$rel"
    failures=$((failures + 1))
  elif (( is_baselined == 1 && lines + 25 <= cap )); then
    printf 'TIP   %5d <= %5d  %s (can ratchet baseline down!)\n' "$lines" "$cap" "$rel"
  fi
done < "$tmp_list"

if (( checked == 0 )); then
  echo "ERROR: File-size gate checked 0 source files under $ROOT_DIR." >&2
  exit 1
fi

if (( failures > 0 )); then
  echo ""
  echo "File-size gate failed: $failures file(s) exceeded their line limit (default $MAX_LINES)."
  echo "Decompose large modules into cohesive files by responsibility."
  exit 1
fi

echo "File-size gate passed (${checked} source files checked; default ceiling ${MAX_LINES} lines)."
