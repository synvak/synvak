#!/usr/bin/env bash
set -euo pipefail

# Enforce ADR-0004 file size limits on production Rust sources:
# - Soft target: 250 lines
# - Hard maximum: 350 lines

SOFT_LIMIT=250
HARD_LIMIT=350
failed=0

while IFS= read -r file; do
    [ -z "$file" ] && continue
    lines=$(wc -l < "$file" | tr -d '[:space:]')
    if [ "$lines" -gt "$HARD_LIMIT" ]; then
        echo "ERROR: $file has $lines lines (hard limit: $HARD_LIMIT)" >&2
        failed=1
    elif [ "$lines" -gt "$SOFT_LIMIT" ]; then
        echo "WARN: $file has $lines lines (soft target: $SOFT_LIMIT)"
    fi
done < <(git ls-files 'crates/*/src/*.rs' 'crates/*/src/**/*.rs')

exit "$failed"
