#!/usr/bin/env bash
set -u

dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
self="$(basename "${BASH_SOURCE[0]}")"

for f in "$dir"/*; do
    [ -f "$f" ] || continue
    base="$(basename "$f")"
    [ "$base" = "$self" ] && continue

    echo "=== $base ==="
    if command -v lsar >/dev/null 2>&1; then
        echo "-- lsar -t --"
        lsar -t "$f"
    fi
    if command -v deark >/dev/null 2>&1; then
        echo "-- deark -l --"
        deark -l "$f"
    fi
    echo
done
