#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

rustc --version
cargo clippy --version

# Regenerate the gitignored lockfile first so tests, banned-crate checks, and cargo-audit
# all validate the exact same fresh dependency resolution.
rm -f Cargo.lock && cargo generate-lockfile --quiet
check_uncompiled() {
    local label="$1"; shift
    local err_file out
    err_file="$(mktemp)"
    if out="$("$@" 2>"$err_file")"; then
        if [ -n "$out" ]; then
            echo "ERROR: forbidden crate '$label' detected in compiled dependency graph:" >&2
            printf '%s\n' "$out" >&2
            rm -f -- "$err_file"
            exit 1
        fi
        if ! grep -q 'warning: nothing to print\.' "$err_file"; then
            echo "ERROR: $label tree check returned empty stdout without 'nothing to print':" >&2
            cat "$err_file" >&2
            rm -f -- "$err_file"
            exit 1
        fi
    elif ! grep -q 'did not match any packages' "$err_file"; then
        echo "ERROR: $label tree check failed unexpectedly:" >&2
        cat "$err_file" >&2
        rm -f -- "$err_file"
        exit 1
    fi
    rm -f -- "$err_file"
}
check_uncompiled chrono cargo tree --target all -i chrono
check_uncompiled arrow cargo tree -i arrow
for banned in chrono-tz sea-orm-migration tokio-cron-scheduler; do
    if tree_out="$(cargo tree -i "$banned" 2>&1)"; then
        echo "ERROR: forbidden crate '$banned' detected in dependency tree:" >&2
        printf '%s\n' "$tree_out" >&2
        exit 1
    elif ! printf '%s\n' "$tree_out" | grep -q 'did not match any packages'; then
        echo "ERROR: cargo tree -i '$banned' failed unexpectedly:" >&2
        printf '%s\n' "$tree_out" >&2
        exit 1
    fi
done

cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings

test_log="$(mktemp "${TMPDIR:-.}/simply_ip_sync-tests.XXXXXX")"
trap 'rm -f "$test_log"' EXIT
cargo test "$@" 2>&1 | tee "$test_log"
awk '
    /^test result:/ {
        seen = 1
        if ($0 !~ /; 0 failed; 0 ignored;/) bad = 1
    }
    END {
        if (!seen || bad) {
            print "Expected every Cargo test suite to report 0 failed and 0 ignored" > "/dev/stderr"
            exit 1
        }
    }
' "$test_log"

# cargo#10801 / sea-orm 2.0.4 weak edge, uncompiled
cargo audit --deny warnings --ignore RUSTSEC-2026-0543
bash -n scripts/test_e2e.sh scripts/verify_req_traceability.sh
PYTHONDONTWRITEBYTECODE=1 python3 -B -m py_compile tests_blackbox/*.py
./scripts/verify_req_traceability.sh
