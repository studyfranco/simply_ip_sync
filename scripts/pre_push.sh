#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

rustc --version
cargo clippy --version

# Regenerate the gitignored lockfile first so tests, banned-crate checks, and cargo-audit
# all validate the exact same fresh dependency resolution.
rm -f Cargo.lock && cargo generate-lockfile --quiet
[ -f Cargo.lock ] || cargo generate-lockfile --quiet
check_uncompiled() {
    local label="$1"; shift
    local out err_file err rc
    err_file="$(mktemp)"
    rc=0
    out="$(CARGO_TERM_COLOR=never "$@" 2>"$err_file")" || rc=$?
    err="$(cat "$err_file")"
    rm -f -- "$err_file"
    if [[ "$rc" -eq 0 ]]; then
        if [[ -n "$out" ]]; then
            echo "ERROR: Forbidden dependency '${label}' detected in dependency tree:" >&2
            printf '%s\n' "$out" >&2
            exit 1
        fi
        if [[ "$err" != *"warning: nothing to print."* ]]; then
            echo "ERROR: Unexpected empty output from '$*' (stderr: $err)" >&2
            exit 1
        fi
    else
        if [[ "$rc" -ne 101 || "$err" != *"did not match any packages"* ]]; then
            echo "ERROR: Unexpected '$*' failure (rc=$rc, stderr: $err)" >&2
            exit 1
        fi
    fi
}
check_uncompiled chrono cargo tree --prefix none --format '{p}' --target all -i chrono
check_uncompiled arrow cargo tree --prefix none --format '{p}' --target all -i arrow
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
