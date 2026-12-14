# Shared helpers for the AfterQ shell demos. Sourced, not run. Bash 3.2 compatible.
#
# AFTERQ names the afterq binary, for example one installed from crates.io with
# `cargo install --locked afterq-cli` (AFTERQ="$(command -v afterq)"). If unset, the demos
# build it from this checkout in release mode with cargo and use target/release/afterq.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [ -z "${AFTERQ:-}" ]; then
    cargo build --quiet --release --package afterq-cli --manifest-path "$ROOT/Cargo.toml"
    AFTERQ="$ROOT/target/release/afterq"
fi
WORK="$(mktemp -d "${TMPDIR:-/tmp}/afterq-demo.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"

FAILED=0

say() { printf '\n\033[1m%s\033[0m\n' "$*"; }

# Runs and shows a command.
run() {
    printf '$ %s\n' "$*" | sed "s#$AFTERQ#afterq#g"
    "$@"
}

# The command must succeed.
expect_ok() {
    local what="$1"; shift
    if "$@" >/dev/null 2>"$WORK/.err"; then
        printf '  [ok]   %s\n' "$what"
    else
        printf '  [FAIL] %s: %s\n' "$what" "$(cat "$WORK/.err")"
        FAILED=1
    fi
}

# The command must fail, and print MESSAGE on stderr.
expect_fail() {
    local what="$1" message="$2"; shift 2
    if "$@" >/dev/null 2>"$WORK/.err"; then
        printf '  [FAIL] %s: it succeeded\n' "$what"
        FAILED=1
    elif grep -q -- "$message" "$WORK/.err"; then
        printf '  [ok]   %s\n         %s\n' "$what" "$(head -1 "$WORK/.err")"
    else
        printf '  [FAIL] %s: %s\n' "$what" "$(cat "$WORK/.err")"
        FAILED=1
    fi
}

check() {
    local what="$1"; shift
    if "$@"; then printf '  [ok]   %s\n' "$what"; else printf '  [FAIL] %s\n' "$what"; FAILED=1; fi
}

# The unsigned byte at OFFSET of FILE.
byte_at() { od -An -tu1 -j "$2" -N1 "$1" | tr -d ' \n'; }

# Writes the byte VALUE (0-255) at OFFSET of FILE.
put_byte() {
    printf "\\$(printf '%03o' "$3")" | dd of="$1" bs=1 seek="$2" conv=notrunc 2>/dev/null
}

# Flips the lowest bit of the byte at OFFSET of FILE.
flip_bit() { put_byte "$1" "$2" $(( $(byte_at "$1" "$2") ^ 1 )); }

# header_len of a binary PQE1 file: the big-endian u32 at offset 32.
header_len() {
    local b0 b1 b2 b3
    b0=$(byte_at "$1" 32); b1=$(byte_at "$1" 33); b2=$(byte_at "$1" 34); b3=$(byte_at "$1" 35)
    echo $(( (b0 << 24) | (b1 << 16) | (b2 << 8) | b3 ))
}

file_size() { wc -c < "$1" | tr -d ' '; }

finish() {
    if [ "$FAILED" -eq 0 ]; then
        printf '\nPASS\n'
    else
        printf '\nFAIL\n'
        exit 1
    fi
}
