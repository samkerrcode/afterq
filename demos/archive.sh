#!/usr/bin/env bash
# U1, archives and backups: seal and open a large file with the CLI in constant memory.
#
#   demos/archive.sh               256 MiB
#   SIZE_MIB=4096 demos/archive.sh  the 4 GiB check (needs about 3x that in free space)
#
# Peak memory is measured with /usr/bin/time where it is available (-l on macOS, -v on
# GNU/Linux). Experimental, unaudited. Don't use AfterQ to protect real data.
source "$(dirname "$0")/lib.sh"
SIZE_MIB="${SIZE_MIB:-256}"

# Peak resident memory of a command in KiB, or empty if it cannot be measured.
peak_kib() {
    if /usr/bin/time -l true >/dev/null 2>&1; then
        /usr/bin/time -l "$@" 2>&1 >/dev/null | awk '/maximum resident set size/ { print int($1 / 1024) }'
    elif /usr/bin/time -v true >/dev/null 2>&1; then
        /usr/bin/time -v "$@" 2>&1 >/dev/null | awk -F: '/Maximum resident set size/ { gsub(/ /, "", $2); print $2 }'
    else
        "$@" >/dev/null
    fi
}

say "A ${SIZE_MIB} MiB file and a key pair"
dd if=/dev/zero bs=1048576 count="$SIZE_MIB" 2>/dev/null | tr '\0' 'A' > backup.tar
run "$AFTERQ" keygen -o backup.key

say "Seal, then open to a file (verified: renamed into place only after the last chunk)"
SEAL_KIB=$(peak_kib "$AFTERQ" seal -r backup.key.pub -c "backups/host-7/2026-12-11" \
    --allow-experimental -o backup.pqe backup.tar)
OPEN_KIB=$(peak_kib "$AFTERQ" open -k backup.key -c "backups/host-7/2026-12-11" \
    -o restored.tar backup.pqe)
ls -l backup.tar backup.pqe restored.tar | awk '{ print "  " $5 "  " $NF }'
check "the restored file is the original" cmp -s backup.tar restored.tar
if [ -n "$SEAL_KIB" ] && [ -n "$OPEN_KIB" ]; then
    echo "  peak memory: seal $(( SEAL_KIB / 1024 )) MiB, open $(( OPEN_KIB / 1024 )) MiB, for ${SIZE_MIB} MiB"
    check "memory stays flat (under 64 MiB)" test "$SEAL_KIB" -lt 65536 -a "$OPEN_KIB" -lt 65536
else
    echo "  (no /usr/bin/time with peak memory here; skipped the memory check)"
fi

say "A truncated backup never becomes a restored file"
rm -f restored.tar
head -c $(( $(file_size backup.pqe) - 1 )) backup.pqe > cut.pqe
expect_fail "opening the truncated file fails" "decryption failed" \
    "$AFTERQ" open -k backup.key -c "backups/host-7/2026-12-11" -o restored.tar cut.pqe
check "and leaves no restored.tar" test ! -e restored.tar

finish
