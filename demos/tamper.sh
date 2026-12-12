#!/usr/bin/env bash
# U3, tamper evidence: every change to a sealed file is detected, and a failed open never
# leaves plaintext at the destination.
#
#   demos/tamper.sh            (builds afterq if AFTERQ is unset)
#
# Experimental, unaudited. Don't use AfterQ to protect real data.
source "$(dirname "$0")/lib.sh"

say "A key pair and a file of three 64 KiB chunks"
run "$AFTERQ" keygen -o k.key >/dev/null
head -c 200000 /dev/urandom > data.bin
run "$AFTERQ" seal -r k.key.pub -c "files/data.bin" --allow-experimental -o data.pqe data.bin
expect_ok "the untouched file opens" \
    "$AFTERQ" open -k k.key -c "files/data.bin" -o out.bin data.pqe
check "and gives the original" cmp -s data.bin out.bin
rm -f out.bin

HL=$(header_len data.pqe)
SIZE=$(file_size data.pqe)
CHUNK=$(( 65536 + 16 ))   # a full chunk on the wire: 64 KiB of ciphertext and a tag
echo "header ${HL} bytes, payload $(( SIZE - HL )) bytes"

# Opening must fail with MESSAGE and leave no out.bin.
refused() {
    local what="$1" message="$2" file="$3" ctx="${4:-files/data.bin}"
    expect_fail "$what" "$message" "$AFTERQ" open -k k.key -c "$ctx" -o out.bin "$file"
    check "  ... and leaves no output file" test ! -e out.bin
}

say "Changed bytes"
cp data.pqe t.pqe; put_byte t.pqe 6 21
refused "chunk size out of range (2^21): rejected before any key is used" "malformed" t.pqe
cp data.pqe t.pqe; flip_bit t.pqe 6
refused "chunk size 2^16 changed to 2^17 (header_mac fails)" "decryption failed" t.pqe
cp data.pqe t.pqe; flip_bit t.pqe 20
refused "payload nonce changed (header_mac fails)" "decryption failed" t.pqe
cp data.pqe t.pqe; flip_bit t.pqe $(( HL - 1 ))
refused "header_mac changed" "decryption failed" t.pqe
cp data.pqe t.pqe; flip_bit t.pqe $(( HL + 100 ))
refused "a payload bit in the first chunk" "decryption failed" t.pqe
cp data.pqe t.pqe; flip_bit t.pqe $(( SIZE - 1 ))
refused "the last tag" "decryption failed" t.pqe

say "Truncation, extension and reordering"
head -c $(( SIZE - 1 )) data.pqe > t.pqe
refused "one byte cut from the end" "decryption failed" t.pqe
head -c $(( HL + 2 * CHUNK )) data.pqe > t.pqe
refused "the last chunk dropped" "decryption failed" t.pqe
cat data.pqe > t.pqe; printf 'x' >> t.pqe
refused "a byte appended" "decryption failed" t.pqe
{ head -c "$HL" data.pqe
  dd if=data.pqe bs=1 skip=$(( HL + CHUNK )) count="$CHUNK" 2>/dev/null
  dd if=data.pqe bs=1 skip="$HL" count="$CHUNK" 2>/dev/null
  tail -c +$(( HL + 2 * CHUNK + 1 )) data.pqe; } > t.pqe
check "the reordered file has the same size" test "$(file_size t.pqe)" -eq "$SIZE"
refused "chunks 1 and 2 swapped" "decryption failed" t.pqe

say "Object swap: two files sealed to the same key, each bound to its own name"
printf 'invoice 42: pay 100\n' > a.txt
printf 'invoice 43: pay 1000000\n' > b.txt
run "$AFTERQ" seal -r k.key.pub -c "invoices/42" --allow-experimental -o 42.pqe a.txt
run "$AFTERQ" seal -r k.key.pub -c "invoices/43" --allow-experimental -o 43.pqe b.txt
refused "invoice 43's file opened as invoice 42" "decryption failed" 43.pqe "invoices/42"
expect_ok "each opens under its own name" \
    "$AFTERQ" open -k k.key -c "invoices/42" -o out.bin 42.pqe

finish
