#!/usr/bin/env bash
# U2, team file sharing: one file sealed to several recipients of different KEMs, the
# suite's recipient rule, and the algorithm status shown by `afterq inspect`.
#
#   demos/multi-recipient.sh            (builds afterq if AFTERQ is unset)
#
# Experimental, unaudited. Don't use AfterQ to protect real data.
source "$(dirname "$0")/lib.sh"

say "Three people make key pairs, each with a different post-quantum KEM"
run "$AFTERQ" keygen --kem x-wing -o alice.key
run "$AFTERQ" keygen --kem ml-kem-768 -o bob.key
run "$AFTERQ" keygen --kem ml-kem-1024 -o carol.key
run "$AFTERQ" keygen -o mallory.key >/dev/null

say "One file sealed to all three"
printf 'Q4 plan: ship the thing.\n' > plan.txt
expect_fail "sealing needs an explicit opt-in while every suite is Experimental" \
    "--allow-experimental" "$AFTERQ" seal -r alice.key.pub -o plan.pqe plan.txt
run "$AFTERQ" seal -r alice.key.pub -r bob.key.pub -r carol.key.pub \
    -c "team/plans/q4" --allow-experimental -o plan.pqe plan.txt
run "$AFTERQ" inspect plan.pqe

say "Each recipient opens it; someone else cannot"
for who in alice bob carol; do
    expect_ok "$who opens it" "$AFTERQ" open -k "$who.key" -c "team/plans/q4" -o "$who.txt" plan.pqe
    check "$who has the plan" cmp -s plan.txt "$who.txt"
done
expect_fail "mallory's key is not addressed" "not addressed" \
    "$AFTERQ" open -k mallory.key -c "team/plans/q4" plan.pqe
expect_fail "the right key with the wrong context fails" "decryption failed" \
    "$AFTERQ" open -k alice.key -c "team/plans/q3" plan.pqe

say "A suite constrains its recipients: Cnsa2 seals only to ML-KEM-1024"
expect_fail "cnsa2 refuses an X-Wing recipient" "does not seal to X-Wing" \
    "$AFTERQ" seal -s cnsa2 -r carol.key.pub -r alice.key.pub --allow-experimental -o c.pqe plan.txt
run "$AFTERQ" seal -s cnsa2 -r carol.key.pub --allow-experimental -o cnsa.pqe plan.txt
expect_ok "carol opens it, requiring the suite" \
    "$AFTERQ" open -k carol.key --require-suite cnsa2 -o carol-cnsa.txt cnsa.pqe
expect_fail "a Default file is refused when cnsa2 is required" "policy" \
    "$AFTERQ" open -k carol.key -c "team/plans/q4" --require-suite cnsa2 plan.pqe

finish
