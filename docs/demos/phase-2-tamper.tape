# VHS tape: U3, tamper evidence (demos/tamper.sh).
# Render from the repository root:  cargo build --release -p afterq-cli && vhs docs/demos/phase-2-tamper.tape
Output docs/demos/phase-2-tamper.gif
Require bash

Set Shell "bash"
Set FontSize 14
Set Width 1300
Set Height 1000

Hide
Type "export AFTERQ=$PWD/target/release/afterq && clear" Enter
Show
Type "demos/tamper.sh" Enter
# Wait until the demo ends, then hold the last screen.
Wait+Screen@180s /PASS|FAIL/
Sleep 4s
