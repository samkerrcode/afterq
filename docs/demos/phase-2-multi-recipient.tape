# VHS tape: U2, team file sharing (demos/multi-recipient.sh).
# Render from the repository root:  cargo build --release -p afterq-cli && vhs docs/demos/phase-2-multi-recipient.tape
Output docs/demos/phase-2-multi-recipient.gif
Require bash

Set Shell "bash"
Set FontSize 14
Set Width 1400
Set Height 900

Hide
Type "export AFTERQ=$PWD/target/release/afterq && clear" Enter
Show
Type "demos/multi-recipient.sh" Enter
Sleep 15s
