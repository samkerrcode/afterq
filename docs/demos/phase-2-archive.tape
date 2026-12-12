# VHS tape: U1, archives and backups (demos/archive.sh, 1 GiB).
# Render from the repository root:  cargo build --release -p afterq-cli && vhs docs/demos/phase-2-archive.tape
Output docs/demos/phase-2-archive.gif
Require bash

Set Shell "bash"
Set FontSize 14
Set Width 1300
Set Height 800

Hide
Type "export AFTERQ=$PWD/target/release/afterq && clear" Enter
Show
Type "SIZE_MIB=1024 demos/archive.sh" Enter
Sleep 25s
