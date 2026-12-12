# VHS tape (https://github.com/charmbracelet/vhs): the Phase 2 CLI quick tour.
# Render from the repository root:  cargo build --release -p afterq-cli && vhs docs/demos/phase-2-cli.tape
Output docs/demos/phase-2-cli.gif
Require target/release/afterq

Set Shell "bash"
Set FontSize 16
Set Width 1200
Set Height 720
Set TypingSpeed 40ms

Hide
Type "export PATH=$PWD/target/release:$PATH && cd $(mktemp -d) && clear" Enter
Show

Type "afterq keygen -o alice.key" Enter
Sleep 1500ms
Type "echo 'the quarterly numbers' > report.txt" Enter
Type "afterq seal -r alice.key.pub -c reports/q4 -o report.pqe report.txt" Enter
Sleep 2s
Type "afterq seal -r alice.key.pub -c reports/q4 --allow-experimental -o report.pqe report.txt" Enter
Sleep 1s
Type "afterq open -k alice.key -c reports/q4 report.pqe" Enter
Sleep 1500ms
Type "afterq open -k alice.key -c reports/q3 report.pqe" Enter
Sleep 2s
Type "afterq inspect report.pqe" Enter
Sleep 4s
