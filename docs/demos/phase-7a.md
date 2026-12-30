# Phase 7A demo: AfterQ from Python

> Experimental, unaudited. Don't use AfterQ to protect real data. The `PQE1` format is
> provisional until its transcript has had an expert review (gate G1b), and every suite is
> `Experimental`, so every sealing call needs `allow_experimental=True`.

Phase 7A adds the Python package `afterq`, a small binding over the published Rust library
([its README](../../crates/afterq-py/README.md), [ROADMAP.md](../../ROADMAP.md)). The demo is a
notebook, [`examples/python/demo.ipynb`](../../examples/python/demo.ipynb): keys and fingerprints, a
message to two recipients who use different KEMs, what is refused, files, and files exchanged with
the `afterq` command in both directions. GitHub shows it with its output.

## Run it

It needs Python 3.11 or later and no accounts or secrets. The package is not on PyPI yet, so build
it from the clone, which needs Rust:

```sh
python3 -m venv /tmp/afterq-demo
/tmp/afterq-demo/bin/pip install ./crates/afterq-py
cargo build --release -p afterq-cli        # for the last part; it is skipped without the command
AFTERQ_CLI=$PWD/target/release/afterq \
  /tmp/afterq-demo/bin/python -I examples/python/run_notebook.py examples/python/demo.ipynb
```

`run_notebook.py` runs the code cells in order without Jupyter, and fails if any of them does. The
notebook also opens in Jupyter, with the package installed in its kernel. `cargo xtask python` builds
and tests the package and runs the notebook too, as CI does.

## Output

Keys and fingerprints differ on every run.

```text
[1] afterq 0.2.0 with the Rust library 0.2.0
reads PQE1
[2] -----BEGIN AFTERQ PUBLIC KEY-----
UFFQMf56kAIPa8k7tQmylgdi09O7ZkaRfLtzx0tuWphPnQOmN4OY00g7P5y9Bmmy
4Em ...
fingerprint: 5fd05ae1676e7a274c38d039be6d1a194824e90ad6d81fa86ff8055361201266
SecretKey(X-Wing, key_id 5fd05ae1676e7a274c38d039be6d1a19, [REDACTED])
[3] 21 bytes sealed into 2957
alice reads b'the quarterly numbers'
bob reads b'the quarterly numbers'
[4] no opt-in: PolicyError: refused by policy (allow_experimental is False)
someone else's key: NoRecipientError: no recipient stanza for this key
another context: CryptoError: cryptographic operation failed
one bit changed: CryptoError: cryptographic operation failed
[5] restored: True
truncated: CryptoError: cryptographic operation failed
left behind: False
[6] $ afterq open -k alice.key -c backups/1 -o from-python archive.pqe
same data: True
$ afterq keygen -o carol.key
$ afterq seal -r carol.key.pub --allow-experimental -o for-carol.pqe archive
same data: True
[7]
```

Timings are in [benchmarks-python.md](../benchmarks-python.md).
