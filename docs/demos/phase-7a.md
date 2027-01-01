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

It needs a clone of the repository, Python 3.11 or later, and no accounts or secrets:

```sh
python3 -m venv /tmp/afterq-demo
/tmp/afterq-demo/bin/python -m pip install afterq
cargo install --locked afterq-cli          # for the last part; it is skipped without the command
/tmp/afterq-demo/bin/python -I examples/python/run_notebook.py examples/python/demo.ipynb
```

`run_notebook.py` runs the code cells in order without Jupyter, and fails if any of them does. The
notebook also opens in Jupyter, with the package installed in its kernel. `cargo xtask python` builds
and tests the package and runs the notebook too, as CI does.

## Output

Keys and fingerprints differ on every run.

```text
[1] afterq 0.2.1 with the Rust library 0.2.1
reads PQE1
[2] -----BEGIN AFTERQ PUBLIC KEY-----
UFFQMf56UcM6G/FzFesjvNNmBJo7mtdByjQYs/KfpKEJa7gaJ1zGDXxXZwRtvesX
pMF ...
fingerprint: 34f3f2baf05c303d8243204ff3ecf95c465155ddc461a789801950160e4458a8
SecretKey(X-Wing, key_id 34f3f2baf05c303d8243204ff3ecf95c, [REDACTED])
[3] 21 bytes sealed into 2957
alice reads b'the quarterly numbers'
bob reads b'the quarterly numbers'
[4] no opt-in: PolicyError: refused by policy (allow_experimental is False)
someone else's key: NoRecipientError: no recipient stanza for this key
another context: CryptoError: cryptographic operation failed
one bit changed: CryptoError: cryptographic operation failed
[5] restored: the same 5000000 bytes
truncated: CryptoError: cryptographic operation failed
left behind: nothing
[6] $ afterq open -k alice.key -c backups/1 -o from-python archive.pqe
the command opened Python's file
$ afterq keygen -o carol.key
$ afterq seal -r carol.key.pub --allow-experimental -o for-carol.pqe archive
Python opened the command's file
[7]
```

Timings are in [benchmarks-python.md](../benchmarks-python.md).
