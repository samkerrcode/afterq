# Phase 1 demo: hello, seal

> Experimental, unaudited. Don't use AfterQ to protect real data. The `PQE1` format is
> provisional until its transcript has had an expert review (gate G1b).

**What it shows.** The envelope: one-shot `seal` and `open` to one recipient, bound to a
context the application chooses, in the `PQE1` format of [docs/SPEC.md](../SPEC.md). Opening
with another context, a flipped payload bit or another key fails before any plaintext is
released, and the demo prints where every byte of the envelope goes. Phase 1 also produced
the specification, the threat model and the golden test vectors
([ROADMAP.md › Phase 1](../../ROADMAP.md)).

## Run it

```sh
cargo run --release --example hello_seal      # or: just demo-hello-seal
cargo xtask vectors --check                   # the golden vectors match the code
cargo xtask kat --verbose                     # includes the PQE1 golden vectors
```

Since Phase 2 the demo also shows that sealing with an `Experimental` suite needs the
explicit opt-in (`SealPolicy::allow_experimental()`, decision D2.1).

## What you see

```text
AfterQ Phase 1 demo: hello, seal (experimental, unaudited)

recipient key   SecretKey(X-Wing, key_id 9f98855b924a3d534c36e4de6b8096a4, [REDACTED])
suite           Default: profile aes256gcm-sha256, recipient KEM X-Wing, DEK wrap HKDF-SHA256 + AES-256-GCM
context         "tenant-7/messages/2026-12-11/42"
message         "Meet at the usual place at nine."

[ ok ] the default seal policy refuses an Experimental suite (Error::Policy)
[ ok ] opens with the same context
[ ok ] another context fails, with no plaintext (Error::Crypto)
[ ok ] a flipped payload bit fails
[ ok ] another key finds no stanza (Error::NoRecipient)
[ ok ] the detached form opens too

where the 1320 bytes go:
      32  fixed header (magic, profile, chunk size, flags, nonce)
       4  header_len
       2  stanza count
       6  HPKE stanza: type and length
      22    algorithm IDs and key_id
    1122    KEM ciphertext (enc) with its length
      50    wrapped DEK with its length
       2  extension count (no extensions)
      32  header_mac
      32  payload: the message
      16  payload: one chunk tag
    1320  total: a 1272-byte header and a 48-byte payload
[ ok ] the breakdown adds up

PASS
```

The annotated hexdump of a golden object is in [SPEC.md § 13](../SPEC.md#13-golden-vectors-and-an-annotated-object).
Source: [examples/hello_seal.rs](../../examples/hello_seal.rs).
