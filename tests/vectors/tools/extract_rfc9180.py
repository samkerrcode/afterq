"""Copy the RFC 9180 test vectors AfterQ can run into a smaller file, entries unchanged.

Keeps base mode (mode 0) with a KDF and AEAD in AfterQ's registry: HKDF-SHA256 (1) or
HKDF-SHA384 (2), and AES-256-GCM (2) or ChaCha20-Poly1305 (3). The classical KEMs of these
vectors are not in the registry; the runner checks the key schedule, encryptions and
exports from each vector's shared_secret, so no classical KEM is needed.

Usage: extract_rfc9180.py <upstream test-vectors.json> <out.json>"""
import json, sys
src, out = sys.argv[1:3]
vectors = json.load(open(src, encoding="utf-8"))
kept = [v for v in vectors if v["mode"] == 0 and v["kdf_id"] in (1, 2) and v["aead_id"] in (2, 3)]
with open(out, "w", encoding="utf-8") as fh:
    json.dump(kept, fh, indent=1)
    fh.write("\n")
print(len(vectors), "vectors read,", len(kept), "kept:",
      sorted({(v["kem_id"], v["kdf_id"], v["aead_id"]) for v in kept}))
