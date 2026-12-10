"""Extract X-Wing test vectors from the text of draft-connolly-cfrg-xwing-kem (Appendix C)."""
import json, re, sys
src, out = sys.argv[1], sys.argv[2]
lines = []
for raw in open(src, encoding="utf-8"):
    s = raw.replace("\f", "").rstrip("\n")
    if s.startswith("Internet-Draft") or s.startswith("Connolly, et al."):
        continue  # page header/footer
    lines.append(s)
start = next(i for i, l in enumerate(lines) if l.startswith("Appendix C."))
end = next(i for i, l in enumerate(lines) if l.startswith("Appendix D."))
body = lines[start + 2:end]
vectors, cur, key = [], {}, None
FIELDS = ("seed", "sk", "pk", "eseed", "ct", "ss")
for l in body:
    m = re.match(r"^(\w+)\s*([0-9a-f]*)\s*$", l)
    if m and m.group(1) in FIELDS:
        key = m.group(1)
        if key == "seed" and cur:
            vectors.append(cur); cur = {}
        cur[key] = m.group(2)
        continue
    h = l.strip()
    if key and re.fullmatch(r"[0-9a-f]+", h):
        cur[key] += h
    elif h:
        key = None
if cur:
    vectors.append(cur)
for v in vectors:
    assert set(v) == set(FIELDS), v.keys()
    assert len(v["seed"]) == 64 and len(v["sk"]) == 64 and len(v["pk"]) == 2432
    assert len(v["eseed"]) == 128 and len(v["ct"]) == 2240 and len(v["ss"]) == 64
json.dump(vectors, open(out, "w"), indent=2)
open(out, "a").write("\n")
print(f"{len(vectors)} vectors")
