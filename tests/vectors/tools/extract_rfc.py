"""Transcribe RFC 5869 (HKDF) and RFC 4231 (HMAC-SHA2) test cases into a CAVP-style
`Key = value` text file. Usage: extract_rfc.py rfc5869|rfc4231 <rfc.txt> <out.rsp>"""
import re, sys
kind, src, out = sys.argv[1:4]
text = [l.rstrip("\n").replace("\f", "") for l in open(src, encoding="utf-8")]
text = [l for l in text if not re.match(r"^(RFC \d+ |Krawczyk|Nystrom)", l)]

def cases(header_re, stop_re):
    out, cur = [], None
    for l in text:
        m = re.match(header_re, l)
        if m:
            cur = {"Case": m.group(1), "lines": []}
            out.append(cur)
            continue
        if cur is not None and re.match(stop_re, l):
            cur = None
        if cur is not None:
            cur["lines"].append(l)
    return out

def fields(lines, names):
    """Join continuation lines: a field starts with `Name =` and continues on
    indented lines containing only hex (plus optional parenthesised comments)."""
    res, key = {}, None
    for l in lines:
        m = re.match(r"^\s+([A-Za-z0-9-]+)\s*=?\s*(?:0x)?([0-9a-fA-F]*)\s*(\(.*\))?\s*$", l)
        if m and m.group(1) in names:
            key = m.group(1)
            res[key] = m.group(2).lower()
            continue
        m = re.match(r"^\s+([0-9a-fA-F]+)\s*(\(.*\))?\s*$", l)
        if key and m:
            res[key] += m.group(1).lower()
        else:
            key = None
    return res

w = []
if kind == "rfc5869":
    w += ["# RFC 5869, Appendix A: HKDF test cases 1-7, transcribed without change.",
          "# Source: https://www.rfc-editor.org/rfc/rfc5869.txt (retrieved 2026-12-10)",
          "# `Hash` names the hash function; the harness skips hashes that are not registered.", ""]
    for c in cases(r"^A\.\d+\.\s+Test Case (\d+)", r"^(A\.\d+\.|Appendix|Author)"):
        hash_ = next(re.search(r"Hash = (\S+)", l).group(1) for l in c["lines"] if "Hash =" in l)
        f = fields(c["lines"], ["IKM", "salt", "info", "L", "PRK", "OKM"])
        L = next(re.search(r"L\s+=\s+(\d+)", l).group(1) for l in c["lines"] if re.search(r"^\s+L\s+=", l))
        w += [f"Case = {c['Case']}", f"Hash = {hash_}", f"IKM = {f['IKM']}", f"salt = {f.get('salt','')}",
              f"info = {f.get('info','')}", f"L = {L}", f"PRK = {f['PRK']}", f"OKM = {f['OKM']}", ""]
        assert len(f["OKM"]) == 2 * int(L)
else:
    w += ["# RFC 4231, Section 4: HMAC-SHA-224/256/384/512 test cases 1-7, transcribed without change.",
          "# Source: https://www.rfc-editor.org/rfc/rfc4231.txt (retrieved 2026-12-10)",
          "# `Truncate` (bits) is set for test case 5, whose outputs are truncated to 128 bits.", ""]
    names = ["Key", "Data", "HMAC-SHA-224", "HMAC-SHA-256", "HMAC-SHA-384", "HMAC-SHA-512"]
    for c in cases(r"^4\.\d+\.\s+Test Case (\d+)", r"^(4\.\d+\.|5\.)"):
        f = fields(c["lines"], names)
        assert "Key" in f, (c["Case"], c["lines"][:8])
        w.append(f"Case = {c['Case']}")
        if any("truncation of output to 128 bits" in l for l in c["lines"]):
            w.append("Truncate = 128")
        w += [f"{n} = {f[n]}" for n in names] + [""]
open(out, "w").write("\n".join(w))
print(out, sum(1 for l in w if l.startswith("Case =")), "cases")
