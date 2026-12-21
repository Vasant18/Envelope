#!/usr/bin/env python3
"""Extract the test vectors of RFC 8439 (ChaCha20 and Poly1305) into vectors.json.

    curl -sO https://www.rfc-editor.org/rfc/rfc8439.txt
    python3 extract.py rfc8439.txt > vectors.json

Every value is copied as hex from the RFC's text. Nothing is computed here.
"""
import json
import re
import sys

lines = [l for l in open(sys.argv[1]).read().split("\n")
         if not l.startswith("Nir") and not l.startswith("RFC 8439") and "\f" not in l]


def find(pat, frm=0):
    return next(i for i in range(frm, len(lines)) if re.match(pat, lines[i]))


def region(start_pat, end_pat, frm=0):
    s = find(start_pat, frm)
    return lines[s:find(end_pat, s + 1)]


COLON = re.compile(r"^\s+((?:[0-9a-f]{2}:)*[0-9a-f]{2}:?)$")
PLAIN = re.compile(r"^\s+((?:[0-9A-Fa-f]{2} ?)+)$")
ROW = re.compile(r"^\s+(\d{3})\s+((?:[0-9a-f]{2} )*[0-9a-f]{2})(?:\s{2}.*)?$")
LABEL = re.compile(r"^\s+([A-Za-z0-9][A-Za-z0-9 \-\(\)/\.']*):\s*$")
INLINE = re.compile(r"^\s+([A-Za-z][A-Za-z ]*?) = (\d+)\s*$")


def blocks(text):
    """Labelled hexdumps and 'name = number' lines of one region."""
    out, label = {}, None
    for l in text:
        m = ROW.match(l)
        if m and label:
            out[label] += m.group(2).replace(" ", "")
            continue
        m = COLON.match(l)
        if m and label:
            out[label] += m.group(1).replace(":", "")
            continue
        m = PLAIN.match(l)
        if m and label in ("R", "S", "data", "tag"):
            out[label] += m.group(1).replace(" ", "").lower()
            continue
        m = LABEL.match(l) or re.match(r"^\s+(R|S|data|tag|The ChaCha20 Key|Plaintext):{0,2}\s*$", l)
        if m:
            label = m.group(1).strip()
            out[label] = out.get(label, "")
            continue
        m = INLINE.match(l)
        if m:
            out[m.group(1).strip()] = int(m.group(2))
            label = None
    return out


def vectors(text):
    parts, cur = [], None
    for l in text:
        if re.match(r"^\s+Test Vector #\d+:", l):
            cur = []
            parts.append(cur)
        elif cur is not None:
            cur.append(l)
    return [blocks(p) for p in parts]


a1 = vectors(region(r"^A\.1\.  The ChaCha20 Block", r"^A\.2\.  ChaCha20 Encryption"))
a2 = vectors(region(r"^A\.2\.  ChaCha20 Encryption", r"^A\.3\.  Poly1305 Message"))
a3 = vectors(region(r"^A\.3\.  Poly1305 Message", r"^A\.4\.  Poly1305 Key"))
a4 = vectors(region(r"^A\.4\.  Poly1305 Key", r"^A\.5\.  ChaCha20-Poly1305 AEAD"))
a5 = blocks(region(r"^A\.5\.  ChaCha20-Poly1305 AEAD", r"^Appendix B|^Acknowledgements|^Authors"))
aead = blocks(region(r"^2\.8\.2\.  Example and Test Vector for AEAD", r"^3\.  Implementation Advice"))
quarter = region(r"^2\.1\.1\.  Test Vector for the ChaCha Quarter Round", r"^2\.2\.  A Quarter Round")
words = [m.group(1) for l in quarter for m in [re.match(r"^\s+[abcd] = 0x([0-9a-f]{8})$", l)] if m]
assert len(words) == 8, words

assert len(a1) == 5 and len(a2) == 3 and len(a3) == 11 and len(a4) == 3, (len(a1), len(a2), len(a3), len(a4))
for v in a1:
    assert len(v["Key"]) == 64 and len(v["Nonce"]) == 24 and len(v["Keystream"]) == 128, v.keys()
for v in a2:
    assert len(v["Key"]) == 64 and len(v["Nonce"]) == 24 and len(v["Plaintext"]) == len(v["Ciphertext"])


def pick(d, *names):
    for n in names:
        if n in d:
            return d[n]
    sys.exit("none of %s in %s" % (names, sorted(d)))


def poly(v):
    if "One-time Poly1305 Key" in v:
        d = {"key": v["One-time Poly1305 Key"], "text": v["Text to MAC"], "tag": v["Tag"]}
    else:  # vectors 5 to 11 give r and s separately; the key is r then s
        d = {"key": v["R"] + v["S"], "text": v["data"], "tag": v["tag"]}
    assert len(d["key"]) == 64 and len(d["tag"]) == 32, d
    return d


out = {
    "quarter_round": {"in": words[:4], "out": words[4:]},
    "block": [{"key": v["Key"], "nonce": v["Nonce"], "counter": pick(v, "Block Counter"), "keystream": v["Keystream"]} for v in a1],
    "encrypt": [{"key": v["Key"], "nonce": v["Nonce"], "counter": pick(v, "Initial Block Counter"),
                 "plaintext": v["Plaintext"], "ciphertext": v["Ciphertext"]} for v in a2],
    "poly1305": [poly(v) for v in a3],
    "poly_key": [{"key": pick(v, "The ChaCha20 Key"), "nonce": pick(v, "The nonce"), "poly_key": pick(v, "Poly1305 one-time key")} for v in a4],
    "aead": {"plaintext": aead["Plaintext"], "aad": aead["AAD"], "key": aead["Key"], "iv": aead["IV"],
             "constant": aead["32-bit fixed-common part"], "poly_key": aead["Poly1305 Key"],
             "ciphertext": aead["Ciphertext"], "tag": pick(aead, "Tag", "Poly1305 Tag")},
    "decrypt": {"key": a5["The ChaCha20 Key"], "ciphertext": a5["Ciphertext"], "nonce": a5["The nonce"],
                "aad": a5["The AAD"], "tag": a5["Received Tag"], "plaintext": pick(a5, "Plaintext")},
}
json.dump(out, sys.stdout, indent=1, sort_keys=True)
print()
