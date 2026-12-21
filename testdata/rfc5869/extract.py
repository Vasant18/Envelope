#!/usr/bin/env python3
"""Extract the seven HKDF test cases of RFC 5869, appendix A, into vectors.json.

    curl -sO https://www.rfc-editor.org/rfc/rfc5869.txt
    python3 extract.py rfc5869.txt > vectors.json

Every value is copied as hex from the RFC's text. Nothing is computed here.
"""
import json
import re
import sys

text = open(sys.argv[1]).read().split("\n")
start = next(i for i, l in enumerate(text) if l.startswith("A.1.  Test Case 1"))
body = [l for l in text[start:] if not l.startswith("Krawczyk") and not l.startswith("RFC 5869") and "\f" not in l]

cases, cur, field = [], None, None
for l in body:
    if re.match(r"^A\.\d+\.  Test Case \d+", l):
        cur = {"name": l.strip()}
        cases.append(cur)
        field = None
        continue
    if cur is None:
        continue
    m = re.match(r"^   (Hash|IKM|salt|info|L|PRK|OKM)\s*= (.*)$", l)
    if m:
        field, val = m.group(1), m.group(2)
        if field == "Hash":
            cur["hash"] = val.strip()
        elif field == "L":
            cur["length"] = int(val)
        else:
            val = re.sub(r"\(\d+ octets\)", "", val).strip()
            if val.startswith("0x"):
                cur[field.lower()] = val[2:]
            elif val.startswith("(0 octets)") or val == "":
                cur[field.lower()] = ""
            else:  # "not provided"
                cur[field.lower()] = None
        continue
    m = re.match(r"^          ([0-9a-f]+)( \(\d+ octets\))?$", l)
    if m and field in ("IKM", "salt", "info", "PRK", "OKM"):
        cur[field.lower()] += m.group(1)

assert len(cases) == 7, len(cases)
json.dump(cases, sys.stdout, indent=1)
print()
