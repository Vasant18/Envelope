#!/usr/bin/env python3
"""Extract the values of RFC 8448, section 5 (HelloRetryRequest) into
hrr.json, so the Go tests can use them.

    curl -sO https://www.rfc-editor.org/rfc/rfc8448.txt
    python3 extract_hrr.py rfc8448.txt > hrr.json

Every value is copied as hex from the RFC's text. Nothing is computed here.
"""
import json
import re
import sys

lines = open(sys.argv[1]).read().split("\n")
start = next(i for i, l in enumerate(lines) if l.startswith("5.  HelloRetryRequest"))
end = next(i for i, l in enumerate(lines) if l.startswith("6.  Client Authentication"))
body = [l for l in lines[start:end]
        if not l.startswith("Thomson") and not l.startswith("RFC 8448") and "\f" not in l]

blocks = []  # (title, {field: hex})
field = None
for l in body:
    m = re.match(r"^   \{(client|server)\}  (.*)$", l)
    if m:
        blocks.append((m.group(1) + ": " + m.group(2), {}))
        field = None
        continue
    if not blocks:
        continue
    m = re.match(r"^      ([A-Za-z][A-Za-z0-9 \-\(\)]*?)(?: \((\d+) octets\))?:\s+(.*)$", l)
    if m and not l.startswith("         "):
        field = m.group(1).strip()
        blocks[-1][1][field] = blocks[-1][1].get(field, "") + m.group(3) + " "
        continue
    m = re.match(r"^         ([0-9a-f ]+)$", l)
    if m and field:
        blocks[-1][1][field] += m.group(1) + " "


def hexof(s):
    return "".join(s.split())


def nth(title_start, n=0):
    found = [b for b in blocks if b[0].startswith(title_start)]
    return found[n][1]


out = {
    "client_x25519_private": hexof(nth("client: create an ephemeral x25519")["private key"]),
    "client_x25519_public": hexof(nth("client: create an ephemeral x25519")["public key"]),
    "client_hello_1": hexof(nth("client: construct a ClientHello", 0)["ClientHello"]),
    "hello_retry_request": hexof(nth("server: construct a ServerHello", 0)["ServerHello"]),
    "client_p256_private": hexof(nth("client: create an ephemeral P-256")["private key"]),
    "client_p256_public": hexof(nth("client: create an ephemeral P-256")["public key"]),
    "client_hello_2": hexof(nth("client: construct a ClientHello", 1)["ClientHello"]),
    "server_p256_private": hexof(nth("server: create an ephemeral P-256")["private key"]),
    "server_p256_public": hexof(nth("server: create an ephemeral P-256")["public key"]),
    "server_hello": hexof(nth("server: construct a ServerHello", 1)["ServerHello"]),
    "handshake_secret_ikm": hexof(nth('server: extract secret "handshake"')["IKM"]),
    "handshake_secret": hexof(nth('server: extract secret "handshake"')["secret"]),
    "early_secret": hexof(nth('server: extract secret "early"')["secret"]),
}
for label, key in (("tls13 c hs traffic", "client_handshake_traffic"), ("tls13 s hs traffic", "server_handshake_traffic")):
    b = nth('server: derive secret "%s"' % label)
    out[key] = {"prk": hexof(b["PRK"]), "hash": hexof(b["hash"]), "info": hexof(b["info"]), "expanded": hexof(b["expanded"])}

print(json.dumps(out, indent=1))
