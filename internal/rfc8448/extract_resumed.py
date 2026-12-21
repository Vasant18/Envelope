#!/usr/bin/env python3
"""Extract the values of RFC 8448, section 4 (the resumed handshake) into
resumed.json, so the Go tests can use them.

    curl -sO https://www.rfc-editor.org/rfc/rfc8448.txt
    python3 extract_resumed.py rfc8448.txt > resumed.json

Every value is copied as hex from the RFC's text. Nothing is computed here.
"""
import json
import re
import sys

lines = open(sys.argv[1]).read().split("\n")
start = next(i for i, l in enumerate(lines) if l.startswith("4.  Resumed 0-RTT"))
end = next(i for i, l in enumerate(lines) if l.startswith("5.  HelloRetryRequest"))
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


def derivation(title, n=0):
    b = nth(title, n)
    return {"prk": hexof(b["PRK"]), "hash": hexof(b.get("hash", "")) if "empty" not in b.get("hash", "") else "",
            "info": hexof(b["info"]), "expanded": hexof(b["expanded"])}


binder = nth("client: calculate PSK binder")
out = {
    "client_x25519_private": hexof(nth("client: create an ephemeral x25519")["private key"]),
    "client_x25519_public": hexof(nth("client: create an ephemeral x25519")["public key"]),
    "psk": hexof(nth('client: extract secret "early"')["IKM"]),
    "early_secret": hexof(nth('client: extract secret "early"')["secret"]),
    "client_hello_prefix": hexof(nth("client: construct a ClientHello")["ClientHello"]),
    "binder_hash": hexof(binder["binder hash"]),
    "binder_prk": hexof(binder["PRK"]),
    "binder_info": hexof(binder["info"]),
    "binder_finished_key": hexof(binder["expanded"]),
    "binder": hexof(binder["finished"]),
    "client_hello": hexof(nth("client: send handshake record")["payload"]),
    "server_x25519_private": hexof(nth("server: create an ephemeral x25519")["private key"]),
    "server_x25519_public": hexof(nth("server: create an ephemeral x25519")["public key"]),
    "server_hello": hexof(nth("server: construct a ServerHello")["ServerHello"]),
    "handshake_secret_ikm": hexof(nth('server: extract secret "handshake"')["IKM"]),
    "handshake_secret": hexof(nth('server: extract secret "handshake"')["secret"]),
    "master_secret": hexof(nth('server: extract secret "master"')["secret"]),
    "client_handshake_traffic": derivation('server: derive secret "tls13 c hs traffic"'),
    "server_handshake_traffic": derivation('server: derive secret "tls13 s hs traffic"'),
    "encrypted_extensions": hexof(nth("server: construct an EncryptedExtensions")["EncryptedExtensions"]),
    "server_finished": hexof(nth("server: construct a Finished")["Finished"]),
    "server_hello_record": hexof(nth("server: send handshake record", 0)["complete record"]),
    "server_flight_payload": hexof(nth("server: send handshake record", 1)["payload"]),
    "server_flight_record": hexof(nth("server: send handshake record", 1)["complete record"]),
    "client_application_traffic": derivation('server: derive secret "tls13 c ap traffic"'),
    "server_application_traffic": derivation('server: derive secret "tls13 s ap traffic"'),
}
print(json.dumps(out, indent=1))
