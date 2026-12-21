#!/usr/bin/env python3
"""Extract the values of RFC 8448, section 3 (the simple 1-RTT handshake) into
simple-1rtt.json, so the Go tests can use them.

    curl -sO https://www.rfc-editor.org/rfc/rfc8448.txt
    python3 extract.py rfc8448.txt > simple-1rtt.json

Every value is copied as hex from the RFC's text. Nothing is computed here.
"""
import json
import re
import sys

lines = open(sys.argv[1]).read().split("\n")
start = next(i for i, l in enumerate(lines) if l.startswith("3.  Simple 1-RTT"))
end = next(i for i, l in enumerate(lines) if l.startswith("4.  Resumed 0-RTT"))

# Drop the page headers and footers.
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
    s = s.strip()
    if s in ("0 (all zero octets)", "(empty)"):
        return ""
    return "".join(s.split())


def block(i, expect):
    title, fields = blocks[i]
    if expect not in title:
        sys.exit("block %d is %r, expected %r: the RFC's layout changed" % (i, title, expect))
    return {k: hexof(v) for k, v in fields.items()}


def derive(i, expect):
    b = block(i, expect)
    return {"prk": b["PRK"], "hash": b["hash"], "info": b["info"], "expanded": b["expanded"]}


def keys(i, expect):
    b = block(i, expect)
    return {"prk": b["PRK"], "key_info": b["key info"], "key": b["key expanded"],
            "iv_info": b["iv info"], "iv": b["iv expanded"]}


def finished(i, expect):
    b = block(i, expect)
    return {"base_key": b["PRK"], "info": b["info"], "finished_key": b["expanded"], "verify_data": b["finished"]}


out = {
    "client_x25519_private": block(0, "create an ephemeral x25519")["private key"],
    "client_x25519_public": block(0, "create an ephemeral x25519")["public key"],
    "client_hello": block(1, "ClientHello")["ClientHello"],
    "client_hello_record": block(2, "send handshake record")["complete record"],
    "early_secret": block(3, 'extract secret "early"')["secret"],
    "server_x25519_private": block(4, "create an ephemeral x25519")["private key"],
    "server_x25519_public": block(4, "create an ephemeral x25519")["public key"],
    "server_hello": block(5, "ServerHello")["ServerHello"],
    "derived_for_handshake": derive(6, 'derive secret for handshake "tls13 derived"'),
    "shared_secret": block(7, 'extract secret "handshake"')["IKM"],
    "handshake_secret": block(7, 'extract secret "handshake"')["secret"],
    "client_handshake_traffic": derive(8, '"tls13 c hs traffic"'),
    "server_handshake_traffic": derive(9, '"tls13 s hs traffic"'),
    "derived_for_master": derive(10, 'derive secret for master "tls13 derived"'),
    "master_secret": block(11, 'extract secret "master"')["secret"],
    "server_hello_record": block(12, "send handshake record")["complete record"],
    "server_handshake_keys": keys(13, "derive write traffic keys for handshake data"),
    "encrypted_extensions": block(14, "EncryptedExtensions")["EncryptedExtensions"],
    "certificate": block(15, "Certificate")["Certificate"],
    "certificate_verify": block(16, "CertificateVerify")["CertificateVerify"],
    "server_finished_calc": finished(17, 'calculate finished "tls13 finished"'),
    "server_finished": block(18, "Finished")["Finished"],
    "server_flight_payload": block(19, "send handshake record")["payload"],
    "server_flight_record": block(19, "send handshake record")["complete record"],
    "client_application_traffic": derive(20, '"tls13 c ap traffic"'),
    "server_application_traffic": derive(21, '"tls13 s ap traffic"'),
    "exporter_master": derive(22, '"tls13 exp master"'),
    "server_application_keys": keys(23, "derive write traffic keys for application data"),
    "client_handshake_keys": keys(24, "derive read traffic keys for handshake data"),
    "client_finished_calc": finished(39, 'calculate finished "tls13 finished"'),
    "client_finished": block(40, "Finished")["Finished"],
    "client_finished_record": block(41, "send handshake record")["complete record"],
    "client_application_keys": keys(42, "derive write traffic keys for application data"),
    "resumption_master": derive(43, '"tls13 res master"'),
    "resumption_secret": derive(47, 'generate resumption secret'),
    "new_session_ticket": block(48, "NewSessionTicket")["NewSessionTicket"],
    "new_session_ticket_record": block(49, "send handshake record")["complete record"],
    "client_application_data": block(51, "send application_data record")["payload"],
    "client_application_data_record": block(51, "send application_data record")["complete record"],
    "server_application_data_record": block(52, "send application_data record")["complete record"],
    "client_alert_record": block(53, "send alert record")["complete record"],
    "server_alert_record": block(54, "send alert record")["complete record"],
}
json.dump(out, sys.stdout, indent=1, sort_keys=True)
print()
