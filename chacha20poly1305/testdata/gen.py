#!/usr/bin/env python3
"""Make openssl.json: random ChaCha20 and Poly1305 cases, with OpenSSL's answers.

    python3 gen.py > openssl.json

OpenSSL's `enc -chacha20` takes a 16-byte IV that is the 32-bit block counter
(little-endian) followed by the 12-byte nonce. `openssl mac poly1305` takes
the 32-byte one-time key. The inputs come from os.urandom; run it again for new ones.
"""
import json
import os
import random
import subprocess

rng = random.Random(os.urandom(8))


def run(args, data):
    return subprocess.run(args, input=data, capture_output=True, check=True).stdout


chacha, poly = [], []
for i in range(60):
    key, nonce = os.urandom(32), os.urandom(12)
    counter = rng.choice([0, 1, 2, 7, 0xFFFFFF, rng.getrandbits(32) & 0xFFFF0000])
    n = rng.choice([0, 1, 15, 16, 17, 63, 64, 65, 127, 128, 129, 200, rng.randrange(0, 500)])
    plain = os.urandom(n)
    iv = counter.to_bytes(4, "little") + nonce
    cipher = run(["openssl", "enc", "-chacha20", "-K", key.hex(), "-iv", iv.hex(), "-nosalt"], plain)
    assert len(cipher) == n
    chacha.append({"key": key.hex(), "nonce": nonce.hex(), "counter": counter, "plaintext": plain.hex(), "ciphertext": cipher.hex()})

for i in range(60):
    key = os.urandom(32)
    n = rng.choice([0, 1, 15, 16, 17, 31, 32, 33, 64, 100, 200, rng.randrange(0, 600)])
    msg = os.urandom(n)
    out = run(["openssl", "mac", "-macopt", "hexkey:" + key.hex(), "poly1305"], msg).decode().strip().lower()
    assert len(out) == 32, out
    poly.append({"key": key.hex(), "message": msg.hex(), "tag": out})

print(json.dumps({"openssl": subprocess.run(["openssl", "version"], capture_output=True).stdout.decode().strip(),
                  "chacha20": chacha, "poly1305": poly}, indent=1))
