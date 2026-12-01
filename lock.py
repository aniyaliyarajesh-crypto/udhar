#!/usr/bin/env python3
"""KHODAL COMPUTER backup lock/unlock.

Lock:   KK_PASS=... python3 lock.py lock   plain.json  out.kkb
Unlock: KK_PASS=... python3 lock.py unlock in.kkb      plain.json

Format (JSON): {"app":"kankotri-locked","v":1,"kdf":"PBKDF2-SHA256","iter":250000,
                "salt":b64,"iv":b64,"ct":b64}   ct = AES-256-GCM(ciphertext||tag)
The billing app's "ફાઇલમાંથી પાછું લાવો" button opens these files with the same password.
"""
import base64, json, os, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

ITER = 250000
b64 = lambda b: base64.b64encode(b).decode()


def key(pw, salt, it):
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=it).derive(pw.encode())


def main():
    mode, src, dst = sys.argv[1:4]
    pw = os.environ.get("KK_PASS", "")
    if not pw:
        sys.exit("KK_PASS not set")
    data = open(src, "rb").read()
    if mode == "lock":
        json.loads(data)  # must be valid JSON
        salt, iv = os.urandom(16), os.urandom(12)
        ct = AESGCM(key(pw, salt, ITER)).encrypt(iv, data, None)
        out = {"app": "kankotri-locked", "v": 1, "kdf": "PBKDF2-SHA256", "iter": ITER,
               "salt": b64(salt), "iv": b64(iv), "ct": b64(ct)}
        open(dst, "w").write(json.dumps(out))
    elif mode == "unlock":
        j = json.loads(data)
        d = base64.b64decode
        pt = AESGCM(key(pw, d(j["salt"]), j["iter"])).decrypt(d(j["iv"]), d(j["ct"]), None)
        open(dst, "wb").write(pt)
    else:
        sys.exit("mode must be lock or unlock")


if __name__ == "__main__":
    main()
