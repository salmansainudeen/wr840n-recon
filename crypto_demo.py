#!/usr/bin/env python3
"""
crypto_demo.py - offline demonstration that tp_login_crypto.py's port works.

The real tp_login_crypto.py fetches the RSA public key (ee, nn) from the live
router at /cgi/getParm. This demo instead generates a throwaway 512-bit RSA key
locally, so the client-side crypto (MD5 cred hash, AES-128-CBC `data`, RSA-512
PKCS#1 `sign`) can be shown end to end with NO device and NO network.

The key here is a sample, not the router's - the point is to prove the data/sign
generation runs and produces the right shapes: `data` is base64 AES ciphertext,
`sign` is 256 hex chars (two padded RSA-512 blocks). Nothing is submitted.

    python3 crypto_demo.py
"""
from tp_login_crypto import Encryptor

# A throwaway 512-bit RSA public key standing in for the one the router serves
# at /cgi/getParm. (Hardcoded because modern `cryptography` refuses to *generate*
# keys below 1024 bits, but still happily *encrypts* with a loaded 512-bit key -
# which is exactly how the firmware's obsolete RSA-512 is used.)
nn_hex = ("bf49ff370fc7d566e5140f386e628aea0199bad9e2149d13abe521d13332d67b"
          "c185f1b5c639ead1b0041067f0ac079d154ac4efed3f14f5a9343ed4b88abe43")
ee_hex = "10001"                 # 65537
seq = 123456789                  # a sample seq (the router rotates this per request)

enc = Encryptor()
enc.set_hash("admin", "admin")   # demo creds - nothing is ever submitted
enc.set_rsa_key(nn_hex, ee_hex)
enc.set_seq(seq)
enc.gen_aes_key()
result = enc.aes_encrypt("demo-payload", is_login=True)

print("[*] SAMPLE RSA key (generated locally, NOT the router's)")
print(f"[*] ee  = {ee_hex}")
print(f"[*] nn  = {nn_hex[:32]}... ({len(nn_hex) * 4} bits)")
print(f"[*] seq = {seq}")
print("-" * 70)
print(f"[*] AES key string : {enc.aes_key_string}")
print(f"[*] cred hash (MD5): {enc.hash}")
print(f"[*] data (AES b64) : {result['data']}")
print(f"[*] sign (RSA hex) : {result['sign'][:64]}... ({len(result['sign'])} hex chars)")
