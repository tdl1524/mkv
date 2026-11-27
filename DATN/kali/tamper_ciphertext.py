#!/usr/bin/env python3
"""
Buoc 4 cua Kich ban 3: sua 1 byte ciphertext cua ban tin da bat duoc,
roi ghi ra file moi de replay_attack.py gui len server.
Ky vong server tra ve 401 {"error": "tag_invalid"}.

Usage:
    python3 tamper_ciphertext.py <captured_json> <out_tampered_json>
"""
import sys
import json
import base64

if len(sys.argv) != 3:
    print("usage: tamper_ciphertext.py <captured_json> <out_tampered_json>")
    sys.exit(1)

src_path = sys.argv[1]
out_path = sys.argv[2]

with open(src_path, "r") as f:
    d = json.load(f)

if "ciphertext_b64" not in d:
    print("[-] file khong co truong 'ciphertext_b64', kiem tra lai dinh dang captured_telemetry.json")
    sys.exit(1)

ct = bytearray(base64.b64decode(d["ciphertext_b64"]))
ct[0] ^= 0x01
d["ciphertext_b64"] = base64.b64encode(bytes(ct)).decode()

with open(out_path, "w") as f:
    json.dump(d, f)

print(f"[+] da sua 1 byte dau cua ciphertext_b64, ghi ra {out_path}")
