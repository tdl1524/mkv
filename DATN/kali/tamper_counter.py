#!/usr/bin/env python3
"""
Buoc 5 cua Kich ban 3: sua truong counter trong JSON (khong dung ciphertext),
vi counter nam trong AAD nen tag se sai du ciphertext khong doi.
Ky vong server tra ve 401 {"error": "tag_invalid"}.

Usage:
    python3 tamper_counter.py <captured_json> <out_tampered_json>
"""
import sys
import json

if len(sys.argv) != 3:
    print("usage: tamper_counter.py <captured_json> <out_tampered_json>")
    sys.exit(1)

src_path = sys.argv[1]
out_path = sys.argv[2]

with open(src_path, "r") as f:
    d = json.load(f)

if "counter" not in d:
    print("[-] file khong co truong 'counter', kiem tra lai dinh dang captured_telemetry.json")
    sys.exit(1)

d["counter"] += 1000

with open(out_path, "w") as f:
    json.dump(d, f)

print(f"[+] da tang counter them 1000 (gia tri moi: {d['counter']}), ghi ra {out_path}")
