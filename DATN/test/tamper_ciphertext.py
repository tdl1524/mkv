"""Kịch bản 3: sửa 1 bit trường ciphertext của gói hợp lệ.
Trước khi sửa, tự tăng Counter trong nonce và cập nhật Timestamp trong AAD về giờ hiện
tại, để gói chắc chắn qua được hai tầng chống phát lại trước khi tới tầng xác thực tag.
Nhờ vậy HTTP 400 nhận được chắc chắn là do tag sai, không lẫn với lý do khác.
Kỳ vọng: HTTP 400 Tag verification failed."""
import base64
import json
import os
import sys
import time
import urllib.request
import urllib.error

SERVER_URL = os.environ.get("SERVER_URL", "http://192.168.15.15:5000/api/data")
def b64d(s): return base64.b64decode(s)
def b64e(b): return base64.b64encode(b).decode()
def flip_bit(data, byte_index=0, bit=0):
    b = bytearray(data)
    b[byte_index] ^= (1 << bit)
    return bytes(b)
def post(packet):
    body = json.dumps(packet).encode()
    req = urllib.request.Request(SERVER_URL, data=body, method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")
    except Exception as e:
        return 0, str(e)
def main():
    if len(sys.argv) < 2:
        print("Cách dùng: python3 tamper_ciphertext.py baseline_<keylen>.json")
        sys.exit(1)
    with open(sys.argv[1], encoding="utf-8") as f:
        data = json.load(f)
    pkt = data[-1] if isinstance(data, list) else data
    nonce = bytearray(b64d(pkt["nonce"]))
    nonce[9:13] = (int.from_bytes(nonce[9:13], "big") + 1).to_bytes(4, "big")
    aad = bytearray(b64d(pkt["aad"]))
    aad[6:10] = int(time.time()).to_bytes(4, "big")
    pkt["nonce"], pkt["aad"] = b64e(bytes(nonce)), b64e(bytes(aad))
    raw = b64d(pkt["ciphertext"])
    orig_byte = raw[0]
    new_raw = flip_bit(raw, 0, 0)
    pkt["ciphertext"] = b64e(new_raw)
    print(f"Byte ciphertext goc : {orig_byte:02X}")
    print(f"Byte ciphertext moi : {new_raw[0]:02X}")
    code, text = post(pkt)
    print(f"HTTP status: {code}")
    try:
        print(f"Response  : {json.loads(text)}")
    except Exception:
        print(f"Response  : {text}")
    print("Ky vong   : HTTP 400 Tag verification failed")
if __name__ == "__main__":
    main()
