"""Kịch bản 3, phép thử 2: sửa nonce, tăng Counter thêm 1 để qua tầng kiểm tra Counter.
Giữ nguyên AAD, ciphertext, tag.
Kỳ vọng: HTTP 400 Tag verification failed nếu gói gốc còn mới (dưới ngưỡng thời gian của
server); HTTP 408 Replay detected (timestamp) nếu gói gốc đã cũ hơn ngưỡng đó."""
    # Sửa Counter trong Nonce (byte 9..12, số nguyên 4 byte big-endian).
    # QUAN TRỌNG: phải cộng trên cả 4 byte, không chỉ byte cuối (nonce[12]).
    # Nếu chỉ cộng byte cuối, khi byte đó đúng bằng 0xFF, phép (b+1)&0xFF cho ra 0x00
    # mà không nhớ sang byte trước, làm Counter tổng thể GIẢM thay vì tăng, khiến gói
    # bị chặn ở tầng Counter (409) thay vì đi tiếp tới tầng xác thực tag như dự định.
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
        print("Cách dùng: python3 replay_nonce_mod.py baseline_<keylen>.json")
        sys.exit(1)
    with open(sys.argv[1], encoding="utf-8") as f:
        data = json.load(f)
    pkt = data[-1] if isinstance(data, list) else data
    nonce = bytearray(b64d(pkt["nonce"]))
    orig_counter = int.from_bytes(nonce[9:13], "big")
    new_counter = orig_counter + 1
    nonce[9:13] = new_counter.to_bytes(4, "big")
    pkt["nonce"] = b64e(bytes(nonce))
    print(f"Counter nonce goc : {orig_counter}")
    print(f"Counter nonce moi : {new_counter}")

    code, text = post(pkt)
    print(f"HTTP status: {code}")
    try:
        print(f"Response  : {json.loads(text)}")
    except Exception:
        print(f"Response  : {text}")

    print("Ky vong   : HTTP 400 Tag verification failed (goi con moi) "
          "hoac HTTP 408 Replay detected timestamp (goi da cu hon nguong cua server)")


if __name__ == "__main__":
    main()
