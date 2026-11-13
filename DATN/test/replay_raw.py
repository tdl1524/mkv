"""Kịch bản 3, phép thử 1: phát lại nguyên gói, không sửa byte nào.
Kỳ vọng: HTTP 409 Replay detected (counter)."""
import base64
import json
import os
import sys
import urllib.request
import urllib.error

SERVER_URL = os.environ.get("SERVER_URL", "http://192.168.15.15:5000/api/data")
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
        print("Cách dùng: python3 replay_raw.py baseline_<keylen>.json")
        sys.exit(1)

    with open(sys.argv[1], encoding="utf-8") as f:
        data = json.load(f)
    pkt = data[-1] if isinstance(data, list) else data

    print(f"File      : {sys.argv[1]}")

    code, text = post(pkt)
    print(f"HTTP status: {code}")
    try:
        print(f"Response  : {json.loads(text)}")
    except Exception:
        print(f"Response  : {text}")

    print(f"Ky vong   : HTTP 409 Replay detected (counter)")


if __name__ == "__main__":
    main()
