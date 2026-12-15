#!/usr/bin/env python3
import sys
from pathlib import Path
import requests
import urllib3
# Ẩn cảnh báo chứng chỉ tự ký trong môi trường thí nghiệm.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
def main():
    if len(sys.argv) != 3:
        print("Cách dùng:")
        print("  python3 replay_attack.py <url> <captured_json>")
        print()
        print("Ví dụ:")
        print("  python3 replay_attack.py http://192.168.190.15:8080/api/telemetry telemetry_one.json")
        sys.exit(1)
    url = sys.argv[1]
    input_file = Path(sys.argv[2])

    if not input_file.is_file():
        print(f"Lỗi: Không tìm thấy file: {input_file}")
        sys.exit(1)
    try:
        captured = input_file.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"Lỗi đọc file: {exc}")
        sys.exit(1)
    try:
        response = requests.post(
            url,
            data=captured,
            headers={"Content-Type": "application/json"},
            verify=False,
            timeout=10,
        )
        print("status:", response.status_code)
        print("body:", response.text)
    except requests.RequestException as exc:
        print(f"Lỗi gửi request: {exc}")
        sys.exit(1)
if __name__ == "__main__":
    main()
