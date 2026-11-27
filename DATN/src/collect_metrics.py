import serial
import csv
import time
import re
import sys

SERIAL_PORT = 'COM3' 
BAUD_RATE = 115200
OUTPUT_CSV = 'encrypt_log.csv'

try:
    ser = serial.Serial(SERIAL_PORT, BAUD_RATE, timeout=1)
    print(f"Đã kết nối {SERIAL_PORT}. Đang lắng nghe log từ ESP32...")
    print(f"Dữ liệu sẽ được lưu vào: {OUTPUT_CSV}")
    print("(Nhấn Ctrl+C để dừng)")
except Exception as e:
    print(f"Lỗi mở cổng Serial: {e}")
    sys.exit(1)

# CẬP NHẬT REGEX: Thêm trường decrypt_ms
pattern = re.compile(r"device=(\d+)\s+counter=(\d+)\s+encrypt_ms=([\d.]+)\s+decrypt_ms=([\d.]+)")

with open(OUTPUT_CSV, mode='w', newline='') as file:
    writer = csv.writer(file)
    # CẬP NHẬT TIÊU ĐỀ: Thêm cột decrypt_ms
    writer.writerow(['timestamp', 'device_id', 'counter', 'encrypt_ms', 'decrypt_ms'])
    
    try:
        while True:
            line = ser.readline().decode('utf-8', errors='ignore').strip()
            if line:
                if "[METRIC]" in line:
                    match = pattern.search(line)
                    if match:
                        dev_id = match.group(1)
                        ctr = match.group(2)
                        enc_ms = match.group(3)
                        dec_ms = match.group(4) # Lấy thêm decrypt_ms
                        
                        ts = time.strftime('%Y-%m-%d %H:%M:%S')
                        
                        # Ghi 5 cột vào file CSV
                        writer.writerow([ts, dev_id, ctr, enc_ms, dec_ms])
                        
                        print(f"[{ts}] Ghi nhận: DEV={dev_id} | CTR={ctr} | Enc={enc_ms}ms | Dec={dec_ms}ms\n")
                else:
                    print(line)
                    
    except KeyboardInterrupt:
        print("\nĐã dừng thu thập dữ liệu.")
    finally:
        ser.close()
        print(f"Đã lưu toàn bộ dữ liệu vào {OUTPUT_CSV}")