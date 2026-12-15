import serial
import sys
import time

SERIAL_PORT = 'COM3'  
BAUD_RATE = 115200
OUTPUT_CSV = 'bench_esp32.csv'

try:
    ser = serial.Serial(SERIAL_PORT, BAUD_RATE, timeout=1)
    print(f"Đã kết nối {SERIAL_PORT}. Đang chờ ESP32 chạy Benchmark...")
    print(f"Dữ liệu sẽ được tự động lưu vào: {OUTPUT_CSV}")
    print("Hãy nhấn nút EN (Reset) trên mạch ESP32 ngay bây giờ...\n")
except Exception as e:
    print(f"Lỗi mở cổng Serial: {e}")
    print("Hãy kiểm tra lại tên cổng COM hoặc tắt Serial Monitor của PlatformIO/Arduino đi nhé!")
    sys.exit(1)

with open(OUTPUT_CSV, mode='w', newline='') as file:
    try:
        while True:
            line = ser.readline().decode('utf-8', errors='ignore').strip()
            if line:
                # Bỏ qua các dòng log rác của hệ thống (như NTP, WiFi)
                # Chỉ lấy các dòng bắt đầu bằng AES-CCM, MKV-CCM hoặc dòng Header
                if line.startswith("AES-CCM") or line.startswith("MKV-CCM"):
                    file.write(line + "\n")
                    file.flush()  # Ghi ngay lập tức để không bị mất dữ liệu
                    print(f"Ghi nhận: {line}")
                elif line.startswith("platform,algo,size"):
                    # Ghi dòng tiêu đề (Header) vào đầu file
                    file.write(line + "\n")
                    print(f"Đã tạo Header: {line}")
                elif "DA HOAN THANH" in line:
                    print("\nESP32 đã chạy xong toàn bộ bài Benchmark!")
                    print(f"Dữ liệu đã được lưu an toàn tại file: {OUTPUT_CSV}")
                    break
                else:
                    # Các log khác in ra màn hình để theo dõi (không ghi vào CSV)
                    if "platform,algo" not in line:
                        print(f"[ESP32 Log] {line}")
                    
    except KeyboardInterrupt:
        print("\nĐã dừng thu thập dữ liệu thủ công.")
    finally:
        ser.close()