from pathlib import Path

# Đường dẫn tới file server.crt (nằm cùng thư mục với file này)
crt_path = Path("server.crt") 

# Đường dẫn tới file root_ca.h cần tạo (sửa lại nếu thư mục của bạn khác)
# Nếu file root_ca.h của bạn nằm trong thư mục include thì sửa thành Path("include/root_ca.h")
h_path = Path("root_ca.h") 

if not crt_path.exists():
    print("LỖI: Không tìm thấy file server.crt trong thư mục hiện tại!")
else:
    # Đọc nội dung và xóa ký tự xuống dòng thừa của Windows (\r)
    cert = crt_path.read_text(encoding="utf-8").replace("\r", "").strip()
    
    # Tạo nội dung file header C++
    header = f"""#pragma once
static const char ROOT_CA[] = R"EOF(
{cert}
)EOF";
"""
    # Ghi đè file root_ca.h
    h_path.write_text(header, encoding="utf-8", newline="\n")
    print(f"THÀNH CÔNG: Đã cập nhật file {h_path.absolute()}")