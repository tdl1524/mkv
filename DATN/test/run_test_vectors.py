#!/usr/bin/env python3
import ctypes
import time
import sys
import os

# Đường dẫn tới thư viện (sửa lại nếu cần)
LIB_PATH = "../src/libmkv_core.so" 

if not os.path.exists(LIB_PATH):
    print(f"Lỗi: Không tìm thấy file {LIB_PATH}")
    sys.exit(1)

lib = ctypes.CDLL(LIB_PATH)

# Khai báo hàm C
lib.KeyExpansion128.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_ubyte), ctypes.POINTER(ctypes.c_uint)]
lib.KeyExpansion128.restype = ctypes.c_int

lib.InvKeyExpansion128.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_ubyte), ctypes.POINTER(ctypes.c_uint)]
lib.InvKeyExpansion128.restype = ctypes.c_int

lib.EncryptOneBlock128.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_uint), ctypes.POINTER(ctypes.c_ubyte), ctypes.POINTER(ctypes.c_ubyte)]
lib.EncryptOneBlock128.restype = ctypes.c_int

lib.DecryptOneBlock128.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_uint), ctypes.POINTER(ctypes.c_ubyte), ctypes.POINTER(ctypes.c_ubyte)]
lib.DecryptOneBlock128.restype = ctypes.c_int

def hex_str(b):
    return ' '.join(f'{x:02X}' for x in b)

# Danh sách Test Vectors theo TCVN 14263:2024
vectors = [
    {
        "name": "[A.1.1] MKV-128/128 (7 vòng)",
        "key": bytes.fromhex("000102030405060708090a0b0c0d0e0f"),
        "plaintext": bytes.fromhex("ffeeddccbbaa99887766554433221100"),
        "expected": bytes.fromhex("f2795ecba8f4d887f539ee8d8df1141d")
    },
    {
        "name": "[A.1.2] MKV-128/192 (8 vòng)",
        "key": bytes.fromhex("000102030405060708090a0b0c0d0e0f1011121314151617"),
        "plaintext": bytes.fromhex("ffeeddccbbaa99887766554433221100"),
        "expected": bytes.fromhex("d8e0a9a2994b4622d837676b7a54bfe2")
    },
    {
        "name": "[A.1.3] MKV-128/256 (9 vòng)",
        "key": bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
        "plaintext": bytes.fromhex("ffeeddccbbaa99887766554433221100"),
        "expected": bytes.fromhex("893f15625e29414002725c12781a7a34")
    }
]

print("KICH BAN - KIEM CHUNG MKV-128 VOI TEST VECTOR TCVN 14263:2024")
print("==========================================================================")

for v in vectors:
    print(f"\n{v['name']}")
    print(f"Plaintext : {hex_str(v['plaintext'])}")
    print(f"Key       : {hex_str(v['key'])}")
    print(f"Expected  : {hex_str(v['expected'])}")

    key_len_bits = len(v['key']) * 8
    
    key_arr = (ctypes.c_ubyte * len(v['key'])).from_buffer_copy(v['key'])
    pt_arr = (ctypes.c_ubyte * len(v['plaintext'])).from_buffer_copy(v['plaintext'])
    
    out_enc = (ctypes.c_ubyte * 16)()
    out_dec = (ctypes.c_ubyte * 16)()

    rKey = (ctypes.c_uint * 100)()
    irKey = (ctypes.c_uint * 100)()

    # Sinh khóa
    lib.KeyExpansion128(key_len_bits, key_arr, rKey)
    lib.InvKeyExpansion128(key_len_bits, key_arr, irKey)

    # Đo thời gian Mã hóa (Lặp 1000 lần để lấy thời gian trung bình)
    iters = 1000
    t0 = time.perf_counter_ns()
    for _ in range(iters):
        lib.EncryptOneBlock128(key_len_bits, rKey, pt_arr, out_enc)
    t1 = time.perf_counter_ns()
    enc_time_us = (t1 - t0) / 1000.0 / iters

    # Đo thời gian Giải mã
    t0 = time.perf_counter_ns()
    for _ in range(iters):
        lib.DecryptOneBlock128(key_len_bits, irKey, out_enc, out_dec)
    t1 = time.perf_counter_ns()
    dec_time_us = (t1 - t0) / 1000.0 / iters

    actual_enc = bytes(out_enc)
    actual_dec = bytes(out_dec)

    print(f"Actual(enc): {hex_str(actual_enc)}")
    print(f"Actual(dec): {hex_str(actual_dec)}")

    enc_ok = "PASS" if actual_enc == v['expected'] else "FAIL"
    dec_ok = "PASS" if actual_dec == v['plaintext'] else "FAIL"

    print(f"Enc time   : {enc_time_us:.2f} us")
    print(f"Dec time   : {dec_time_us:.2f} us")