import os, time, csv, ctypes

# Tự viết lại hàm wrapper để chắc chắn gọi được hàm encrypt/decrypt
lib = ctypes.CDLL("./libmkv_ccm.so")
lib.mkv_ccm_encrypt.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_char_p]
lib.mkv_ccm_decrypt.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_char_p]

SIZES = [16, 64, 256, 1024]
ITERS = 1000

def bench(size, iters):
    key, nonce, aad, pt = os.urandom(32), os.urandom(13), os.urandom(20), os.urandom(size)
    ct, tag, out = ctypes.create_string_buffer(size), ctypes.create_string_buffer(16), ctypes.create_string_buffer(size)

    t0 = time.perf_counter()
    for _ in range(iters): 
        lib.mkv_ccm_encrypt(key, nonce, aad, 20, pt, size, ct, tag)
    t1 = time.perf_counter()
    
    for _ in range(iters): 
        lib.mkv_ccm_decrypt(key, nonce, aad, 20, ct, size, tag, out)
    t2 = time.perf_counter()
    
    enc_ms = (t1 - t0) * 1000.0 / iters
    dec_ms = (t2 - t1) * 1000.0 / iters
    mbps = (size * 8.0 * iters) / (t1 - t0) / 1e6
    return enc_ms, dec_ms, mbps

with open("bench_mkv.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["platform", "algo", "size", "op", "val"])
    for s in SIZES:
        e, d, m = bench(s, ITERS)
        w.writerow(["Ubuntu", "MKV-CCM", s, "enc", f"{e:.6f}"])
        w.writerow(["Ubuntu", "MKV-CCM", s, "dec", f"{d:.6f}"])
        w.writerow(["Ubuntu", "MKV-CCM", s, "throughput", f"{m:.6f}"])
        print(f"MKV size={s} enc={e:.4f}ms dec={d:.4f}ms thr={m:.2f}Mbps")
