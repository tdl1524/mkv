import os, time, csv
from cryptography.hazmat.primitives.ciphers.aead import AESCCM

SIZES = [16, 64, 256, 1024]
ITERS = 1000

def bench(size, iters):
    key, nonce, aad, pt = os.urandom(32), os.urandom(13), os.urandom(20), os.urandom(size)
    aes = AESCCM(key, tag_length=16)
    
    t0 = time.perf_counter()
    for _ in range(iters): ct = aes.encrypt(nonce, pt, aad)
    t1 = time.perf_counter()
    for _ in range(iters): aes.decrypt(nonce, ct, aad)
    t2 = time.perf_counter()
    
    enc_ms = (t1 - t0) * 1000.0 / iters
    dec_ms = (t2 - t1) * 1000.0 / iters
    mbps = (size * 8.0 * iters) / (t1 - t0) / 1e6
    return enc_ms, dec_ms, mbps

with open("bench_aes.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["platform", "algo", "size", "op", "val"])
    for s in SIZES:
        e, d, m = bench(s, ITERS)
        w.writerow(["Ubuntu", "AES-CCM", s, "enc", f"{e:.6f}"])
        w.writerow(["Ubuntu", "AES-CCM", s, "dec", f"{d:.6f}"])
        w.writerow(["Ubuntu", "AES-CCM", s, "throughput", f"{m:.6f}"])
        print(f"AES size={s} enc={e:.4f}ms dec={d:.4f}ms thr={m:.2f}Mbps")
