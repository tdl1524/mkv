import os
import time
import csv
from cryptography.hazmat.primitives.ciphers.aead import AESCCM

SIZES = [16, 64, 256, 1024]
ITERS = 1000


def bench(size, iters):
    key = os.urandom(32)
    nonce = os.urandom(13)
    aad = os.urandom(20)
    pt = os.urandom(size)

    aes = AESCCM(key, tag_length=16)

    t0 = time.perf_counter()
    for _ in range(iters):
        ct = aes.encrypt(nonce, pt, aad)
    t1 = time.perf_counter()

    for _ in range(iters):
        aes.decrypt(nonce, ct, aad)
    t2 = time.perf_counter()

    enc_ms = (t1 - t0) * 1000.0 / iters
    dec_ms = (t2 - t1) * 1000.0 / iters
    mbps = (size * 8.0 * iters) / (t1 - t0) / 1e6

    return enc_ms, dec_ms, mbps


def main():
    out = "bench_aes_ccm_ubuntu.csv"
    with open(out, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["platform", "algo", "size", "op", "ms", "throughput_Mbps"])
        for s in SIZES:
            enc, dec, mbps = bench(s, ITERS)
            w.writerow(["Ubuntu", "AES-CCM", s, "enc", f"{enc:.6f}", ""])
            w.writerow(["Ubuntu", "AES-CCM", s, "dec", f"{dec:.6f}", ""])
            w.writerow(["Ubuntu", "AES-CCM", s, "throughput", "", f"{mbps:.3f}"])
            print(f"size={s} enc={enc:.6f}ms dec={dec:.6f}ms {mbps:.3f}Mbps")
    print("saved", out)


if __name__ == "__main__":
    main()