#include <Arduino.h>
#include <mbedtls/ccm.h>
#include <esp_system.h>
#include "mkv_ccm.h" 

// --- Hàm chạy test AES ---
static void bench_aes(size_t len, int iters) {
    uint8_t key[32], nonce[13], aad[20], tag[16];
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)esp_random();
    for (int i = 0; i < 13; i++) nonce[i] = (uint8_t)esp_random();
    for (int i = 0; i < 20; i++) aad[i] = (uint8_t)esp_random();

    uint8_t *pt = (uint8_t *)malloc(len);
    uint8_t *ct = (uint8_t *)malloc(len);
    uint8_t *out = (uint8_t *)malloc(len);
    for (size_t i = 0; i < len; i++) pt[i] = (uint8_t)esp_random();

    mbedtls_ccm_context ctx;
    mbedtls_ccm_init(&ctx);
    mbedtls_ccm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key, 256);

    unsigned long t0 = micros();
    for (int i = 0; i < iters; i++) {
        mbedtls_ccm_encrypt_and_tag(&ctx, len, nonce, 13, aad, 20, pt, ct, tag, 16);
    }
    unsigned long t1 = micros();

    for (int i = 0; i < iters; i++) {
        mbedtls_ccm_auth_decrypt(&ctx, len, nonce, 13, aad, 20, ct, out, tag, 16);
    }
    unsigned long t2 = micros();

    mbedtls_ccm_free(&ctx);
    free(pt); free(ct); free(out);

    double enc_ms = (t1 - t0) / 1000.0 / iters;
    double dec_ms = (t2 - t1) / 1000.0 / iters;
    double mbps = (len * 8.0 * iters) / ((t1 - t0) / 1e6) / 1e6;

    Serial.printf("AES-CCM,ESP32,%u,enc,%.6f\n", (unsigned)len, enc_ms);
    Serial.printf("AES-CCM,ESP32,%u,dec,%.6f\n", (unsigned)len, dec_ms);
    Serial.printf("AES-CCM,ESP32,%u,throughput,%.6f\n", (unsigned)len, mbps);
}

// --- Hàm chạy test MKV ---
static void bench_mkv(size_t len, int iters) {
    uint8_t key[32], nonce[13], aad[20], tag[16];
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)esp_random();
    for (int i = 0; i < 13; i++) nonce[i] = (uint8_t)esp_random();
    for (int i = 0; i < 20; i++) aad[i] = (uint8_t)esp_random();

    uint8_t *pt = (uint8_t *)malloc(len);
    uint8_t *ct = (uint8_t *)malloc(len);
    uint8_t *out = (uint8_t *)malloc(len);
    for (size_t i = 0; i < len; i++) pt[i] = (uint8_t)esp_random();

    // 1. Khởi tạo Context (Ngữ cảnh) theo đúng chuẩn trong file mkv_ccm.h
    mkv_ccm_ctx_t ctx;
    mkv_ccm_init(&ctx, key, 256); // Truyền địa chỉ &ctx, key và độ dài key (bit)

    unsigned long t0 = micros();
    for (int i = 0; i < iters; i++) {
        // 2. Truyền &ctx vào hàm
        mkv_ccm_encrypt(&ctx, nonce, aad, 20, pt, len, ct, tag);
    }
    unsigned long t1 = micros();

    for (int i = 0; i < iters; i++) {
        // 2. Truyền &ctx vào hàm
        mkv_ccm_decrypt(&ctx, nonce, aad, 20, ct, len, tag, out);
    }
    unsigned long t2 = micros();

    // Không cần free() vì ctx được cấp phát trên stack (biến cục bộ)
    free(pt); free(ct); free(out);

    double enc_ms = (t1 - t0) / 1000.0 / iters;
    double dec_ms = (t2 - t1) / 1000.0 / iters;
    double mbps = (len * 8.0 * iters) / ((t1 - t0) / 1e6) / 1e6;

    Serial.printf("MKV-CCM,ESP32,%u,enc,%.6f\n", (unsigned)len, enc_ms);
    Serial.printf("MKV-CCM,ESP32,%u,dec,%.6f\n", (unsigned)len, dec_ms);
    Serial.printf("MKV-CCM,ESP32,%u,throughput,%.6f\n", (unsigned)len, mbps);
}

void setup() {
    Serial.begin(115200);
    delay(1000);
    Serial.println("platform,algo,size,op,ms_or_mbps"); // Header cho file CSV
    
    size_t sizes[] = {16, 64, 256, 1024};
    int iters = 200; // Chạy 200 lần
    
    for (size_t s : sizes) {
        bench_aes(s, iters);
        delay(100);
        bench_mkv(s, iters);
        delay(100);
    }
    Serial.println("--- DA HOAN THANH ---");
}

void loop() {}