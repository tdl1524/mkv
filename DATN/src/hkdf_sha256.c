#include "hkdf_sha256.h"
#include <mbedtls/md.h>
#include <string.h>

int hkdf_sha256(const uint8_t *salt, size_t salt_len,
                const uint8_t *ikm, size_t ikm_len,
                const uint8_t *info, size_t info_len,
                uint8_t *out, size_t out_len) {
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!md) return -1;
    if ((!salt && salt_len) || (!ikm && ikm_len) ||
        (!info && info_len) || (!out && out_len) ||
        out_len > 255u * 32u) {
        return -1;
    }

    uint8_t zero_salt[32] = {0};
    uint8_t prk[32];
    uint8_t block[32];
    if (salt_len == 0) {
        salt = zero_salt;
        salt_len = sizeof(zero_salt);
    }
    if (mbedtls_md_hmac(md, salt, salt_len, ikm, ikm_len, prk) != 0) {
        return -1;
    }

    mbedtls_md_context_t ctx;
    mbedtls_md_init(&ctx);
    int rc = mbedtls_md_setup(&ctx, md, 1);
    if (rc != 0) {
        mbedtls_md_free(&ctx);
        memset(prk, 0, sizeof(prk));
        return rc;
    }

    size_t written = 0;
    size_t previous_len = 0;
    uint8_t counter = 1;
    while (written < out_len) {
        rc = mbedtls_md_hmac_starts(&ctx, prk, sizeof(prk));
        if (rc == 0 && previous_len) {
            rc = mbedtls_md_hmac_update(&ctx, block, previous_len);
        }
        if (rc == 0 && info_len) {
            rc = mbedtls_md_hmac_update(&ctx, info, info_len);
        }
        if (rc == 0) {
            rc = mbedtls_md_hmac_update(&ctx, &counter, sizeof(counter));
        }
        if (rc == 0) {
            rc = mbedtls_md_hmac_finish(&ctx, block);
        }
        if (rc != 0) break;

        size_t copy_len = out_len - written;
        if (copy_len > sizeof(block)) copy_len = sizeof(block);
        memcpy(out + written, block, copy_len);
        written += copy_len;
        previous_len = sizeof(block);
        counter++;
    }

    mbedtls_md_free(&ctx);
    memset(prk, 0, sizeof(prk));
    memset(block, 0, sizeof(block));
    memset(zero_salt, 0, sizeof(zero_salt));
    return rc;
}