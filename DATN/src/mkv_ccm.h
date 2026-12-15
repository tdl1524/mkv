#ifndef MKV_CCM_H
#define MKV_CCM_H

#include <stdint.h>
#include <stddef.h>
#include "mkv_core.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Tham số MKV-CCM theo RFC 3610 / NIST SP 800-38C, khối 128 bit */
#define CCM_TAG_LEN      16                    /* M = 16 byte (t = 128 bit) */
#define CCM_LEN_FIELD    2                     /* L = q = 2 byte */
#define CCM_NONCE_LEN    (15 - CCM_LEN_FIELD)  /* n = 13 byte */
#define CCM_MAX_PT_LEN   0xFFFFu               /* 2^(8L) - 1 = 65535 byte */

/* Cấu trúc nonce 13 byte: Device ID (6) | Session ID (3) | Counter (4) */
#define CCM_DEVID_LEN    6
#define CCM_SESSION_LEN  3
#define CCM_COUNTER_LEN  4

/* Flags (RFC 3610 mục 2.2): bit7 = 0, bit6 = Adata, bit5-3 = (M-2)/2, bit2-0 = L-1 */
#define CCM_FLAG_ADATA   0x40
#define CCM_FLAG_M       ((((CCM_TAG_LEN) - 2) / 2) << 3)
#define CCM_FLAG_L       ((CCM_LEN_FIELD) - 1)

/* Lõi MKV đọc khối qua con trỏ u32, nên mọi bộ đệm 16 byte phải căn lề 4 byte */
#if defined(__GNUC__)
#define MKV_ALIGN4 __attribute__((aligned(4)))
#else
#define MKV_ALIGN4
#endif

typedef struct {
    uint32_t rKey[80] MKV_ALIGN4;
    int      keylen;
} mkv_ccm_ctx_t;

/* Trả về 1 nếu thành công, 0 nếu lỗi (giữ quy ước của bản cũ) */
int  mkv_ccm_init(mkv_ccm_ctx_t *ctx, const uint8_t *key, int keylen);

/* session_id chỉ dùng 24 bit thấp */
void mkv_ccm_generate_nonce(uint8_t *nonce,
                            const uint8_t *device_id_6bytes,
                            uint32_t session_id,
                            uint32_t counter);

int  mkv_ccm_encrypt(mkv_ccm_ctx_t *ctx,
                     const uint8_t *nonce,
                     const uint8_t *aad, size_t aad_len,
                     const uint8_t *pt,  size_t pt_len,
                     uint8_t *ct, uint8_t *tag);

/* Tag sai: xóa pt về 0 và trả về 0 */
int  mkv_ccm_decrypt(mkv_ccm_ctx_t *ctx,
                     const uint8_t *nonce,
                     const uint8_t *aad, size_t aad_len,
                     const uint8_t *ct,  size_t ct_len,
                     const uint8_t *tag,
                     uint8_t *pt);

#ifdef __cplusplus
}
#endif

#endif