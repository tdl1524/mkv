#include "mkv_ccm.h"
#include <string.h>

/* ---------- Khối mã cơ sở ---------- */
static void block_encrypt(const mkv_ccm_ctx_t *ctx,
                          const uint8_t *in, uint8_t *out) {
    /* in và out phải căn lề 4 byte. Lõi nạp hết 'in' trước khi ghi 'out' nên in == out hợp lệ. */
    EncryptOneBlock128(ctx->keylen, (unsigned int *)ctx->rKey,
                       (unsigned char *)in, (unsigned char *)out);
}

/* ---------- CBC-MAC dạng luồng ---------- */
typedef struct {
    const mkv_ccm_ctx_t *ctx;
    uint8_t Y[16]   MKV_ALIGN4;
    uint8_t buf[16] MKV_ALIGN4;
    size_t  fill;
} cbcmac_t;

static void mac_process(cbcmac_t *m) {
    for (int i = 0; i < 16; i++) m->Y[i] ^= m->buf[i];
    block_encrypt(m->ctx, m->Y, m->Y);
    m->fill = 0;
}

static void mac_absorb(cbcmac_t *m, const uint8_t *d, size_t len) {
    while (len > 0) {
        size_t n = 16 - m->fill;
        if (n > len) n = len;
        memcpy(m->buf + m->fill, d, n);
        m->fill += n; d += n; len -= n;
        if (m->fill == 16) mac_process(m);
    }
}

/* Đệm 0 đến bội số của 16 byte */
static void mac_pad(cbcmac_t *m) {
    if (m->fill > 0) {
        memset(m->buf + m->fill, 0, 16 - m->fill);
        mac_process(m);
    }
}

/* T = CBC-MAC(B0 | mã hóa độ dài AAD | AAD | đệm | PT | đệm) */
static void ccm_mac(const mkv_ccm_ctx_t *ctx,
                    const uint8_t *nonce,
                    const uint8_t *aad, size_t aad_len,
                    const uint8_t *pt,  size_t pt_len,
                    uint8_t *T) {
    cbcmac_t m;
    m.ctx = ctx; m.fill = 0;

    uint8_t B0[16] MKV_ALIGN4;
    B0[0] = (uint8_t)((aad_len > 0 ? CCM_FLAG_ADATA : 0) | CCM_FLAG_M | CCM_FLAG_L);
    memcpy(B0 + 1, nonce, CCM_NONCE_LEN);
    B0[14] = (uint8_t)((pt_len >> 8) & 0xFF);
    B0[15] = (uint8_t)( pt_len       & 0xFF);
    block_encrypt(ctx, B0, m.Y);

    if (aad_len > 0) {
        uint8_t hdr[6];
        size_t hl;
        if (aad_len < 0xFF00u) {            /* 0 < a < 2^16 - 2^8 */
            hdr[0] = (uint8_t)(aad_len >> 8);
            hdr[1] = (uint8_t)(aad_len);
            hl = 2;
        } else {                            /* 2^16 - 2^8 <= a < 2^32 */
            uint32_t a = (uint32_t)aad_len;
            hdr[0] = 0xFF; hdr[1] = 0xFE;
            hdr[2] = (uint8_t)(a >> 24); hdr[3] = (uint8_t)(a >> 16);
            hdr[4] = (uint8_t)(a >> 8);  hdr[5] = (uint8_t)(a);
            hl = 6;
        }
        mac_absorb(&m, hdr, hl);
        mac_absorb(&m, aad, aad_len);
        mac_pad(&m);
    }
    mac_absorb(&m, pt, pt_len);
    mac_pad(&m);
    memcpy(T, m.Y, 16);
}

/* Ai = Flags | N | Counter(2 byte, big-endian); Flags = L-1 */
static void ccm_ctr_block(const mkv_ccm_ctx_t *ctx, const uint8_t *nonce,
                          uint16_t i, uint8_t *S /* aligned */) {
    uint8_t A[16] MKV_ALIGN4;
    A[0] = (uint8_t)CCM_FLAG_L;
    memcpy(A + 1, nonce, CCM_NONCE_LEN);
    A[14] = (uint8_t)(i >> 8);
    A[15] = (uint8_t)(i);
    block_encrypt(ctx, A, S);
}

/* Bộ đếm khối bắt đầu từ 1; khối 0 dành cho mã hóa thẻ */
static void ccm_ctr_xor(const mkv_ccm_ctx_t *ctx, const uint8_t *nonce,
                        const uint8_t *in, size_t len, uint8_t *out) {
    uint8_t S[16] MKV_ALIGN4;
    uint16_t i = 1;
    for (size_t idx = 0; idx < len; idx += 16, i++) {
        ccm_ctr_block(ctx, nonce, i, S);
        size_t n = (len - idx >= 16) ? 16 : (len - idx);
        for (size_t k = 0; k < n; k++) out[idx + k] = in[idx + k] ^ S[k];
    }
}

/* ---------- API ---------- */
int mkv_ccm_init(mkv_ccm_ctx_t *ctx, const uint8_t *key, int keylen) {
    if (!ctx || !key) return 0;
    if (keylen != KeyLen128 && keylen != KeyLen192 && keylen != KeyLen256) return 0;
    /* KeyExpansion128 đọc khóa qua con trỏ u32: chép sang bộ đệm căn lề */
    uint8_t k[32] MKV_ALIGN4;
    memset(k, 0, sizeof(k));
    memcpy(k, key, (size_t)keylen / 8);
    ctx->keylen = keylen;
    if (!KeyExpansion128(keylen, k, ctx->rKey)) return 0;
    memset(k, 0, sizeof(k));
    return 1;
}

void mkv_ccm_generate_nonce(uint8_t *nonce, const uint8_t *dev6,
                            uint32_t session_id, uint32_t counter) {
    memcpy(nonce, dev6, CCM_DEVID_LEN);
    nonce[6]  = (uint8_t)(session_id >> 16);
    nonce[7]  = (uint8_t)(session_id >> 8);
    nonce[8]  = (uint8_t)(session_id);
    nonce[9]  = (uint8_t)(counter >> 24);
    nonce[10] = (uint8_t)(counter >> 16);
    nonce[11] = (uint8_t)(counter >> 8);
    nonce[12] = (uint8_t)(counter);
}

int mkv_ccm_encrypt(mkv_ccm_ctx_t *ctx, const uint8_t *nonce,
                    const uint8_t *aad, size_t aad_len,
                    const uint8_t *pt,  size_t pt_len,
                    uint8_t *ct, uint8_t *tag) {
    if (!ctx || !nonce || !tag || (pt_len && (!pt || !ct))) return 0;
    if (aad_len && !aad) return 0;
    if (pt_len > CCM_MAX_PT_LEN) return 0;

    uint8_t T[16], S0[16] MKV_ALIGN4;
    ccm_mac(ctx, nonce, aad, aad_len, pt, pt_len, T);
    ccm_ctr_xor(ctx, nonce, pt, pt_len, ct);
    ccm_ctr_block(ctx, nonce, 0, S0);
    for (int i = 0; i < CCM_TAG_LEN; i++) tag[i] = T[i] ^ S0[i];
    return 1;
}

int mkv_ccm_decrypt(mkv_ccm_ctx_t *ctx, const uint8_t *nonce,
                    const uint8_t *aad, size_t aad_len,
                    const uint8_t *ct,  size_t ct_len,
                    const uint8_t *tag, uint8_t *pt) {
    if (!ctx || !nonce || !tag || (ct_len && (!ct || !pt))) return 0;
    if (aad_len && !aad) return 0;
    if (ct_len > CCM_MAX_PT_LEN) return 0;

    uint8_t T[16], S0[16] MKV_ALIGN4;
    ccm_ctr_xor(ctx, nonce, ct, ct_len, pt);
    ccm_mac(ctx, nonce, aad, aad_len, pt, ct_len, T);
    ccm_ctr_block(ctx, nonce, 0, S0);

    uint8_t diff = 0;
    for (int i = 0; i < CCM_TAG_LEN; i++)
        diff |= (uint8_t)(T[i] ^ S0[i] ^ tag[i]);
    if (diff) { memset(pt, 0, ct_len); return 0; }
    return 1;
}