#ifndef MKV_CORE_H
#define MKV_CORE_H

#ifdef __cplusplus
extern "C" {
#endif

typedef unsigned char u8;
typedef unsigned int  u32;

#define BlockLength 16
#define Round128    7
#define Round192    8
#define Round256    9

#define KeyLen128   128
#define KeyLen192   192
#define KeyLen256   256

/* Macro thay thế _lrotl/_lrotr */
#ifndef _lrotl
#define _lrotl(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
#endif
#ifndef _lrotr
#define _lrotr(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#endif

#define SWAP(x) (((u32)_lrotl((x), 8) & 0x00ff00ffu) | ((u32)_lrotr((x), 8) & 0xff00ff00u))

#define GETU32(p) SWAP(*((u32 *)(p)))
#define PUTU32(ct, st) { *((u32 *)(ct)) = SWAP((st)); }

int KeyExpansion128(int keyLen, const unsigned char *MasterKey, unsigned int *rKey);
int InvKeyExpansion128(int keyLen, const unsigned char *MasterKey, unsigned int *irKey);

int EncryptOneBlock128(int keyLen, unsigned int *rKey,
                       unsigned char *in, unsigned char *out);
int DecryptOneBlock128(int keyLen, unsigned int *rKey,
                       unsigned char *in, unsigned char *out);

#ifdef __cplusplus
}
#endif

#endif