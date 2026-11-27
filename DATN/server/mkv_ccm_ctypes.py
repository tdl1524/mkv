import ctypes
import struct


class _MKVCCMContext(ctypes.Structure):
    _fields_ = [
        ("rKey", ctypes.c_uint32 * 80),
        ("keylen", ctypes.c_int),
    ]


class MKVCCM:
    def __init__(self, libpath: str):
        self.lib = ctypes.CDLL(libpath)

        self.lib.mkv_ccm_init.argtypes = [
            ctypes.POINTER(_MKVCCMContext), ctypes.c_char_p, ctypes.c_int,
        ]
        self.lib.mkv_ccm_init.restype = ctypes.c_int

        self.lib.mkv_ccm_encrypt.argtypes = [
            ctypes.POINTER(_MKVCCMContext), ctypes.c_char_p,
            ctypes.c_char_p, ctypes.c_size_t,
            ctypes.c_char_p, ctypes.c_size_t,
            ctypes.c_char_p, ctypes.c_char_p,
        ]
        self.lib.mkv_ccm_encrypt.restype = ctypes.c_int

        self.lib.mkv_ccm_decrypt.argtypes = [
            ctypes.POINTER(_MKVCCMContext), ctypes.c_char_p,
            ctypes.c_char_p, ctypes.c_size_t,
            ctypes.c_char_p, ctypes.c_size_t,
            ctypes.c_char_p, ctypes.c_char_p,
        ]
        self.lib.mkv_ccm_decrypt.restype = ctypes.c_int

    @staticmethod
    def build_nonce(device_id: int, session_id: int, counter: int, key_id: int) -> bytes:
        return struct.pack(">HIIB2x", device_id, session_id, counter, key_id)

    @staticmethod
    def build_aad(device_id: int, session_id: int, counter: int,
                  key_id: int, msg_type: int, timestamp: int) -> bytes:
        return struct.pack(
            ">BHIIBBI3x",
            1,
            device_id,
            session_id,
            counter,
            key_id,
            msg_type,
            timestamp,
        )

    def decrypt(self, key: bytes, nonce: bytes, aad: bytes, ct: bytes, tag: bytes) -> bytes:
        ctx = _MKVCCMContext()
        if self.lib.mkv_ccm_init(ctypes.byref(ctx), key, 256) != 1:
            raise RuntimeError("mkv_ccm_init failed")

        out = ctypes.create_string_buffer(len(ct))
        rc = self.lib.mkv_ccm_decrypt(
            ctypes.byref(ctx), nonce, aad, len(aad),
            ct, len(ct), tag, out
        )
        if rc != 1:
            raise ValueError("tag_invalid")
        return out.raw
