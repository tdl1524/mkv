import os
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes


class KeyRing:
    def __init__(self, master_key: bytes):
        if len(master_key) != 32:
            raise ValueError("master key must be 32 bytes")
        self.master_key = master_key
        self.cache = {}

    def _derive(self, device_id: int):
        salt = device_id.to_bytes(2, "big")
        keys = []
        for slot in range(100):
            info = f"MKV-CCM-KEYRING-v1/slot-{slot:02d}".encode()
            hkdf = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                info=info,
            )
            keys.append(hkdf.derive(self.master_key))
        return keys

    def get(self, device_id: int, key_id: int) -> bytes:
        if not (0 <= key_id < 100):
            raise ValueError("key_id out of range")
        if device_id not in self.cache:
            self.cache[device_id] = self._derive(device_id)
        return self.cache[device_id][key_id]
