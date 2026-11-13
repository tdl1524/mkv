"""Flask server nhận MKV-CCM từ ESP32.
Nonce 13 byte: DeviceID(6) | SessionID(3) | Counter(4).
AAD 17 byte: DeviceID(6) | Timestamp(4) | MsgID(4) | Version(1) | KeySize(1) | Mode(1)."""
import base64
import json
import logging
import os
import threading
import time
from collections import OrderedDict
from flask import Flask, request, jsonify
from server import MKV_CCM

app = Flask(__name__)
logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s [%(levelname)s] %(message)s")

KEYS = {
    128: bytes(range(16)),
    192: bytes(range(24)),
    256: bytes(range(32)),
}
KEY_SIZE_INDEX = {128: 0, 192: 1, 256: 2}

NONCE_LEN = 13
AAD_LEN = 17
TIMESTAMP_WINDOW_S = 100          # |now - timestamp| tối đa, tính trên timestamp của gói
# Chỉ dùng trong phòng thí nghiệm để cô lập tầng xác thực tag (tamper_*.py --isolated).
# Mặc định tắt. Khi bật, hai tầng kiểm tra anti-replay bị bỏ qua và trạng thái không được cập nhật.
SKIP_REPLAY = os.environ.get("MKV_TEST_SKIP_REPLAY") == "1"

_CCM_CACHE: dict = {}
_lock = threading.Lock()

# seen[device_id][session_id] = (last_counter, last_ts)
seen: "OrderedDict[str, OrderedDict[int, tuple]]" = OrderedDict()
MAX_TRACKED_SESSIONS = 10_000


def get_ccm(key_size: int) -> MKV_CCM:
    if key_size not in KEYS:
        raise ValueError(f"Unsupported key_size: {key_size}")
    if key_size not in _CCM_CACHE:
        _CCM_CACHE[key_size] = MKV_CCM(KEYS[key_size], keylen=key_size)
    return _CCM_CACHE[key_size]


def _parse_nonce(nonce: bytes):
    if len(nonce) != NONCE_LEN:
        raise ValueError(f"Nonce phải {NONCE_LEN} byte, nhận {len(nonce)}")
    dev_id     = nonce[:6].hex()
    session_id = int.from_bytes(nonce[6:9], "big")
    counter    = int.from_bytes(nonce[9:13], "big")
    return dev_id, session_id, counter


def _err(msg: str, code: int):
    return jsonify({"status": "error", "message": msg}), code


def _track_count() -> int:
    return sum(len(v) for v in seen.values())


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "supported_key_sizes": list(KEYS.keys()),
                    "replay_check": not SKIP_REPLAY,
                    "timestamp_window_s": TIMESTAMP_WINDOW_S})


@app.route("/api/reset", methods=["POST"])
def reset():
    with _lock:
        seen.clear()
    app.logger.info("Anti-replay state reset")
    return jsonify({"status": "ok", "message": "anti-replay state cleared"})


@app.route("/api/data", methods=["POST"])
def receive():
    t0 = time.perf_counter()
    try:
        data = request.get_json(force=True)
    except Exception as e:
        return _err(str(e), 400)

    try:
        nonce_b64 = data["nonce"]
        ct_b64    = data["ciphertext"]
        tag_b64   = data["tag"]
        aad_b64   = data.get("aad", "")
        key_size  = int(data.get("key_size", 128))
    except (KeyError, ValueError, TypeError) as e:
        return _err(f"missing/invalid: {e}", 400)

    try:
        nonce = base64.b64decode(nonce_b64, validate=True)
        ct    = base64.b64decode(ct_b64, validate=True)
        tag   = base64.b64decode(tag_b64, validate=True)
        aad   = base64.b64decode(aad_b64, validate=True) if aad_b64 else b""
    except Exception as e:
        return _err(f"base64 decode: {e}", 400)

    if key_size not in KEYS:
        return _err(f"unsupported key_size {key_size}", 400)
    if len(aad) != AAD_LEN:
        return _err(f"AAD phải {AAD_LEN} byte, nhận {len(aad)}", 400)

    try:
        dev_id, session_id, counter = _parse_nonce(nonce)
    except ValueError as e:
        return _err(str(e), 400)

    # Tầng 1 và 2: kiểm tra anti-replay trên trường chưa xác thực (chỉ để loại sớm).
    ts = int.from_bytes(aad[6:10], "big")
    now = time.time()
    with _lock:
        sess = seen.get(dev_id, {}).get(session_id)
    if SKIP_REPLAY:
        sess = None
    if sess is not None and counter <= sess[0]:
        app.logger.warning("Replay (counter): dev=%s session=0x%06X got=%u last=%u",
                           dev_id, session_id, counter, sess[0])
        return _err("Replay detected (counter)", 409)
    if not SKIP_REPLAY and abs(now - ts) > TIMESTAMP_WINDOW_S:
        app.logger.warning("Replay (timestamp): dev=%s session=0x%06X ts=%u now=%.0f",
                           dev_id, session_id, ts, now)
        return _err("Replay detected (timestamp)", 408)

    # Xác thực thẻ và giải mã
    try:
        ccm = get_ccm(key_size)
        t_v0 = time.perf_counter()
        pt = ccm.decrypt(nonce, aad, ct, tag)
        t_verify = time.perf_counter() - t_v0
    except ValueError as e:
        app.logger.warning("Decrypt/tag failed: %s", e)
        return _err("Tag verification failed", 400)

    # AAD đã được xác thực: đối chiếu nhất quán với nonce và key_size
    msg_id = int.from_bytes(aad[10:14], "big")
    if aad[:6] != nonce[:6] or msg_id != counter or aad[15] != KEY_SIZE_INDEX[key_size]:
        app.logger.warning("AAD không khớp nonce/key_size: dev=%s", dev_id)
        return _err("AAD inconsistent with nonce", 400)

    # Cập nhật trạng thái chỉ sau khi thẻ hợp lệ
    if SKIP_REPLAY:
        return jsonify({"status": "success", "key_size": key_size, "payload": {}}), 200
    with _lock:
        d = seen.setdefault(dev_id, OrderedDict())
        d[session_id] = (counter, ts)
        d.move_to_end(session_id)
        while _track_count() > MAX_TRACKED_SESSIONS:
            first = next(iter(seen))
            if seen[first]:
                seen[first].popitem(last=False)
            if not seen[first]:
                del seen[first]

    try:
        payload = json.loads(pt.decode())
    except Exception:
        payload = {"raw": pt.hex()}

    t_total = time.perf_counter() - t0
    app.logger.info(
        "OK dev=%s key=%d msg_id=%u temp=%s hum=%s verify=%.3fms total=%.3fms",
        payload.get("device_id", "?"), key_size, msg_id,
        payload.get("temperature", "?"), payload.get("humidity", "?"),
        t_verify * 1000, t_total * 1000)
    return jsonify({"status": "success", "key_size": key_size, "payload": payload}), 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)