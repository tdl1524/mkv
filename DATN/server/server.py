import os
import time
import base64
import json
import threading
import logging
from flask import Flask, request, jsonify, render_template, send_from_directory

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEVICE_ID = 1

if __package__:
    from .keyring import KeyRing
    from .replay_window import ReplayWindow
    from .mkv_ccm_ctypes import MKVCCM
    from .event_logger import EventLogger
    from .device_state import (
        DeviceStateManager,
        EVT_TAG_INVALID, EVT_REPLAY, EVT_COUNTER_STALE,
        EVT_TIMESTAMP_INVALID, EVT_KEY_MISMATCH, EVT_ARP_CHANGE,
        EVT_UNKNOWN_DEVICE, EVT_BAD_REQUEST, EVT_AUTH_OK,
    )
    from .arp_monitor import ArpMonitor
else:
    from keyring import KeyRing
    from replay_window import ReplayWindow
    from mkv_ccm_ctypes import MKVCCM
    from event_logger import EventLogger
    from device_state import (
        DeviceStateManager,
        EVT_TAG_INVALID, EVT_REPLAY, EVT_COUNTER_STALE,
        EVT_TIMESTAMP_INVALID, EVT_KEY_MISMATCH, EVT_ARP_CHANGE,
        EVT_UNKNOWN_DEVICE, EVT_BAD_REQUEST, EVT_AUTH_OK,
    )
    from arp_monitor import ArpMonitor

app = Flask(__name__, template_folder=BASE_DIR, static_folder=None)

# Tắt log mặc định của Werkzeug để màn hình Terminal sạch sẽ
log = logging.getLogger('werkzeug')
log.setLevel(logging.ERROR)

MASTER_KEY   = bytes.fromhex(os.environ["MKV_MASTER_KEY_HEX"])
KEYRING      = KeyRing(MASTER_KEY)
REPLAY       = ReplayWindow(window=128)
CCM          = MKVCCM(os.environ.get(
    "MKV_LIB", os.path.join(BASE_DIR, "libmkv_ccm.so")))
EVENT_LOG    = EventLogger(os.environ.get(
    "EVENT_DB", os.path.join(BASE_DIR, "events.db")))
STATE_MGR    = DeviceStateManager(EVENT_LOG)

STRICT_TIMESTAMP       = os.environ.get("STRICT_TIMESTAMP", "0") == "1"
MAX_TIMESTAMP_SKEW_SEC = int(os.environ.get("MAX_TIMESTAMP_SKEW_SEC", "300"))

# Map the single device ID to its IP for the optional ARP baseline monitor.
DEVICE_IPS = {}
device_ip = os.environ.get("DEVICE_IP") or os.environ.get(f"DEVICE_{DEVICE_ID}_IP")
if device_ip:
    DEVICE_IPS[DEVICE_ID] = device_ip
ARP = ArpMonitor(EVENT_LOG, STATE_MGR, DEVICE_IPS,
                 baseline_file=os.environ.get(
                     "ARP_BASELINE_FILE",
                     os.path.join(BASE_DIR, "arp_baseline.json"))) if DEVICE_IPS else None

LATEST       = {}          # device_id -> telemetry mới nhất đã được accept
LATEST_LOCK  = threading.Lock()
COUNTER_STATE = {}         # (device, session) -> (counter, ts)
COUNTER_LOCK  = threading.Lock()


@app.route("/api/telemetry", methods=["POST"])
def telemetry():
    t_str = time.strftime('%H:%M:%S')
    try:
        d = request.get_json(force=True)
        device_id  = int(d["device_id"])
        session_id = int(d["session_id"])
        counter    = int(d["counter"])
        key_id     = int(d["key_id"])
        msg_type   = int(d["msg_type"])
        timestamp  = int(d["timestamp"])
        ct         = base64.b64decode(d["ciphertext_b64"])
        tag        = base64.b64decode(d["tag_b64"])
    except Exception:
        print(f"[{t_str}] [BAD_REQUEST] IP={request.remote_addr} | Dữ liệu JSON không hợp lệ")
        EVENT_LOG.log(None, None, None, EVT_BAD_REQUEST, "rejected", "warn",
                      {"sample": str(request.data)[:200]})
        return jsonify(ok=False, error="bad_request"), 400

    if device_id != DEVICE_ID:
        print(f"[{t_str}] [UNKNOWN_DEVICE] DEV={device_id} | IP={request.remote_addr}")
        EVENT_LOG.log(device_id, session_id, counter, EVT_UNKNOWN_DEVICE,
                      "rejected", "warn")
        return jsonify(ok=False, error="unknown_device"), 400

    # 1. Kiểm tra key_id ↔ session_id
    if key_id != session_id % 100:
        print(f"[{t_str}] [KEY_MISMATCH] DEV={device_id} | SID={session_id} | KeyID={key_id} (Expected={session_id % 100})")
        EVENT_LOG.log(device_id, session_id, counter, EVT_KEY_MISMATCH,
                      "rejected", "warn",
                      {"key_id": key_id, "expected": session_id % 100})
        STATE_MGR.update_from_event(device_id)
        return jsonify(ok=False, error="key_id_mismatch"), 400

    nonce = CCM.build_nonce(device_id, session_id, counter, key_id)
    aad   = CCM.build_aad(device_id, session_id, counter, key_id, msg_type, timestamp)

    try:
        key = KEYRING.get(device_id, key_id)
    except Exception:
        print(f"[{t_str}] [KEYRING_ERROR] DEV={device_id} | Không tìm thấy khóa cho KeyID={key_id}")
        EVENT_LOG.log(device_id, session_id, counter, EVT_UNKNOWN_DEVICE,
                      "rejected", "warn")
        return jsonify(ok=False, error="unknown_device"), 400

    # 2. Giải mã + verify tag trước
    t0 = time.perf_counter()
    try:
        pt = CCM.decrypt(key, nonce, aad, ct, tag)
    except ValueError:
        decrypt_ms = (time.perf_counter() - t0) * 1000.0
        print(f"[{t_str}] [TAG_INVALID] DEV={device_id} | SID={session_id} | CTR={counter} | Dec={decrypt_ms:.3f}ms")
        EVENT_LOG.log(device_id, session_id, counter, EVT_TAG_INVALID,
                      "rejected", "critical",
                      {"decrypt_ms": decrypt_ms})
        state = STATE_MGR.update_from_event(device_id)
        return jsonify(ok=False, error="tag_invalid",
                       decrypt_ms=decrypt_ms, device_state=state), 401
    decrypt_ms = (time.perf_counter() - t0) * 1000.0

    # 3. Sanity kiểm tra timestamp
    skew = abs(int(time.time()) - timestamp)
    if skew > MAX_TIMESTAMP_SKEW_SEC:
        print(f"[{t_str}] [TIMESTAMP_INVALID] DEV={device_id} | CTR={counter} | Lệch {skew}s (Max: {MAX_TIMESTAMP_SKEW_SEC}s)")
        EVENT_LOG.log(device_id, session_id, counter, EVT_TIMESTAMP_INVALID,
                      "rejected", "warn",
                      {"skew_sec": skew, "timestamp": timestamp})
        STATE_MGR.update_from_event(device_id)
        if STRICT_TIMESTAMP:
            return jsonify(ok=False, error="timestamp_invalid",
                           decrypt_ms=decrypt_ms), 401

    # 4. Cảnh báo counter nhảy quá xa (informational, không reject)
    with COUNTER_LOCK:
        prev = COUNTER_STATE.get((device_id, session_id))
        if prev is not None and (counter - prev[0]) > 100:
            print(f"[{t_str}] [COUNTER_JUMP] DEV={device_id} | CTR nhảy từ {prev[0]} lên {counter}")
            EVENT_LOG.log(device_id, session_id, counter, "COUNTER_JUMP",
                          "accepted", "info",
                          {"prev": prev[0], "jump": counter - prev[0]})
        COUNTER_STATE[(device_id, session_id)] = (counter, time.time())

    # 5. Replay window – chỉ sau khi tag OK
    ok, reason = REPLAY.check_and_update(device_id, session_id, counter)
    if not ok:
        et = EVT_REPLAY if reason == "replay" else EVT_COUNTER_STALE
        print(f"[{t_str}] [{et}] DEV={device_id} | SID={session_id} | CTR={counter} | Lý do={reason}")
        EVENT_LOG.log(device_id, session_id, counter, et, "rejected", "critical",
                      {"reason": reason, "decrypt_ms": decrypt_ms})
        state = STATE_MGR.update_from_event(device_id)
        return jsonify(ok=False, error=reason,
                       decrypt_ms=decrypt_ms, device_state=state), 409

    # 6. Accept
    try:
        payload = json.loads(pt.decode("utf-8"))
    except Exception:
        payload = {"raw_len": len(pt)}
    
    temp = payload.get('temp', '-')
    hum = payload.get('hum', '-')
    print(f"[{t_str}] [AUTH_OK] DEV={device_id} | SID={session_id} | CTR={counter} | Dec={decrypt_ms:.3f}ms | Temp={temp}°C | Hum={hum}%")

    with LATEST_LOCK:
        LATEST[device_id] = {
            "device_id": device_id, "session_id": session_id,
            "counter": counter, "timestamp": timestamp,
            "temp": temp, "hum": hum,
            "updated_at": time.time(), "decrypt_ms": decrypt_ms,
        }
    EVENT_LOG.log(device_id, session_id, counter, EVT_AUTH_OK,
                  "accepted", "info", {"decrypt_ms": decrypt_ms})
    STATE_MGR.update_from_event(device_id)

    return jsonify(ok=True, decrypt_ms=decrypt_ms,
                   server_counter=counter, payload=payload)


@app.route("/api/arp-alert", methods=["POST"])
def arp_alert():
    """Endpoint cho Kali (hoặc thiết bị giám sát ngoài) gửi cảnh báo ARP."""
    t_str = time.strftime('%H:%M:%S')
    d = request.get_json(force=True)
    device_id = int(d.get("device_id", 0))
    
    print(f"[{t_str}] [ARP_ALERT] DEV={device_id} | Nguồn={d.get('source', 'kali')} | Info={d.get('info', {})}")
    
    EVENT_LOG.log(device_id, None, None, EVT_ARP_CHANGE,
                  "rejected", "critical",
                  {"source": d.get("source", "kali"),
                   "info": d.get("info", {})})
    state = STATE_MGR.update_from_event(device_id)
    return jsonify(ok=True, device_state=state)


@app.route("/api/devices")
def api_devices():
    with LATEST_LOCK:
        state, changed = STATE_MGR.get(DEVICE_ID)
        latest = LATEST.get(DEVICE_ID, {})
        return jsonify([{
            "device_id": DEVICE_ID,
            "state": state,
            "state_changed": changed,
            "temp": latest.get("temp"),
            "hum": latest.get("hum"),
            "counter": latest.get("counter"),
            "session_id": latest.get("session_id"),
            "updated_at": latest.get("updated_at"),
            "decrypt_ms": latest.get("decrypt_ms"),
        }])


@app.route("/api/events")
def api_events():
    limit = int(request.args.get("limit", "100"))
    dev = request.args.get("device_id", type=int)
    et  = request.args.get("event_type")
    return jsonify(EVENT_LOG.recent(limit=limit, device_id=dev, event_type=et))


@app.route("/api/stats")
def api_stats():
    window = int(request.args.get("window", "3600"))
    stats = EVENT_LOG.stats(window)
    total     = sum(sum(v.values()) for v in stats.values())
    accepted  = sum(v.get("accepted", 0) for v in stats.values())
    rejected  = sum(v.get("rejected", 0) for v in stats.values())
    tag_inv   = stats.get(EVT_TAG_INVALID, {}).get("rejected", 0)
    replay    = stats.get(EVT_REPLAY, {}).get("rejected", 0)
    arp       = stats.get(EVT_ARP_CHANGE, {}).get("rejected", 0)
    return jsonify({
        "window_sec": window, "total": total,
        "accepted": accepted, "rejected": rejected,
        "tag_invalid": tag_inv, "replay": replay, "arp_change": arp,
        "raw": stats,
    })


@app.route("/")
def dashboard():
    return render_template("index.html")


@app.route("/static/<path:filename>")
def dashboard_asset(filename):
    if filename not in ("app.js", "style.css"):
        return "", 404
    return send_from_directory(BASE_DIR, filename)


if __name__ == "__main__":
    if ARP:
        ARP.start()
    host = os.environ.get("HOST", "0.0.0.0")
    lab_http = os.environ.get("LAB_HTTP", "0") == "1"
    port = int(os.environ.get("PORT", "8080" if lab_http else "8443"))
    
    print(f"=== MKV-CCM SERVER ĐANG CHẠY ===")
    if lab_http:
        print(f"Mode: HTTP (Lab) | Port: {port}")
        app.run(host=host, port=port, threaded=True)
    else:
        print(f"Mode: HTTPS | Port: {port}")
        app.run(host=host, port=port, threaded=True,
                ssl_context=(
                    os.environ.get("TLS_CERT", os.path.join(
                        BASE_DIR, "certs", "server.crt")),
                    os.environ.get("TLS_KEY", os.path.join(
                        BASE_DIR, "certs", "server.key"))))
