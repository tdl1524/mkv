import time
import threading

# Event types (dùng chuỗi để dễ đọc trong log CSV/SQL)
EVT_TAG_INVALID        = "TAG_INVALID"
EVT_REPLAY             = "REPLAY"
EVT_COUNTER_STALE      = "COUNTER_STALE"
EVT_COUNTER_JUMP       = "COUNTER_JUMP"
EVT_TIMESTAMP_INVALID  = "TIMESTAMP_INVALID"
EVT_KEY_MISMATCH       = "KEY_MISMATCH"
EVT_ARP_CHANGE         = "ARP_CHANGE"
EVT_UNKNOWN_DEVICE     = "UNKNOWN_DEVICE"
EVT_BAD_REQUEST        = "BAD_REQUEST"
EVT_AUTH_OK            = "AUTH_OK"

STATE_NORMAL      = "NORMAL"
STATE_WARNING     = "WARNING"
STATE_SUSPICIOUS  = "SUSPICIOUS"

CRITICAL_EVENTS = {EVT_TAG_INVALID, EVT_REPLAY, EVT_ARP_CHANGE}


class DeviceStateManager:
    """
    Chuyển trạng thái dựa trên số sự kiện thất bại trong cửa sổ trượt:
      - >= 3 TAG_INVALID  hoặc >= 1 REPLAY     → WARNING
      - >= 5 TAG_INVALID  hoặc >= 3 REPLAY
        hoặc >= 1 ARP_CHANGE                     → SUSPICIOUS
      - Tự trở lại NORMAL sau NORMAL_TIMEOUT giây không có sự kiện mới
        (timestamp của lần đổi trạng thái cuối, không phải mỗi lần gọi get()).
    """

    WINDOW_SEC           = 300
    WARN_TAG_INVALID     = 3
    WARN_REPLAY          = 1
    SUSPICIOUS_TAG_INVALID = 5
    SUSPICIOUS_REPLAY      = 3
    SUSPICIOUS_ARP         = 1
    NORMAL_TIMEOUT_SEC     = 600

    def __init__(self, logger):
        self.logger = logger
        self.lock = threading.Lock()
        # device_id -> (state, changed_ts)
        self.states = {}

    def get(self, device_id):
        with self.lock:
            state, changed = self.states.get(device_id, (STATE_NORMAL, time.time()))
            if state != STATE_NORMAL and (time.time() - changed) > self.NORMAL_TIMEOUT_SEC:
                self.states[device_id] = (STATE_NORMAL, time.time())
                return STATE_NORMAL, time.time()
            return state, changed

    def update_from_event(self, device_id):
        tag_inv = self.logger.recent_failures(device_id, [EVT_TAG_INVALID], self.WINDOW_SEC)
        replay  = self.logger.recent_failures(device_id, [EVT_REPLAY], self.WINDOW_SEC)
        arp     = self.logger.recent_failures(device_id, [EVT_ARP_CHANGE], self.WINDOW_SEC)

        if (tag_inv >= self.SUSPICIOUS_TAG_INVALID or
                replay >= self.SUSPICIOUS_REPLAY or
                arp    >= self.SUSPICIOUS_ARP):
            new_state = STATE_SUSPICIOUS
        elif tag_inv >= self.WARN_TAG_INVALID or replay >= self.WARN_REPLAY:
            new_state = STATE_WARNING
        else:
            new_state = STATE_NORMAL

        with self.lock:
            old_state, changed_ts = self.states.get(device_id, (STATE_NORMAL, time.time()))
            if old_state != new_state:
                self.states[device_id] = (new_state, time.time())
            else:
                self.states[device_id] = (old_state, changed_ts)
        return new_state
