import threading


class ReplayWindow:
    """
    Cửa sổ trượt theo (device_id, session_id).
    W = 128 mặc định.
    """

    def __init__(self, window: int = 128):
        self.window = window
        self.state = {}
        self.lock = threading.Lock()

    def check_and_update(self, device_id: int, session_id: int, counter: int):
        key = (device_id, session_id)
        with self.lock:
            if key not in self.state:
                self.state[key] = (counter, 1)
                return True, "ok"

            highest, bitmap = self.state[key]

            if counter > highest:
                diff = counter - highest
                if diff >= self.window:
                    bitmap = 1
                else:
                    bitmap = ((bitmap << diff) | 1) & ((1 << self.window) - 1)
                self.state[key] = (counter, bitmap)
                return True, "ok"

            off = highest - counter
            if off >= self.window:
                return False, "too_old"

            if (bitmap >> off) & 1:
                return False, "replay"

            bitmap |= (1 << off)
            self.state[key] = (highest, bitmap)
            return True, "ok"
