import subprocess
import threading
import time


class ArpMonitor:
    """
    Poll `ip neigh show` trên Ubuntu để phát hiện thay đổi MAC của IP thiết bị.
    Baseline được thiết lập từ lần quan sát đầu tiên, hoặc nạp từ file JSON.
    Khi baseline thay đổi → ghi ARP_CHANGE → cập nhật state.
    """

    def __init__(self, logger, state_mgr, device_ip_map,
                 interval=10, baseline_file=None):
        self.logger = logger
        self.state_mgr = state_mgr
        self.device_ip_map = dict(device_ip_map)  # {device_id: ip}
        self.ip_device_map = {ip: did for did, ip in device_ip_map.items()}
        self.interval = interval
        self.baseline = {}
        self.running = False
        self.thread = None

        if baseline_file:
            import json, os
            if os.path.exists(baseline_file):
                with open(baseline_file, "r") as f:
                    self.baseline = json.load(f)

    def _read_arp_table(self):
        try:
            out = subprocess.check_output(["ip", "neigh", "show"]).decode()
        except Exception:
            return {}
        table = {}
        for line in out.splitlines():
            parts = line.split()
            if not parts:
                continue
            ip = parts[0]
            if "lladdr" in parts:
                i = parts.index("lladdr")
                if i + 1 < len(parts):
                    table[ip] = parts[i + 1].lower()
        return table

    def scan_once(self):
        table = self._read_arp_table()
        for ip, mac in table.items():
            did = self.ip_device_map.get(ip)
            if did is None:
                continue
            if ip not in self.baseline:
                self.baseline[ip] = mac
                self.logger.log(did, None, None, "ARP_BASELINE",
                                "accepted", "info",
                                {"ip": ip, "mac": mac})
                continue
            if self.baseline[ip] != mac:
                self.logger.log(did, None, None, "ARP_CHANGE",
                                "rejected", "critical",
                                {"ip": ip,
                                 "old_mac": self.baseline[ip],
                                 "new_mac": mac})
                self.state_mgr.update_from_event(did)
                # Re-baseline để tránh log lặp; nếu muốn "khóa", có thể bỏ dòng này.
                self.baseline[ip] = mac

    def _loop(self):
        while self.running:
            self.scan_once()
            time.sleep(self.interval)

    def start(self):
        self.running = True
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def stop(self):
        self.running = False
