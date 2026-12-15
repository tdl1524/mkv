#!/usr/bin/env python3
"""
Chạy trên Kali để phát hiện thay đổi MAC của IP ESP32/Server trong ARP cache
của chính Kali, rồi POST cảnh báo đến /api/arp-alert của server.
Bổ trợ cho arp_monitor.py phía server (server có thể không thấy được thay đổi
nếu attacker chỉ poison một chiều).
"""
import sys, time, json, subprocess, requests

if len(sys.argv) < 3:
    print("usage: notify_arp.py <server_url> <ip:device_id,...>")
    sys.exit(1)

server_url = sys.argv[1].rstrip("/")
watched = {}
for pair in sys.argv[2].split(","):
    ip, did = pair.split(":")
    watched[ip] = int(did)

def read_arp():
    out = subprocess.check_output(["ip", "neigh", "show"]).decode()
    t = {}
    for line in out.splitlines():
        p = line.split()
        if p and "lladdr" in p:
            i = p.index("lladdr")
            if i + 1 < len(p):
                t[p[0]] = p[i + 1].lower()
    return t

baseline = {}
while True:
    tbl = read_arp()
    for ip, did in watched.items():
        mac = tbl.get(ip)
        if not mac:
            continue
        if ip not in baseline:
            baseline[ip] = mac
            continue
        if baseline[ip] != mac:
            print(f"[!] ARP change {ip}: {baseline[ip]} -> {mac}")
            try:
                requests.post(server_url + "/api/arp-alert",
                              json={"device_id": did, "source": "kali",
                                    "info": {"ip": ip,
                                             "old_mac": baseline[ip],
                                             "new_mac": mac}},
                              verify=False, timeout=5)
            except Exception as e:
                print("post error:", e)
            baseline[ip] = mac
    time.sleep(5)
