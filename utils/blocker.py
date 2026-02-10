import os

blocked_ips = set()

def block_ip(ip):

    if ip in blocked_ips:
        return

    print(f"[ACTION] Blocking IP: {ip}")

    try:
        os.system(f"iptables -A INPUT -s {ip} -j DROP")
        blocked_ips.add(ip)
    except Exception as e:
        print("Block failed:", e)

