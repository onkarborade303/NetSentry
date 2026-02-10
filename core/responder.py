import os
from config.settings import AUTO_BLOCK


def respond(alert):

    if AUTO_BLOCK and alert["level"] in ["HIGH", "CRITICAL"]:

        ip = alert["src"]

        print(f"[ACTION] Blocking IP: {ip}")

        os.system(f"iptables -A INPUT -s {ip} -j DROP")
