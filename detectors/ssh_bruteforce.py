from collections import defaultdict
from config.settings import SSH_THRESHOLD, THREAT_SCORES

ssh_counter = defaultdict(int)

def detect(packet):

    alerts = []

    if packet.get("type") == "TCP" and packet.get("port") == 22:

        src = packet.get("src")
        ssh_counter[src] += 1

        if ssh_counter[src] >= SSH_THRESHOLD:

            alerts.append({
                "type": "SSH_BRUTE",
                "src": src,
                "score": THREAT_SCORES["SSH_BRUTE"]
            })

    return alerts

